package integration

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type publishedPacket struct {
	Topic   string
	Payload []byte
	At      time.Time
}

type connectAuthRecord struct {
	ClientID string
	Username string
	Password string
	PeerCN   string
}

// testMQTTBroker is a minimal, deterministic MQTT 3.1.1 stub broker supporting both
// raw TLS (tls://) and WebSocket over TLS (wss://.../mqtt) for integration tests.
type testMQTTBroker struct {
	mu            sync.Mutex
	tlsLn         net.Listener
	wsSrv         *http.Server
	wsLn          net.Listener
	conns         map[*brokerClient]struct{}
	authRecords   []connectAuthRecord
	subscriptions []string
	published     []publishedPacket
	holdSubackCh  chan struct{} // when non-nil, SUBSCRIBE blocks until channel closes
	onPublish     func(b *testMQTTBroker, topic string, payload []byte)
	nextPktID     atomic.Uint32
}

type brokerClient struct {
	rw     io.ReadWriteCloser
	wmu    sync.Mutex
	peerCN string
}

func newTestTLSBroker(tlsCfg *tls.Config, onPublish func(*testMQTTBroker, string, []byte)) (*testMQTTBroker, string, error) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		return nil, "", err
	}
	b := &testMQTTBroker{
		tlsLn:     ln,
		conns:     make(map[*brokerClient]struct{}),
		onPublish: onPublish,
	}
	go b.acceptLoop(ln)
	return b, "tls://" + ln.Addr().String(), nil
}

func newTestWSSBroker(tlsCfg *tls.Config, onPublish func(*testMQTTBroker, string, []byte)) (*testMQTTBroker, string, error) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		return nil, "", err
	}
	b := &testMQTTBroker{
		wsLn:      ln,
		conns:     make(map[*brokerClient]struct{}),
		onPublish: onPublish,
	}
	upgrader := websocket.Upgrader{
		CheckOrigin:  func(*http.Request) bool { return true },
		Subprotocols: []string{"mqtt"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mqtt", func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		peerCN := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		b.serveConn(&wsStreamConn{ws: ws}, peerCN)
	})
	b.wsSrv = &http.Server{Handler: mux}
	go func() { _ = b.wsSrv.Serve(ln) }()
	return b, "wss://" + ln.Addr().String() + "/mqtt", nil
}

func (b *testMQTTBroker) SetHoldSuback(ch chan struct{}) {
	b.mu.Lock()
	b.holdSubackCh = ch
	b.mu.Unlock()
}

func (b *testMQTTBroker) Close() {
	if b.tlsLn != nil {
		_ = b.tlsLn.Close()
	}
	if b.wsSrv != nil {
		_ = b.wsSrv.Close()
	}
	if b.wsLn != nil {
		_ = b.wsLn.Close()
	}
	b.DropConnections()
}

func (b *testMQTTBroker) DropConnections() {
	b.mu.Lock()
	for c := range b.conns {
		_ = c.rw.Close()
		delete(b.conns, c)
	}
	b.mu.Unlock()
}

func (b *testMQTTBroker) Published() []publishedPacket {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]publishedPacket, len(b.published))
	copy(out, b.published)
	return out
}

func (b *testMQTTBroker) AuthRecords() []connectAuthRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]connectAuthRecord, len(b.authRecords))
	copy(out, b.authRecords)
	return out
}

func (b *testMQTTBroker) Subscriptions() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.subscriptions))
	copy(out, b.subscriptions)
	return out
}

// PublishDownlink sends a QoS 1 PUBLISH frame to all currently connected MQTT clients.
func (b *testMQTTBroker) PublishDownlink(topic string, payload []byte) error {
	pktID := uint16(b.nextPktID.Add(1))
	if pktID == 0 {
		pktID = uint16(b.nextPktID.Add(1))
	}
	frame := encodePublishQoS1(topic, pktID, payload)

	b.mu.Lock()
	clients := make([]*brokerClient, 0, len(b.conns))
	for c := range b.conns {
		clients = append(clients, c)
	}
	b.mu.Unlock()

	if len(clients) == 0 {
		return fmt.Errorf("no connected mqtt clients")
	}
	for _, c := range clients {
		c.wmu.Lock()
		_, err := c.rw.Write(frame)
		c.wmu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *testMQTTBroker) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(nc net.Conn) {
			peerCN := ""
			if tc, ok := nc.(*tls.Conn); ok {
				if err := tc.Handshake(); err != nil {
					_ = nc.Close()
					return
				}
				state := tc.ConnectionState()
				if len(state.PeerCertificates) > 0 {
					peerCN = state.PeerCertificates[0].Subject.CommonName
				}
			}
			b.serveConn(nc, peerCN)
		}(conn)
	}
}

func (b *testMQTTBroker) serveConn(rw io.ReadWriteCloser, peerCN string) {
	cli := &brokerClient{rw: rw, peerCN: peerCN}
	b.mu.Lock()
	b.conns[cli] = struct{}{}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.conns, cli)
		b.mu.Unlock()
		_ = rw.Close()
	}()

	br := bufio.NewReader(rw)
	for {
		hdr, err := br.ReadByte()
		if err != nil {
			return
		}
		remLen, err := readVarInt(br)
		if err != nil {
			return
		}
		body := make([]byte, remLen)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}

		pktType := hdr >> 4
		flags := hdr & 0x0f

		switch pktType {
		case 1: // CONNECT
			rec := parseConnect(body)
			rec.PeerCN = peerCN
			b.mu.Lock()
			b.authRecords = append(b.authRecords, rec)
			b.mu.Unlock()
			if err := cli.writeRaw([]byte{0x20, 0x02, 0x00, 0x00}); err != nil {
				return
			}

		case 8: // SUBSCRIBE
			if len(body) < 2 {
				return
			}
			pktID := binary.BigEndian.Uint16(body[0:2])
			filters := parseSubscribeFilters(body[2:])
			b.mu.Lock()
			b.subscriptions = append(b.subscriptions, filters...)
			holdCh := b.holdSubackCh
			b.mu.Unlock()
			if holdCh != nil {
				<-holdCh
			}
			suback := make([]byte, 0, 4+len(filters))
			suback = append(suback, 0x90)
			suback = appendVarInt(suback, 2+len(filters))
			suback = append(suback, byte(pktID>>8), byte(pktID))
			for range filters {
				suback = append(suback, 0x01)
			}
			if err := cli.writeRaw(suback); err != nil {
				return
			}

		case 3: // PUBLISH
			qos := (flags >> 1) & 0x03
			if len(body) < 2 {
				return
			}
			tLen := int(binary.BigEndian.Uint16(body[0:2]))
			if 2+tLen > len(body) {
				return
			}
			topic := string(body[2 : 2+tLen])
			off := 2 + tLen
			var pktID uint16
			if qos > 0 {
				if off+2 > len(body) {
					return
				}
				pktID = binary.BigEndian.Uint16(body[off : off+2])
				off += 2
			}
			payload := append([]byte(nil), body[off:]...)
			if qos == 1 {
				if err := cli.writeRaw([]byte{0x40, 0x02, byte(pktID >> 8), byte(pktID)}); err != nil {
					return
				}
			}
			b.mu.Lock()
			b.published = append(b.published, publishedPacket{Topic: topic, Payload: payload, At: time.Now().UTC()})
			cb := b.onPublish
			b.mu.Unlock()
			if cb != nil {
				cb(b, topic, payload)
			}

		case 4: // PUBACK
			// Client acknowledged our downlink PUBLISH; nothing further required.

		case 12: // PINGREQ
			if err := cli.writeRaw([]byte{0xD0, 0x00}); err != nil {
				return
			}

		case 14: // DISCONNECT
			return
		}
	}
}

func (c *brokerClient) writeRaw(p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.rw.Write(p)
	return err
}

func parseConnect(body []byte) connectAuthRecord {
	var rec connectAuthRecord
	if len(body) < 10 {
		return rec
	}
	protoLen := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2 + protoLen
	if off+4 > len(body) {
		return rec
	}
	flags := body[off+1]
	off += 4 // protoLevel(1) + flags(1) + keepAlive(2)

	readStr := func() string {
		if off+2 > len(body) {
			return ""
		}
		n := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		if off+n > len(body) {
			return ""
		}
		s := string(body[off : off+n])
		off += n
		return s
	}
	rec.ClientID = readStr()
	if flags&0x04 != 0 { // Will flag
		_ = readStr()
		_ = readStr()
	}
	if flags&0x80 != 0 {
		rec.Username = readStr()
	}
	if flags&0x40 != 0 {
		rec.Password = readStr()
	}
	return rec
}

func parseSubscribeFilters(payload []byte) []string {
	var out []string
	off := 0
	for off+2 <= len(payload) {
		n := int(binary.BigEndian.Uint16(payload[off : off+2]))
		off += 2
		if off+n+1 > len(payload) {
			break
		}
		out = append(out, string(payload[off:off+n]))
		off += n + 1
	}
	return out
}

func encodePublishQoS1(topic string, pktID uint16, payload []byte) []byte {
	remLen := 2 + len(topic) + 2 + len(payload)
	out := make([]byte, 0, 5+remLen)
	out = append(out, 0x32) // PUBLISH QoS 1
	out = appendVarInt(out, remLen)
	out = append(out, byte(len(topic)>>8), byte(len(topic)))
	out = append(out, topic...)
	out = append(out, byte(pktID>>8), byte(pktID))
	out = append(out, payload...)
	return out
}

func readVarInt(r *bufio.Reader) (int, error) {
	mult := 1
	val := 0
	for i := 0; i < 4; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		val += int(b&0x7f) * mult
		if b&0x80 == 0 {
			return val, nil
		}
		mult *= 128
	}
	return 0, errors.New("malformed mqtt remaining length")
}

func appendVarInt(dst []byte, n int) []byte {
	for {
		enc := byte(n % 128)
		n /= 128
		if n > 0 {
			enc |= 0x80
		}
		dst = append(dst, enc)
		if n == 0 {
			return dst
		}
	}
}

// wsStreamConn adapts a *websocket.Conn into a byte-stream io.ReadWriteCloser for MQTT frames.
type wsStreamConn struct {
	ws  *websocket.Conn
	rmu sync.Mutex
	cur io.Reader
	wmu sync.Mutex
}

func (w *wsStreamConn) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	for {
		if w.cur == nil {
			_, r, err := w.ws.NextReader()
			if err != nil {
				return 0, err
			}
			w.cur = r
		}
		n, err := w.cur.Read(p)
		if errors.Is(err, io.EOF) {
			w.cur = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *wsStreamConn) Write(p []byte) (int, error) {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if err := w.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsStreamConn) Close() error { return w.ws.Close() }

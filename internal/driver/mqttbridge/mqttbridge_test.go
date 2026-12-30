package mqttbridge

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }
func boolPtr(b bool) *bool    { return &b }

// miniBroker is a tiny pure-Go MQTT 3.1.1 loopback broker for deterministic tests without external deps.
type miniBroker struct {
	ln       net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	pubCh    chan struct{ topic, payload string }
	closedCh chan struct{}
}

func startMiniBroker(t *testing.T) *miniBroker {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mini broker: %v", err)
	}
	b := &miniBroker{
		ln:       ln,
		pubCh:    make(chan struct{ topic, payload string }, 16),
		closedCh: make(chan struct{}),
	}
	go b.acceptLoop()
	t.Cleanup(func() { b.Close() })
	return b
}

func (b *miniBroker) Addr() string { return b.ln.Addr().String() }

func (b *miniBroker) Close() {
	select {
	case <-b.closedCh:
		return
	default:
		close(b.closedCh)
	}
	_ = b.ln.Close()
	b.mu.Lock()
	for _, c := range b.conns {
		_ = c.Close()
	}
	b.mu.Unlock()
}

func (b *miniBroker) acceptLoop() {
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.mu.Lock()
		b.conns = append(b.conns, c)
		b.mu.Unlock()
		go b.handleConn(c)
	}
}

func (b *miniBroker) PublishToClients(topic string, payload []byte) {
	pkt := encodePublishQoS0(topic, payload)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_, _ = c.Write(pkt)
	}
}

func (b *miniBroker) handleConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		hdr, err := r.ReadByte()
		if err != nil {
			return
		}
		remLen, err := readVarInt(r)
		if err != nil {
			return
		}
		body := make([]byte, remLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		pktType := hdr >> 4
		switch pktType {
		case 1: // CONNECT -> CONNACK
			_, _ = c.Write([]byte{0x20, 0x02, 0x00, 0x00})
		case 8: // SUBSCRIBE -> SUBACK
			if len(body) >= 2 {
				pidHi, pidLo := body[0], body[1]
				_, _ = c.Write([]byte{0x90, 0x03, pidHi, pidLo, 0x00})
			}
		case 3: // PUBLISH (client -> broker)
			qos := (hdr >> 1) & 0x03
			if len(body) < 2 {
				continue
			}
			tLen := int(binary.BigEndian.Uint16(body[0:2]))
			if 2+tLen > len(body) {
				continue
			}
			topic := string(body[2 : 2+tLen])
			pos := 2 + tLen
			if qos == 1 && pos+2 <= len(body) {
				pidHi, pidLo := body[pos], body[pos+1]
				pos += 2
				_, _ = c.Write([]byte{0x40, 0x02, pidHi, pidLo}) // PUBACK
			}
			b.pubCh <- struct{ topic, payload string }{topic: topic, payload: string(body[pos:])}
		case 12: // PINGREQ -> PINGRESP
			_, _ = c.Write([]byte{0xD0, 0x00})
		case 14: // DISCONNECT
			return
		}
	}
}

func readVarInt(r *bufio.Reader) (int, error) {
	mult := 1
	val := 0
	for i := 0; i < 4; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		val += int(b&0x7F) * mult
		if b&0x80 == 0 {
			return val, nil
		}
		mult *= 128
	}
	return 0, io.ErrUnexpectedEOF
}

func encodePublishQoS0(topic string, payload []byte) []byte {
	var body []byte
	tLen := make([]byte, 2)
	binary.BigEndian.PutUint16(tLen, uint16(len(topic)))
	body = append(body, tLen...)
	body = append(body, []byte(topic)...)
	body = append(body, payload...)

	var pkt []byte
	pkt = append(pkt, 0x30)
	rem := len(body)
	for {
		enc := byte(rem % 128)
		rem /= 128
		if rem > 0 {
			enc |= 0x80
		}
		pkt = append(pkt, enc)
		if rem == 0 {
			break
		}
	}
	pkt = append(pkt, body...)
	return pkt
}

func TestMqttBridgeLanSecurityGuardSubscribeAndWriteBack(t *testing.T) {
	// 1. Public IP plaintext MUST be rejected even with allowLanPlaintext=true!
	pubCfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000031",
		ConnectorType:     "MQTT_BRIDGE",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "公网明文拒绝测试",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			BrokerURI:         strPtr("tcp://8.8.8.8:1883"),
			AllowLanPlaintext: boolPtr(true),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "plc_01",
			PropertyKey:  "temp",
			SourceTopic:  strPtr("plant/+/temp"),
		}},
	}
	if _, err := NewConnector(pubCfg, nil, nil); err == nil {
		t.Fatal("expected public IP plaintext MQTT bridge to be rejected")
	}

	// 2. Live loopback broker subscribe -> converter -> sample AND southbound Write publish!
	broker := startMiniBroker(t)
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000032",
		ConnectorType:     "MQTT_BRIDGE",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "局域网MQTT桥接",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			BrokerURI:         strPtr("tcp://" + broker.Addr()),
			AllowLanPlaintext: boolPtr(true),
			QoS:               intPtr(1),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "plc_01",
			PropertyKey:  "temperature",
			ModelVersion: strPtr("1.0.0"),
			SourceTopic:  strPtr("factory/+/telemetry"),
			Writable:     true,
			WriteTopic:   strPtr("factory/plc01/setpoint"),
			Converters: []canonical.ConverterStep{
				{ConverterType: "JSON_PATH", Expression: strPtr("$.data.temp")},
				{ConverterType: "SCALE_OFFSET", Scale: strPtr("0.1"), Offset: strPtr("0")},
			},
		}},
	}
	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	sampleCh := make(chan api.PointSample, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		sampleCh <- s
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Stop(context.Background())

	time.Sleep(100 * time.Millisecond)
	broker.PublishToClients("factory/line1/telemetry", []byte(`{"data":{"temp":265}}`))

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "plc_01" || string(s.Properties["temperature"]) != "26.5" {
			t.Fatalf("unexpected sample: %+v", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for MQTT bridge sample")
	}

	// Verify write-back publishes onto external broker.
	if err := conn.Write(ctx, api.WriteCommand{
		SubDeviceKey: "plc_01",
		PropertyKey:  "temperature",
		Value:        json.RawMessage(`22.5`),
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case pub := <-broker.pubCh:
		if pub.topic != "factory/plc01/setpoint" || pub.payload != "22.5" {
			t.Fatalf("unexpected write-back publish: %+v", pub)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for MQTT bridge write-back")
	}
}

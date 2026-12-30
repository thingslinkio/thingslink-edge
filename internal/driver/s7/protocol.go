package s7

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	tpktVersion    = 0x03
	maxTPKTBytes   = 4096
	cotpCR         = 0xE0
	cotpCC         = 0xD0
	cotpDT         = 0xF0
	s7ProtocolID   = 0x32
	s7Job          = 0x01
	s7AckData      = 0x03
	s7FuncSetup    = 0xF0
	s7FuncReadVar  = 0x04
	s7FuncWriteVar = 0x05
	s7RetSuccess   = 0xFF
)

// Client is a pure-Go RFC 1006 (TPKT) + ISO-8073 COTP + S7comm client with strict deadline isolation.
type Client struct {
	addr     string
	rack     int
	slot     int
	plcModel string
	timeout  time.Duration

	mu       sync.Mutex
	conn     net.Conn
	pduRef   uint16
	pduBytes uint16
}

// NewClient constructs a lazy-connecting S7comm client.
func NewClient(host string, port, rack, slot int, plcModel string, timeout time.Duration) *Client {
	if port <= 0 {
		port = 102
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Client{
		addr:     net.JoinHostPort(host, strconv.Itoa(port)),
		rack:     rack,
		slot:     slot,
		plcModel: plcModel,
		timeout:  timeout,
		pduBytes: 240,
	}
}

// Close closes the underlying TCP connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		err := c.conn.Close()
		c.conn = nil
		return err
	}
	return nil
}

// Connect establishes TCP + COTP CR/CC + S7 SetupCommunication handshake.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ensureConnectedLocked(ctx)
}

func (c *Client) ensureConnectedLocked(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", c.addr)
	if err != nil {
		return fmt.Errorf("s7 dial %s: %w", c.addr, err)
	}

	if err := c.handshakeLocked(ctx, conn); err != nil {
		_ = conn.Close()
		return err
	}
	c.conn = conn
	return nil
}

func (c *Client) handshakeLocked(ctx context.Context, conn net.Conn) error {
	// 1. COTP Connection Request (CR)
	dstTSAPHi := byte(0x01)
	if c.plcModel == "S7_200SMART" {
		dstTSAPHi = 0x03
	}
	dstTSAPLo := byte(((c.rack & 0x07) << 5) | (c.slot & 0x1F))
	cotp := []byte{
		17, cotpCR,
		0x00, 0x00, // dst ref
		0x00, 0x01, // src ref
		0x00,             // class 0
		0xC0, 0x01, 0x0A, // TPDU size 1024
		0xC1, 0x02, 0x01, 0x00, // src TSAP
		0xC2, 0x02, dstTSAPHi, dstTSAPLo, // dst TSAP
	}
	if err := c.writeTPKT(ctx, conn, cotp); err != nil {
		return fmt.Errorf("s7 write COTP CR: %w", err)
	}
	resp, err := c.readTPKT(ctx, conn)
	if err != nil {
		return fmt.Errorf("s7 read COTP CC: %w", err)
	}
	if len(resp) < 2 || resp[1] != cotpCC {
		return fmt.Errorf("s7 expected COTP CC (0xD0), got %x", resp)
	}

	// 2. S7 SetupCommunication
	c.pduRef++
	s7Setup := buildS7Job(c.pduRef, []byte{
		s7FuncSetup, 0x00,
		0x00, 0x01, // Max AmQ calling
		0x00, 0x01, // Max AmQ called
		0x01, 0xE0, // PDU length = 480
	}, nil)
	if err := c.writeS7DT(ctx, conn, s7Setup); err != nil {
		return fmt.Errorf("s7 write SetupCommunication: %w", err)
	}
	param, _, err := c.readS7AckData(ctx, conn, c.pduRef)
	if err != nil {
		return fmt.Errorf("s7 read SetupCommunication: %w", err)
	}
	if len(param) < 8 || param[0] != s7FuncSetup {
		return fmt.Errorf("s7 invalid SetupCommunication response")
	}
	c.pduBytes = binary.BigEndian.Uint16(param[6:8])
	if c.pduBytes < 64 {
		c.pduBytes = 240
	}
	return nil
}

// ReadArea reads raw bytes (or a single bit returned as 0/1 byte) from the specified S7 address.
func (c *Client) ReadArea(ctx context.Context, addr Address, byteCount uint16) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureConnectedLocked(ctx); err != nil {
		return nil, err
	}

	transport := byte(0x02) // BYTE
	reqCount := byteCount
	bitAddr := addr.ByteOffset * 8
	if addr.IsBit {
		transport = 0x01 // BIT
		reqCount = 1
		bitAddr += uint32(addr.BitOffset)
	}

	param := []byte{
		s7FuncReadVar, 0x01, // 1 item
		0x12, 0x0A, 0x10,
		transport,
		byte(reqCount >> 8), byte(reqCount),
		byte(addr.DBNumber >> 8), byte(addr.DBNumber),
		addr.Area,
		byte(bitAddr >> 16), byte(bitAddr >> 8), byte(bitAddr),
	}

	c.pduRef++
	pdu := buildS7Job(c.pduRef, param, nil)
	if err := c.writeS7DT(ctx, c.conn, pdu); err != nil {
		c.dropLocked()
		return nil, fmt.Errorf("s7 ReadVar write: %w", err)
	}
	_, data, err := c.readS7AckData(ctx, c.conn, c.pduRef)
	if err != nil {
		c.dropLocked()
		return nil, fmt.Errorf("s7 ReadVar read: %w", err)
	}
	if len(data) < 4 {
		return nil, fmt.Errorf("s7 ReadVar response too short (%d bytes)", len(data))
	}
	if data[0] != s7RetSuccess {
		return nil, fmt.Errorf("s7 ReadVar item error code 0x%02X", data[0])
	}
	dataTS := data[1]
	rawLen := int(binary.BigEndian.Uint16(data[2:4]))
	byteLen := rawLen
	if dataTS == 0x04 {
		// Transport size 0x04 (BYTE/WORD/DWORD) encodes length in BITS!
		byteLen = (rawLen + 7) / 8
	}
	if len(data) < 4+byteLen {
		return nil, fmt.Errorf("s7 ReadVar truncated data: want %d, got %d", byteLen, len(data)-4)
	}
	out := make([]byte, byteLen)
	copy(out, data[4:4+byteLen])
	return out, nil
}

// WriteArea writes raw bytes (or a single 0/1 bit byte) to the specified S7 address.
func (c *Client) WriteArea(ctx context.Context, addr Address, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureConnectedLocked(ctx); err != nil {
		return err
	}

	paramTS := byte(0x02) // BYTE
	dataTS := byte(0x04)  // BYTE (length in bits)
	reqCount := uint16(len(payload))
	dataLenField := uint16(len(payload) * 8)
	bitAddr := addr.ByteOffset * 8
	if addr.IsBit {
		paramTS = 0x01 // BIT
		dataTS = 0x03  // BIT (length = 1)
		reqCount = 1
		dataLenField = 1
		bitAddr += uint32(addr.BitOffset)
		if len(payload) == 0 {
			return fmt.Errorf("empty bit payload")
		}
		payload = []byte{payload[0] & 0x01}
	}

	param := []byte{
		s7FuncWriteVar, 0x01,
		0x12, 0x0A, 0x10,
		paramTS,
		byte(reqCount >> 8), byte(reqCount),
		byte(addr.DBNumber >> 8), byte(addr.DBNumber),
		addr.Area,
		byte(bitAddr >> 16), byte(bitAddr >> 8), byte(bitAddr),
	}
	data := make([]byte, 4+len(payload))
	data[0] = 0x00
	data[1] = dataTS
	binary.BigEndian.PutUint16(data[2:4], dataLenField)
	copy(data[4:], payload)

	c.pduRef++
	pdu := buildS7Job(c.pduRef, param, data)
	if err := c.writeS7DT(ctx, c.conn, pdu); err != nil {
		c.dropLocked()
		return fmt.Errorf("s7 WriteVar write: %w", err)
	}
	_, respData, err := c.readS7AckData(ctx, c.conn, c.pduRef)
	if err != nil {
		c.dropLocked()
		return fmt.Errorf("s7 WriteVar read: %w", err)
	}
	if len(respData) < 1 || respData[0] != s7RetSuccess {
		code := byte(0)
		if len(respData) > 0 {
			code = respData[0]
		}
		return fmt.Errorf("s7 WriteVar rejected with return code 0x%02X", code)
	}
	return nil
}

func (c *Client) dropLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func buildS7Job(pduRef uint16, param, data []byte) []byte {
	hdr := make([]byte, 10+len(param)+len(data))
	hdr[0] = s7ProtocolID
	hdr[1] = s7Job
	binary.BigEndian.PutUint16(hdr[2:4], 0)
	binary.BigEndian.PutUint16(hdr[4:6], pduRef)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(param)))
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(data)))
	copy(hdr[10:], param)
	copy(hdr[10+len(param):], data)
	return hdr
}

func (c *Client) writeS7DT(ctx context.Context, conn net.Conn, s7PDU []byte) error {
	payload := make([]byte, 3+len(s7PDU))
	payload[0] = 0x02
	payload[1] = cotpDT
	payload[2] = 0x80
	copy(payload[3:], s7PDU)
	return c.writeTPKT(ctx, conn, payload)
}

func (c *Client) readS7AckData(ctx context.Context, conn net.Conn, expectedRef uint16) (param []byte, data []byte, err error) {
	tpdu, err := c.readTPKT(ctx, conn)
	if err != nil {
		return nil, nil, err
	}
	if len(tpdu) < 3 || tpdu[1] != cotpDT {
		return nil, nil, fmt.Errorf("expected COTP DT frame")
	}
	cotpHdrLen := 1 + int(tpdu[0])
	if cotpHdrLen < 3 || cotpHdrLen > len(tpdu) {
		return nil, nil, fmt.Errorf("invalid COTP DT header length %d for TPDU len %d", cotpHdrLen, len(tpdu))
	}
	s7 := tpdu[cotpHdrLen:]
	if len(s7) < 12 || s7[0] != s7ProtocolID || s7[1] != s7AckData {
		return nil, nil, fmt.Errorf("invalid S7 Ack-Data header")
	}
	ref := binary.BigEndian.Uint16(s7[4:6])
	if ref != expectedRef {
		return nil, nil, fmt.Errorf("S7 PDU reference mismatch: got %d want %d", ref, expectedRef)
	}
	paramLen := int(binary.BigEndian.Uint16(s7[6:8]))
	dataLen := int(binary.BigEndian.Uint16(s7[8:10]))
	errClass := s7[10]
	errCode := s7[11]
	if errClass != 0 || errCode != 0 {
		return nil, nil, fmt.Errorf("S7 protocol error class=0x%02X code=0x%02X", errClass, errCode)
	}
	if len(s7) < 12+paramLen+dataLen {
		return nil, nil, fmt.Errorf("S7 Ack-Data truncated")
	}
	return s7[12 : 12+paramLen], s7[12+paramLen : 12+paramLen+dataLen], nil
}

func (c *Client) effectiveDeadline(ctx context.Context) time.Time {
	dl := time.Now().Add(c.timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

func (c *Client) writeTPKT(ctx context.Context, conn net.Conn, payload []byte) error {
	totalLen := 4 + len(payload)
	if totalLen > maxTPKTBytes {
		return fmt.Errorf("TPKT frame %d exceeds max %d", totalLen, maxTPKTBytes)
	}
	frame := make([]byte, totalLen)
	frame[0] = tpktVersion
	frame[1] = 0x00
	binary.BigEndian.PutUint16(frame[2:4], uint16(totalLen))
	copy(frame[4:], payload)

	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	if err := conn.SetWriteDeadline(c.effectiveDeadline(ctx)); err != nil {
		return err
	}
	_, err := conn.Write(frame)
	return err
}

func (c *Client) readTPKT(ctx context.Context, conn net.Conn) ([]byte, error) {
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	if err := conn.SetReadDeadline(c.effectiveDeadline(ctx)); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tpktVersion {
		return nil, fmt.Errorf("invalid TPKT version 0x%02X", hdr[0])
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if totalLen < 5 || totalLen > maxTPKTBytes {
		return nil, fmt.Errorf("invalid TPKT length %d", totalLen)
	}
	buf := make([]byte, totalLen-4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// Probe performs a single controlled RFC 1006 + COTP + S7 SetupCommunication handshake against an explicit PLC target.
func Probe(ctx context.Context, host string, port, rack, slot int, plcModel string, timeout time.Duration) (uint16, error) {
	cl := NewClient(host, port, rack, slot, plcModel, timeout)
	defer cl.Close()
	if err := cl.Connect(ctx); err != nil {
		return 0, err
	}
	return cl.pduBytes, nil
}

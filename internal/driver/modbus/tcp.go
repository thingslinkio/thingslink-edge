package modbus

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
)

const (
	mbapHeaderLen = 7
	mbapProtoID   = 0x0000
	maxModbusPDU  = 253
)

// TCPClient implements a pure-Go Modbus TCP client using standard 7-byte MBAP headers
// with monotonically increasing Transaction IDs, strict timeout_ms enforcement, and
// automatic reconnect after connection loss.
type TCPClient struct {
	endpointID string
	address    string
	timeout    time.Duration
	dialFn     func(ctx context.Context, addr string) (net.Conn, error)

	mu     sync.Mutex
	conn   net.Conn
	closed atomic.Bool
	txSeq  atomic.Uint32
}

// NewTCPClient constructs a Modbus TCP client configured from ModbusTCPEndpointEntry.
func NewTCPClient(cfg config.ModbusTCPEndpointEntry) *TCPClient {
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Second
	}
	id := cfg.ID
	if id == "" {
		id = cfg.Address
	}
	return &TCPClient{
		endpointID: id,
		address:    cfg.Address,
		timeout:    timeout,
		dialFn: func(ctx context.Context, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "tcp", addr)
		},
	}
}

// Read executes Modbus TCP read function codes 01/02/03/04.
func (c *TCPClient) Read(ctx context.Context, req api.ReadRequest) (api.ReadResult, error) {
	reqFC, reqPDU, err := EncodeReadPDU(req)
	if err != nil {
		return api.ReadResult{}, err
	}
	start := time.Now()
	respPDU, err := c.transact(ctx, req.SlaveAddress, reqPDU)
	if err != nil {
		return api.ReadResult{}, err
	}
	res, err := DecodeReadResponsePDU(c.endpointID, reqFC, req.Quantity, respPDU)
	if err != nil {
		return api.ReadResult{}, err
	}
	res.Latency = time.Since(start)
	return res, nil
}

// Write executes Modbus TCP write function codes 05/06/0F/10.
func (c *TCPClient) Write(ctx context.Context, req api.WriteRequest) error {
	reqFC, reqPDU, err := EncodeWritePDU(req)
	if err != nil {
		return err
	}
	respPDU, err := c.transact(ctx, req.SlaveAddress, reqPDU)
	if err != nil {
		return err
	}
	return VerifyWriteResponsePDU(c.endpointID, reqFC, reqPDU, respPDU)
}

// Close closes any active TCP connection idempotently.
func (c *TCPClient) Close() error {
	c.closed.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

// BuildMBAPFrame constructs a 7-byte MBAP header + PDU frame.
func BuildMBAPFrame(txID uint16, unitID byte, pdu []byte) []byte {
	frame := make([]byte, mbapHeaderLen+len(pdu))
	binary.BigEndian.PutUint16(frame[0:2], txID)
	binary.BigEndian.PutUint16(frame[2:4], mbapProtoID)
	binary.BigEndian.PutUint16(frame[4:6], uint16(1+len(pdu)))
	frame[6] = unitID
	copy(frame[mbapHeaderLen:], pdu)
	return frame
}

func (c *TCPClient) transact(ctx context.Context, unitID byte, reqPDU []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, wrapContextError(c.endpointID, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return nil, &api.ModbusError{Code: api.ErrCodeIO, BusID: c.endpointID, Message: "tcp client is closed"}
	}

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	// Attempt once on an existing pooled connection; if a stale idle connection fails
	// with a transport I/O error (e.g., peer closed keep-alive socket), reconnect once.
	for attempt := 0; attempt < 2; attempt++ {
		reused := c.conn != nil
		if c.conn == nil {
			dialCtx, cancel := context.WithDeadline(ctx, deadline)
			conn, err := c.dialFn(dialCtx, c.address)
			cancel()
			if err != nil {
				return nil, classifyTransportErr(ctx, c.endpointID, "modbus tcp dial failed", err)
			}
			c.conn = conn
		}

		txID := c.nextTxID()
		reqFrame := BuildMBAPFrame(txID, unitID, reqPDU)
		respPDU, retryableStale, err := c.exchangeOnConnLocked(ctx, c.conn, txID, unitID, reqFrame, deadline)
		if err == nil {
			return respPDU, nil
		}

		// Close broken/desynced socket so subsequent calls reconnect cleanly.
		if !isModbusExceptionOnly(err) {
			_ = c.conn.Close()
			c.conn = nil
		}

		if reused && retryableStale && attempt == 0 && ctx.Err() == nil && time.Now().Before(deadline) {
			continue
		}
		return nil, err
	}
	return nil, &api.ModbusError{Code: api.ErrCodeIO, BusID: c.endpointID, Message: "modbus tcp reconnect exhausted"}
}

func (c *TCPClient) exchangeOnConnLocked(ctx context.Context, conn net.Conn, txID uint16, unitID byte, reqFrame []byte, deadline time.Time) ([]byte, bool, error) {
	_ = conn.SetDeadline(deadline)

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
		_ = conn.SetDeadline(time.Time{})
	}()

	if _, err := writeAll(conn, reqFrame); err != nil {
		return nil, true, classifyTransportErr(ctx, c.endpointID, "modbus tcp write failed", err)
	}

	var hdr [mbapHeaderLen]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		// Immediate EOF on read of header from a previously idle connection is retryable after reconnect.
		retryable := err == io.EOF || err == io.ErrUnexpectedEOF
		return nil, retryable, classifyTransportErr(ctx, c.endpointID, "modbus tcp read mbap header failed", err)
	}

	respTxID := binary.BigEndian.Uint16(hdr[0:2])
	respProtoID := binary.BigEndian.Uint16(hdr[2:4])
	respLen := int(binary.BigEndian.Uint16(hdr[4:6]))
	respUnitID := hdr[6]

	if respProtoID != mbapProtoID {
		return nil, false, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   c.endpointID,
			Message: fmt.Sprintf("invalid MBAP protocol id 0x%04X", respProtoID),
		}
	}
	if respLen < 2 || respLen > 1+maxModbusPDU {
		return nil, false, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   c.endpointID,
			Message: fmt.Sprintf("invalid MBAP length %d", respLen),
		}
	}

	pdu := make([]byte, respLen-1)
	if _, err := io.ReadFull(conn, pdu); err != nil {
		return nil, false, classifyTransportErr(ctx, c.endpointID, "modbus tcp read pdu failed", err)
	}

	if respTxID != txID {
		return nil, false, &api.ModbusError{
			Code:    api.ErrCodeTransactionMismatch,
			BusID:   c.endpointID,
			Message: fmt.Sprintf("MBAP transaction id mismatch: got %d, want %d", respTxID, txID),
		}
	}
	if respUnitID != unitID {
		return nil, false, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   c.endpointID,
			Message: fmt.Sprintf("MBAP unit id mismatch: got %d, want %d", respUnitID, unitID),
		}
	}
	return pdu, false, nil
}

func (c *TCPClient) nextTxID() uint16 {
	for {
		v := uint16(c.txSeq.Add(1))
		if v != 0 {
			return v
		}
	}
}

func isModbusExceptionOnly(err error) bool {
	return api.ErrorCode(err) == api.ErrCodeException
}

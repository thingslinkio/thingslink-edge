package modbus

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
)

// RTUClient implements a pure-Go Modbus RTU master over a physical POSIX serial device
// or an injected io.ReadWriteCloser (e.g., net.Pipe / io.Pipe / Unix PTY).
// Every RTUClient owns an exclusive sync.Mutex to serialize all reads and writes on the
// half-duplex RS485/RS232 bus and enforce inter-frame silence (frame_delay_ms) and timeout_ms.
type RTUClient struct {
	busID      string
	cfg        config.ModbusRTUBusEntry
	timeout    time.Duration
	frameDelay time.Duration
	opener     func() (io.ReadWriteCloser, error)

	mu        sync.Mutex
	port      io.ReadWriteCloser
	lastTxEnd time.Time
	closed    atomic.Bool
}

// NewRTUClient constructs an RTUClient backed by a POSIX serial port opened lazily on first I/O.
func NewRTUClient(cfg config.ModbusRTUBusEntry) *RTUClient {
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Second
	}
	frameDelay := time.Duration(cfg.FrameDelayMs) * time.Millisecond
	if frameDelay < 0 {
		frameDelay = 0
	}
	busID := cfg.ID
	if busID == "" {
		busID = cfg.Device
	}
	return &RTUClient{
		busID:      busID,
		cfg:        cfg,
		timeout:    timeout,
		frameDelay: frameDelay,
		opener: func() (io.ReadWriteCloser, error) {
			return OpenSerial(cfg)
		},
	}
}

// NewRTUClientWithTransport constructs an RTUClient bound to an injected io.ReadWriteCloser
// for deterministic unit and integration testing without real serial hardware.
func NewRTUClientWithTransport(cfg config.ModbusRTUBusEntry, rw io.ReadWriteCloser) *RTUClient {
	c := NewRTUClient(cfg)
	c.opener = nil
	c.port = rw
	return c
}

// Read executes Modbus RTU read function codes 01/02/03/04 under the bus mutex.
func (c *RTUClient) Read(ctx context.Context, req api.ReadRequest) (api.ReadResult, error) {
	reqFC, reqPDU, err := EncodeReadPDU(req)
	if err != nil {
		return api.ReadResult{}, err
	}
	start := time.Now()
	respPDU, err := c.transact(ctx, req.SlaveAddress, reqPDU)
	if err != nil {
		return api.ReadResult{}, err
	}
	res, err := DecodeReadResponsePDU(c.busID, reqFC, req.Quantity, respPDU)
	if err != nil {
		return api.ReadResult{}, err
	}
	res.Latency = time.Since(start)
	return res, nil
}

// Write executes Modbus RTU write function codes 05/06/0F/10 under the bus mutex.
func (c *RTUClient) Write(ctx context.Context, req api.WriteRequest) error {
	reqFC, reqPDU, err := EncodeWritePDU(req)
	if err != nil {
		return err
	}
	respPDU, err := c.transact(ctx, req.SlaveAddress, reqPDU)
	if err != nil {
		return err
	}
	return VerifyWriteResponsePDU(c.busID, reqFC, reqPDU, respPDU)
}

// Close closes the underlying serial port or injected transport idempotently.
func (c *RTUClient) Close() error {
	c.closed.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.port == nil {
		return nil
	}
	err := c.port.Close()
	c.port = nil
	return err
}

func (c *RTUClient) transact(ctx context.Context, slaveAddr byte, reqPDU []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, wrapContextError(c.busID, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return nil, &api.ModbusError{Code: api.ErrCodeIO, BusID: c.busID, Message: "rtu client is closed"}
	}

	// Enforce half-duplex inter-frame silence (frame_delay_ms).
	if !c.lastTxEnd.IsZero() && c.frameDelay > 0 {
		if wait := c.frameDelay - time.Since(c.lastTxEnd); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, wrapContextError(c.busID, ctx.Err())
			case <-timer.C:
			}
		}
	}

	port, err := c.ensurePortLocked()
	if err != nil {
		return nil, &api.ModbusError{Code: api.ErrCodeIO, BusID: c.busID, Message: "open serial transport", Cause: err}
	}

	// Discard stale half-duplex RX noise on physical serial devices before sending.
	if flusher, ok := port.(InputFlusher); ok {
		_ = flusher.FlushInput()
	}

	reqFrame := make([]byte, 0, 1+len(reqPDU)+2)
	reqFrame = append(reqFrame, slaveAddr)
	reqFrame = append(reqFrame, reqPDU...)
	reqFrame = AppendCRC16(reqFrame)

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	var respFrame []byte
	if drw, ok := port.(DeadlineReadWriteCloser); ok {
		respFrame, err = c.exchangeWithDeadline(ctx, drw, reqFrame, deadline)
	} else {
		respFrame, err = c.exchangePlain(ctx, port, reqFrame, deadline)
	}
	c.lastTxEnd = time.Now()
	if err != nil {
		// Reopen physical serial port on fatal I/O errors so hot-unplug/replug recovers cleanly.
		if c.opener != nil && !isProtocolOrTimeoutErr(err) {
			_ = c.port.Close()
			c.port = nil
		}
		return nil, err
	}

	if !VerifyCRC16(respFrame) {
		return nil, &api.ModbusError{
			Code:    api.ErrCodeCRCMismatch,
			BusID:   c.busID,
			Message: "rtu response CRC-16 mismatch",
		}
	}
	if respFrame[0] != slaveAddr {
		return nil, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   c.busID,
			Message: fmt.Sprintf("rtu response slave address 0x%02X does not match request 0x%02X", respFrame[0], slaveAddr),
		}
	}
	return respFrame[1 : len(respFrame)-2], nil
}

func (c *RTUClient) ensurePortLocked() (io.ReadWriteCloser, error) {
	if c.port != nil {
		return c.port, nil
	}
	if c.opener == nil {
		return nil, fmt.Errorf("no serial transport configured")
	}
	p, err := c.opener()
	if err != nil {
		return nil, err
	}
	c.port = p
	return p, nil
}

func (c *RTUClient) exchangeWithDeadline(ctx context.Context, drw DeadlineReadWriteCloser, reqFrame []byte, deadline time.Time) ([]byte, error) {
	_ = drw.SetWriteDeadline(deadline)
	_ = drw.SetReadDeadline(deadline)

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			now := time.Now()
			_ = drw.SetWriteDeadline(now)
			_ = drw.SetReadDeadline(now)
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
		_ = drw.SetWriteDeadline(time.Time{})
		_ = drw.SetReadDeadline(time.Time{})
	}()

	if _, err := writeAll(drw, reqFrame); err != nil {
		return nil, classifyTransportErr(ctx, c.busID, "rtu write failed", err)
	}
	frame, err := readRTUResponseFrame(c.busID, drw)
	if err != nil {
		return nil, classifyTransportErr(ctx, c.busID, "rtu read failed", err)
	}
	return frame, nil
}

func (c *RTUClient) exchangePlain(ctx context.Context, rw io.ReadWriteCloser, reqFrame []byte, deadline time.Time) ([]byte, error) {
	type result struct {
		frame []byte
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		if _, err := writeAll(rw, reqFrame); err != nil {
			ch <- result{err: err}
			return
		}
		frame, err := readRTUResponseFrame(c.busID, rw)
		ch <- result{frame: frame, err: err}
	}()

	rem := time.Until(deadline)
	if rem < 0 {
		rem = 0
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, classifyTransportErr(ctx, c.busID, "rtu exchange failed", res.err)
		}
		return res.frame, nil
	case <-ctx.Done():
		return nil, wrapContextError(c.busID, ctx.Err())
	case <-timer.C:
		return nil, &api.ModbusError{
			Code:    api.ErrCodeTimeout,
			BusID:   c.busID,
			Message: "rtu transaction timed out",
		}
	}
}

// readRTUResponseFrame reads an exact-length Modbus RTU response frame determined by FC:
//   - Exception (fc|0x80): [slave, fc|0x80, excCode, crcLo, crcHi] (5 bytes)
//   - Read (01/02/03/04):  [slave, fc, byteCount, data..., crcLo, crcHi] (5 + byteCount bytes)
//   - Write (05/06/0F/10): [slave, fc, addrHi, addrLo, valOrQtyHi, valOrQtyLo, crcLo, crcHi] (8 bytes)
func readRTUResponseFrame(busID string, r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	fc := hdr[1]

	// Exception response: 2-byte header + 1-byte exception code + 2-byte CRC = 5 bytes.
	if fc&0x80 != 0 {
		frame := make([]byte, 5)
		frame[0] = hdr[0]
		frame[1] = hdr[1]
		if _, err := io.ReadFull(r, frame[2:]); err != nil {
			return nil, err
		}
		return frame, nil
	}

	switch fc {
	case FCReadCoils, FCReadDiscreteInputs, FCReadHoldingRegisters, FCReadInputRegisters:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		byteCount := int(lenBuf[0])
		if byteCount == 0 || byteCount > 252 {
			return nil, &api.ModbusError{
				Code:    api.ErrCodeFrameInvalid,
				BusID:   busID,
				Message: fmt.Sprintf("invalid RTU read byte count %d", byteCount),
			}
		}
		frame := make([]byte, 3+byteCount+2)
		frame[0] = hdr[0]
		frame[1] = hdr[1]
		frame[2] = lenBuf[0]
		if _, err := io.ReadFull(r, frame[3:]); err != nil {
			return nil, err
		}
		return frame, nil

	case FCWriteSingleCoil, FCWriteSingleRegister, FCWriteMultipleCoils, FCWriteMultipleRegisters:
		frame := make([]byte, 8)
		frame[0] = hdr[0]
		frame[1] = hdr[1]
		if _, err := io.ReadFull(r, frame[2:]); err != nil {
			return nil, err
		}
		return frame, nil

	default:
		return nil, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("unrecognized RTU response function code 0x%02X", fc),
		}
	}
}

func writeAll(w io.Writer, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := w.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func wrapContextError(busID string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &api.ModbusError{Code: api.ErrCodeTimeout, BusID: busID, Message: "context deadline exceeded", Cause: err}
	}
	return err
}

func classifyTransportErr(ctx context.Context, busID, msg string, err error) error {
	if err == nil {
		return nil
	}
	var me *api.ModbusError
	if errors.As(err, &me) {
		return me
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &api.ModbusError{Code: api.ErrCodeTimeout, BusID: busID, Message: msg, Cause: err}
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &api.ModbusError{Code: api.ErrCodeTimeout, BusID: busID, Message: msg, Cause: err}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &api.ModbusError{Code: api.ErrCodeTimeout, BusID: busID, Message: msg, Cause: err}
	}
	return &api.ModbusError{Code: api.ErrCodeIO, BusID: busID, Message: msg, Cause: err}
}

func isProtocolOrTimeoutErr(err error) bool {
	var me *api.ModbusError
	if errors.As(err, &me) {
		switch me.Code {
		case api.ErrCodeTimeout, api.ErrCodeCRCMismatch, api.ErrCodeException, api.ErrCodeFrameInvalid, api.ErrCodeInvalidRequest:
			return true
		}
	}
	return errors.Is(err, context.Canceled)
}

// Helper ensuring binary package stays referenced for clear ADU assertions if needed.
var _ = binary.LittleEndian

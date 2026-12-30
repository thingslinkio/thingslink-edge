package dlt645

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/driver/modbus"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

// TransportOpener opens a byte stream (POSIX serial port, TCP socket, or test pipe) for DL/T 645-2007 I/O.
type TransportOpener func(ctx context.Context) (io.ReadWriteCloser, error)

// Connector implements api.Connector for national standard DL/T 645-2007 electricity meters
// over RS485 serial (reusing L1 pure-Go serial_posix) or transparent TCP serial servers.
type Connector struct {
	cfg     canonical.Connector
	opener  TransportOpener
	onError func(errCode string)
	logger  *slog.Logger

	timeout       time.Duration
	preambleBytes int

	ioMu       sync.Mutex
	transport  io.ReadWriteCloser
	runMu      sync.Mutex
	running    bool
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	generation uint64
	emit       api.SampleHandler

	healthMu     sync.RWMutex
	errorCount   atomic.Uint64
	lastError    string
	lastErrorAt  time.Time
	lastSampleAt time.Time
}

// NewConnector creates a DL/T 645-2007 connector from a validated canonical.Connector config.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithOpener(cfg, nil, onError, logger)
}

// NewConnectorWithOpener allows injecting a custom TransportOpener (e.g. virtual pipe/PTY) in tests.
func NewConnectorWithOpener(cfg canonical.Connector, opener TransportOpener, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "DLT645_2007" {
		return nil, fmt.Errorf("expected connectorType DLT645_2007, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}
	timeout := 1500 * time.Millisecond
	if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*valid.Endpoint.TimeoutMs) * time.Millisecond
	}
	preamble := 4
	if valid.Endpoint.PreambleBytes != nil {
		preamble = *valid.Endpoint.PreambleBytes
	}
	if opener == nil {
		opener = defaultTransportOpener(valid.Endpoint, timeout)
	}
	return &Connector{
		cfg:           valid,
		opener:        opener,
		onError:       onError,
		logger:        logger,
		timeout:       timeout,
		preambleBytes: preamble,
	}, nil
}

func defaultTransportOpener(ep canonical.ConnectorEndpoint, timeout time.Duration) TransportOpener {
	if ep.Transport != nil && *ep.Transport == "TCP" {
		addr := net.JoinHostPort(*ep.Host, fmt.Sprintf("%d", *ep.Port))
		return func(ctx context.Context) (io.ReadWriteCloser, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	dataBits := 8
	if ep.DataBits != nil {
		dataBits = *ep.DataBits
	}
	parity := "E"
	if ep.Parity != nil {
		parity = *ep.Parity
	}
	stopBits := 1
	if ep.StopBits != nil {
		stopBits = *ep.StopBits
	}
	busCfg := config.ModbusRTUBusEntry{
		ID:        "dlt645",
		Device:    *ep.SerialDevice,
		BaudRate:  *ep.BaudRate,
		DataBits:  dataBits,
		Parity:    parity,
		StopBits:  stopBits,
		TimeoutMs: int(timeout.Milliseconds()),
	}
	return func(_ context.Context) (io.ReadWriteCloser, error) {
		return modbus.OpenSerial(busCfg)
	}
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// Start begins periodic polling of all configured DL/T 645-2007 meter DIs.
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	if c.running {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.running = true
	c.generation = generation
	c.emit = emit

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.pollLoop(runCtx)
	}()
	return nil
}

// Write is not supported on read-only DL/T 645-2007 polling mappings in Wave L2-A.
func (c *Connector) Write(_ context.Context, _ api.WriteCommand) error {
	return fmt.Errorf("DLT645_2007 connector does not support property write commands")
}

// Stop stops polling and closes the underlying serial/TCP transport.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.running = false
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	c.closeTransport()

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

// Health returns thread-safe health status for this connector.
func (c *Connector) Health() api.ConnectorHealth {
	c.runMu.Lock()
	running := c.running
	c.runMu.Unlock()

	c.healthMu.RLock()
	defer c.healthMu.RUnlock()
	return api.ConnectorHealth{
		ID:           c.cfg.ConnectorID,
		Name:         c.cfg.Name,
		Type:         c.cfg.ConnectorType,
		Running:      running,
		ErrorCount:   c.errorCount.Load(),
		LastError:    c.lastError,
		LastErrorAt:  c.lastErrorAt,
		LastSampleAt: c.lastSampleAt,
	}
}

func (c *Connector) pollLoop(ctx context.Context) {
	interval := time.Duration(c.cfg.PollIntervalMs) * time.Millisecond
	if interval < 200*time.Millisecond {
		interval = 200 * time.Millisecond
	}
	c.pollOnce(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pollOnce(ctx)
		}
	}
}

func (c *Connector) pollOnce(ctx context.Context) {
	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, m := range c.cfg.Mappings {
		if ctx.Err() != nil {
			return
		}
		if m.MeterAddress == nil || m.DIHex == nil {
			continue
		}
		frame, err := c.exchangeRead(ctx, *m.MeterAddress, *m.DIHex)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.recordErr("DLT645_POLL_FAILED", err)
			continue
		}
		if frame.ExceptionReply {
			c.recordErr("DLT645_EXCEPTION_REPLY", fmt.Errorf("meter %s DI %s exception 0x%02X", *m.MeterAddress, *m.DIHex, frame.ExceptionCode))
			continue
		}

		var rawInput any
		if frame.NumericValue != nil {
			rawInput = frame.NumericValue
		} else {
			rawInput = hex.EncodeToString(frame.RawPayload)
		}
		steps := append([]canonical.ConverterStep(nil), m.Converters...)
		if m.Scale != nil || m.Offset != nil {
			sc := "1"
			if m.Scale != nil {
				sc = *m.Scale
			}
			off := "0"
			if m.Offset != nil {
				off = *m.Offset
			}
			steps = append(steps, canonical.ConverterStep{
				ConverterType: "SCALE_OFFSET",
				Scale:         &sc,
				Offset:        &off,
			})
		}
		val, err := converter.Pipeline(rawInput, steps)
		if err != nil {
			c.recordErr("DLT645_CONVERT_FAILED", err)
			continue
		}
		mv := "1.0.0"
		if m.ModelVersion != nil && *m.ModelVersion != "" {
			mv = *m.ModelVersion
		}
		gk := groupKey{subDeviceKey: m.SubDeviceKey, modelVersion: mv}
		props, ok := grouped[gk]
		if !ok {
			props = make(map[string]json.RawMessage)
			grouped[gk] = props
		}
		props[m.PropertyKey] = val
	}

	now := time.Now().UTC()
	for gk, props := range grouped {
		if len(props) == 0 {
			continue
		}
		c.healthMu.Lock()
		c.lastSampleAt = now
		c.healthMu.Unlock()
		if c.emit != nil {
			c.emit(ctx, api.PointSample{
				ConnectorID:   c.cfg.ConnectorID,
				ConnectorType: c.cfg.ConnectorType,
				SubDeviceKey:  gk.subDeviceKey,
				ModelVersion:  gk.modelVersion,
				Properties:    props,
				ObservedAt:    now,
				Generation:    c.generation,
			})
		}
	}
}

func (c *Connector) exchangeRead(ctx context.Context, meterAddr, diHex string) (DecodedFrame, error) {
	reqBytes, err := EncodeReadFrame(meterAddr, diHex, c.preambleBytes)
	if err != nil {
		return DecodedFrame{}, err
	}

	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	tr, err := c.ensureTransportLocked(ctx)
	if err != nil {
		return DecodedFrame{}, err
	}
	if flusher, ok := tr.(modbus.InputFlusher); ok {
		_ = flusher.FlushInput()
	}

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, has := ctx.Deadline(); has && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if drwc, ok := tr.(modbus.DeadlineReadWriteCloser); ok {
		_ = drwc.SetWriteDeadline(deadline)
		_ = drwc.SetReadDeadline(deadline)
	}

	if _, err := tr.Write(reqBytes); err != nil {
		c.resetTransportLocked()
		return DecodedFrame{}, fmt.Errorf("write dlt645 request: %w", err)
	}

	buf := make([]byte, 0, 128)
	tmp := make([]byte, 128)
	for {
		n, err := tr.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > MaxFrameBytes*2 {
				c.resetTransportLocked()
				return DecodedFrame{}, &FrameError{"DLT645_RX_OVERFLOW", "receive buffer overflow"}
			}
			frames, _ := SplitFrames(buf)
			if len(frames) > 0 {
				decoded, decErr := Decode(frames[0])
				if decErr != nil {
					return DecodedFrame{}, decErr
				}
				if meterAddr != "AAAAAAAAAAAA" && decoded.MeterAddress != meterAddr {
					return DecodedFrame{}, fmt.Errorf("unexpected meter address %s (want %s)", decoded.MeterAddress, meterAddr)
				}
				if !decoded.ExceptionReply && decoded.DIHex != diHex {
					return DecodedFrame{}, fmt.Errorf("unexpected DI %s (want %s)", decoded.DIHex, diHex)
				}
				return decoded, nil
			}
		}
		if err != nil {
			c.resetTransportLocked()
			if errors.Is(err, io.EOF) {
				return DecodedFrame{}, fmt.Errorf("dlt645 transport closed before complete reply")
			}
			return DecodedFrame{}, fmt.Errorf("read dlt645 reply: %w", err)
		}
	}
}

func (c *Connector) ensureTransportLocked(ctx context.Context) (io.ReadWriteCloser, error) {
	if c.transport != nil {
		return c.transport, nil
	}
	tr, err := c.opener(ctx)
	if err != nil {
		return nil, err
	}
	c.transport = tr
	return tr, nil
}

func (c *Connector) resetTransportLocked() {
	if c.transport != nil {
		_ = c.transport.Close()
		c.transport = nil
	}
}

func (c *Connector) closeTransport() {
	c.ioMu.Lock()
	c.resetTransportLocked()
	c.ioMu.Unlock()
}

func (c *Connector) recordErr(code string, err error) {
	c.errorCount.Add(1)
	c.healthMu.Lock()
	c.lastError = err.Error()
	c.lastErrorAt = time.Now().UTC()
	c.healthMu.Unlock()
	if c.onError != nil {
		c.onError(code)
	}
}

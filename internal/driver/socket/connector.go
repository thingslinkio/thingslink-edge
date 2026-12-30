package socket

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

const (
	// MaxTCPServerConnections bounds concurrent TCP_SERVER peers to prevent FD exhaustion / Slowloris.
	MaxTCPServerConnections = 64
)

// Connector implements a pure-Go Raw TCP/UDP Socket southbound connector supporting
// TCP_SERVER (<= 64 concurrent conns + idle read timeout), TCP_CLIENT (exponential backoff reconnect),
// and UDP_SERVER, with 5 bounded framing modes (<= 16 KiB hard cap) and Converter pipeline.
type Connector struct {
	cfg     canonical.Connector
	onError func(errCode string)
	logger  *slog.Logger

	mode           string
	listenAddr     string
	remoteAddr     string
	timeout        time.Duration
	frameSpec      FrameSpec
	maxServerConns int
	writeMap       map[string]canonical.ConnectorMapping

	connMu      sync.Mutex
	activeConns map[net.Conn]struct{}
	udpConn     net.PacketConn
	lastUDPPeer net.Addr

	runMu      sync.Mutex
	running    bool
	cancel     context.CancelFunc
	listener   net.Listener
	boundAddr  string
	wg         sync.WaitGroup
	generation uint64
	emit       api.SampleHandler

	healthMu     sync.RWMutex
	errorCount   atomic.Uint64
	lastError    string
	lastErrorAt  time.Time
	lastSampleAt time.Time
}

// NewConnector builds a validated RAW_SOCKET connector.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "RAW_SOCKET" {
		return nil, fmt.Errorf("expected connectorType RAW_SOCKET, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}

	mode := *valid.Endpoint.Mode
	frameMode := *valid.Endpoint.FrameMode
	maxFrame := 4096
	if valid.Endpoint.MaxFrameBytes != nil && *valid.Endpoint.MaxFrameBytes > 0 {
		maxFrame = *valid.Endpoint.MaxFrameBytes
	}
	if maxFrame > HardMaxFrameBytes {
		maxFrame = HardMaxFrameBytes
	}

	spec := FrameSpec{
		Mode:          frameMode,
		MaxFrameBytes: maxFrame,
	}
	if frameMode == "DELIMITER" {
		delim, err := hex.DecodeString(*valid.Endpoint.DelimiterHex)
		if err != nil || len(delim) == 0 {
			return nil, fmt.Errorf("invalid delimiterHex: %w", err)
		}
		spec.Delimiter = delim
	}
	if frameMode == "FIXED_LENGTH" && valid.Endpoint.FixedFrameBytes != nil {
		spec.FixedFrameBytes = *valid.Endpoint.FixedFrameBytes
	}

	timeout := 10 * time.Second
	if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*valid.Endpoint.TimeoutMs) * time.Millisecond
	}

	c := &Connector{
		cfg:            valid,
		onError:        onError,
		logger:         logger,
		mode:           mode,
		timeout:        timeout,
		frameSpec:      spec,
		maxServerConns: MaxTCPServerConnections,
		writeMap:       make(map[string]canonical.ConnectorMapping),
		activeConns:    make(map[net.Conn]struct{}),
	}
	if valid.Endpoint.ListenAddr != nil {
		c.listenAddr = *valid.Endpoint.ListenAddr
	}
	if valid.Endpoint.Host != nil && valid.Endpoint.Port != nil {
		c.remoteAddr = net.JoinHostPort(*valid.Endpoint.Host, strconv.Itoa(*valid.Endpoint.Port))
	}
	for _, m := range valid.Mappings {
		if m.Writable {
			c.writeMap[m.SubDeviceKey+"\x00"+m.PropertyKey] = m
		}
	}
	return c, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// BoundAddr returns the resolved listen address in TCP_SERVER or UDP_SERVER mode (useful with :0 in tests).
func (c *Connector) BoundAddr() string {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	return c.boundAddr
}

// ActiveConnCount returns the number of currently active TCP peer connections.
func (c *Connector) ActiveConnCount() int {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return len(c.activeConns)
}

// Start launches the TCP_SERVER listener, TCP_CLIENT reconnect loop, or UDP_SERVER socket.
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	if c.running {
		c.runMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.generation = generation
	c.emit = emit

	switch c.mode {
	case "TCP_SERVER":
		ln, err := net.Listen("tcp", c.listenAddr)
		if err != nil {
			cancel()
			c.runMu.Unlock()
			return fmt.Errorf("RAW_SOCKET TCP_SERVER listen %s: %w", c.listenAddr, err)
		}
		c.listener = ln
		c.boundAddr = ln.Addr().String()
		c.running = true
		c.cancel = cancel
		c.wg.Add(1)
		c.runMu.Unlock()
		go c.serveTCP(runCtx, ln, generation, emit)
		return nil

	case "UDP_SERVER":
		pc, err := net.ListenPacket("udp", c.listenAddr)
		if err != nil {
			cancel()
			c.runMu.Unlock()
			return fmt.Errorf("RAW_SOCKET UDP_SERVER listen %s: %w", c.listenAddr, err)
		}
		c.connMu.Lock()
		c.udpConn = pc
		c.connMu.Unlock()
		c.boundAddr = pc.LocalAddr().String()
		c.running = true
		c.cancel = cancel
		c.wg.Add(1)
		c.runMu.Unlock()
		go c.serveUDP(runCtx, pc, generation, emit)
		return nil

	case "TCP_CLIENT":
		c.running = true
		c.cancel = cancel
		c.wg.Add(1)
		c.runMu.Unlock()
		go c.runTCPClient(runCtx, generation, emit)
		return nil

	default:
		cancel()
		c.runMu.Unlock()
		return fmt.Errorf("unsupported RAW_SOCKET mode %q", c.mode)
	}
}

// Stop closes listeners, peer sockets, and waits for all goroutines to exit cleanly.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	if !c.running {
		c.runMu.Unlock()
		return nil
	}
	c.running = false
	cancel := c.cancel
	c.cancel = nil
	ln := c.listener
	c.listener = nil
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	c.connMu.Lock()
	for conn := range c.activeConns {
		_ = conn.Close()
	}
	if c.udpConn != nil {
		_ = c.udpConn.Close()
		c.udpConn = nil
	}
	c.connMu.Unlock()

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

// Health returns thread-safe health status for this RAW_SOCKET connector.
func (c *Connector) Health() api.ConnectorHealth {
	c.runMu.Lock()
	running := c.running
	c.runMu.Unlock()

	c.healthMu.RLock()
	lastErr := c.lastError
	lastErrAt := c.lastErrorAt
	lastSampleAt := c.lastSampleAt
	c.healthMu.RUnlock()

	return api.ConnectorHealth{
		ID:           c.cfg.ConnectorID,
		Name:         c.cfg.Name,
		Type:         c.cfg.ConnectorType,
		Running:      running,
		ErrorCount:   c.errorCount.Load(),
		LastError:    lastErr,
		LastErrorAt:  lastErrAt,
		LastSampleAt: lastSampleAt,
	}
}

// Write sends a writePayloadHex frame (or JSON value bytes) over active TCP connections or last UDP peer.
func (c *Connector) Write(ctx context.Context, cmd api.WriteCommand) error {
	m, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok {
		return fmt.Errorf("RAW_SOCKET mapping for %s.%s is not writable", cmd.SubDeviceKey, cmd.PropertyKey)
	}

	var payload []byte
	if m.WritePayloadHex != nil && *m.WritePayloadHex != "" {
		dec, err := hex.DecodeString(*m.WritePayloadHex)
		if err != nil {
			return fmt.Errorf("decode writePayloadHex: %w", err)
		}
		payload = dec
	} else {
		payload = append([]byte(nil), cmd.Value...)
		if c.frameSpec.Mode == "DELIMITER" && len(c.frameSpec.Delimiter) > 0 {
			payload = append(payload, c.frameSpec.Delimiter...)
		}
	}

	dl := time.Now().Add(c.timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}

	if c.mode == "UDP_SERVER" {
		c.connMu.Lock()
		pc := c.udpConn
		peer := c.lastUDPPeer
		c.connMu.Unlock()
		if pc == nil || peer == nil {
			return fmt.Errorf("RAW_SOCKET UDP_SERVER has no peer address yet")
		}
		_ = pc.SetWriteDeadline(dl)
		_, err := pc.WriteTo(payload, peer)
		return err
	}

	c.connMu.Lock()
	targets := make([]net.Conn, 0, len(c.activeConns))
	for conn := range c.activeConns {
		targets = append(targets, conn)
	}
	c.connMu.Unlock()
	if len(targets) == 0 {
		return fmt.Errorf("RAW_SOCKET has no active TCP peer connection")
	}

	var errs []error
	for _, conn := range targets {
		_ = conn.SetWriteDeadline(dl)
		if _, err := conn.Write(payload); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Connector) serveTCP(ctx context.Context, ln net.Listener, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	stopCancel := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopCancel()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.recordErr("SOCKET_ACCEPT_ERROR", err)
			return
		}

		c.connMu.Lock()
		if len(c.activeConns) >= c.maxServerConns {
			c.connMu.Unlock()
			_ = conn.Close()
			c.recordErr("SOCKET_MAX_CONNECTIONS_EXCEEDED", fmt.Errorf("rejected peer %s: active=%d limit=%d", conn.RemoteAddr(), c.maxServerConns, c.maxServerConns))
			continue
		}
		c.activeConns[conn] = struct{}{}
		c.connMu.Unlock()

		c.wg.Add(1)
		go c.handleTCPConn(ctx, conn, generation, emit)
	}
}

func (c *Connector) runTCPClient(ctx context.Context, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	backoff := 200 * time.Millisecond
	const maxBackoff = 10 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		dialer := net.Dialer{Timeout: c.timeout}
		conn, err := dialer.DialContext(ctx, "tcp", c.remoteAddr)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.recordErr("SOCKET_DIAL_ERROR", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = 200 * time.Millisecond
		c.connMu.Lock()
		c.activeConns[conn] = struct{}{}
		c.connMu.Unlock()

		c.readTCPConnLoop(ctx, conn, generation, emit)

		c.connMu.Lock()
		delete(c.activeConns, conn)
		c.connMu.Unlock()
		_ = conn.Close()
	}
}

func (c *Connector) handleTCPConn(ctx context.Context, conn net.Conn, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	defer func() {
		c.connMu.Lock()
		delete(c.activeConns, conn)
		c.connMu.Unlock()
		_ = conn.Close()
	}()
	c.readTCPConnLoop(ctx, conn, generation, emit)
}

func (c *Connector) readTCPConnLoop(ctx context.Context, conn net.Conn, generation uint64, emit api.SampleHandler) {
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	reader := bufio.NewReaderSize(conn, min(4096, c.frameSpec.MaxFrameBytes+64))
	for {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(c.timeout))
		frame, err := ReadStreamFrame(reader, c.frameSpec)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, ErrFrameTooLarge) {
				c.recordErr("SOCKET_FRAME_TOO_LARGE", err)
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				c.recordErr("SOCKET_READ_TIMEOUT", err)
				return
			}
			c.recordErr("SOCKET_READ_ERROR", err)
			return
		}
		c.processFrame(ctx, frame, generation, emit)
	}
}

func (c *Connector) serveUDP(ctx context.Context, pc net.PacketConn, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	stopCancel := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stopCancel()

	// Allocate maxFrameBytes+1 so we can detect and drop oversized datagrams cleanly.
	buf := make([]byte, c.frameSpec.MaxFrameBytes+1)
	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.recordErr("SOCKET_UDP_READ_ERROR", err)
			continue
		}
		if n > c.frameSpec.MaxFrameBytes {
			c.recordErr("SOCKET_FRAME_TOO_LARGE", fmt.Errorf("UDP datagram from %s exceeded maxFrameBytes %d", addr, c.frameSpec.MaxFrameBytes))
			continue
		}
		c.connMu.Lock()
		c.lastUDPPeer = addr
		c.connMu.Unlock()

		frame := make([]byte, n)
		copy(frame, buf[:n])
		c.processFrame(ctx, frame, generation, emit)
	}
}

func (c *Connector) processFrame(ctx context.Context, frame []byte, generation uint64, emit api.SampleHandler) {
	now := time.Now().UTC()
	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, m := range c.cfg.Mappings {
		outJSON, err := converter.Pipeline(frame, m.Converters)
		if err != nil {
			// A frame might only match a subset of regex/jsonpath mappings; record error only when all fail.
			continue
		}
		mv := "1.0.0"
		if m.ModelVersion != nil && *m.ModelVersion != "" {
			mv = *m.ModelVersion
		}
		gk := groupKey{subDeviceKey: m.SubDeviceKey, modelVersion: mv}
		if grouped[gk] == nil {
			grouped[gk] = make(map[string]json.RawMessage)
		}
		grouped[gk][m.PropertyKey] = outJSON
	}

	if len(grouped) == 0 {
		c.recordErr("SOCKET_CONVERTER_NO_MATCH", fmt.Errorf("frame (%d bytes) matched 0 mappings", len(frame)))
		return
	}

	for gk, props := range grouped {
		if len(props) == 0 {
			continue
		}
		c.healthMu.Lock()
		c.lastSampleAt = now
		c.healthMu.Unlock()
		if emit != nil {
			emit(ctx, api.PointSample{
				ConnectorID:   c.cfg.ConnectorID,
				ConnectorType: c.cfg.ConnectorType,
				SubDeviceKey:  gk.subDeviceKey,
				ModelVersion:  gk.modelVersion,
				Properties:    props,
				ObservedAt:    now,
				Generation:    generation,
			})
		}
	}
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
	c.logger.Warn("raw socket connector error", "connectorId", c.cfg.ConnectorID, "code", code, "error", err)
}

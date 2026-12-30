package hj212

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

const (
	maxServerConnections = 32
	connReadIdleTimeout  = 5 * time.Minute
)

// Connector implements api.Connector for HJ 212-2017 environmental telemetry concentrators
// over TCP_SERVER (passive) or TCP_CLIENT (active), with constant-time PW validation and CN=9014 auto-ack.
type Connector struct {
	cfg            canonical.Connector
	secretsBaseDir string
	onError        func(errCode string)
	logger         *slog.Logger

	expectedPW secrets.SecretString
	hasPW      bool
	autoAck    bool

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

// NewConnector constructs an HJ 212-2017 connector resolving optional secretRef from /etc/thingslink-edge/secrets.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithSecretsDir(cfg, "", onError, logger)
}

// NewConnectorWithSecretsDir allows injecting a custom secrets base directory in tests.
func NewConnectorWithSecretsDir(cfg canonical.Connector, secretsBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "HJ212_2017" {
		return nil, fmt.Errorf("expected connectorType HJ212_2017, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}
	c := &Connector{
		cfg:            valid,
		secretsBaseDir: secretsBaseDir,
		onError:        onError,
		logger:         logger,
		autoAck:        valid.Endpoint.AutoAck == nil || *valid.Endpoint.AutoAck,
	}
	if valid.Endpoint.SecretRef != nil {
		sec, err := secrets.ResolveSecretRefWithBaseDir(*valid.Endpoint.SecretRef, secretsBaseDir)
		if err != nil {
			return nil, fmt.Errorf("resolve HJ212 secretRef: %w", err)
		}
		c.expectedPW = sec
		c.hasPW = true
	}
	return c, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// BoundAddr returns the actual TCP listen address in TCP_SERVER mode (useful when listening on :0).
func (c *Connector) BoundAddr() string {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	return c.boundAddr
}

// Start opens the TCP listener (TCP_SERVER) or connects outbound (TCP_CLIENT).
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	if c.running {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.generation = generation
	c.emit = emit

	if *c.cfg.Endpoint.Mode == "TCP_SERVER" {
		ln, err := net.Listen("tcp", *c.cfg.Endpoint.ListenAddr)
		if err != nil {
			cancel()
			return fmt.Errorf("hj212 tcp listen %s: %w", *c.cfg.Endpoint.ListenAddr, err)
		}
		c.listener = ln
		c.boundAddr = ln.Addr().String()
		c.cancel = cancel
		c.running = true

		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.acceptLoop(runCtx, ln)
		}()
		return nil
	}

	c.cancel = cancel
	c.running = true
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.clientLoop(runCtx)
	}()
	return nil
}

func (c *Connector) Write(_ context.Context, _ api.WriteCommand) error {
	return fmt.Errorf("HJ212_2017 connector does not support property write commands")
}

// Stop closes the TCP listener/connections and waits for handlers to exit.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.running = false
	ln := c.listener
	c.listener = nil
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}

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

func (c *Connector) acceptLoop(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, maxServerConnections)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.recordErr("HJ212_ACCEPT_ERROR", err)
			continue
		}
		select {
		case sem <- struct{}{}:
			c.wg.Add(1)
			go func(nc net.Conn) {
				defer c.wg.Done()
				defer func() { <-sem }()
				c.handleConn(ctx, nc)
			}(conn)
		default:
			_ = conn.Close()
			c.recordErr("HJ212_CONN_LIMIT", fmt.Errorf("exceeded max concurrent HJ212 TCP connections"))
		}
	}
}

func (c *Connector) clientLoop(ctx context.Context) {
	addr := net.JoinHostPort(*c.cfg.Endpoint.Host, fmt.Sprintf("%d", *c.cfg.Endpoint.Port))
	timeout := 5 * time.Second
	if c.cfg.Endpoint.TimeoutMs != nil && *c.cfg.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*c.cfg.Endpoint.TimeoutMs) * time.Millisecond
	}
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.recordErr("HJ212_DIAL_ERROR", err)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 500 * time.Millisecond
		c.handleConn(ctx, conn)
	}
}

func (c *Connector) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	splitter := NewBoundedSplitter()
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(connReadIdleTimeout))
		n, err := conn.Read(buf)
		if n > 0 {
			frames, splitErr := splitter.Feed(buf[:n])
			if splitErr != nil {
				c.recordErr("HJ212_STREAM_OVERFLOW", splitErr)
				return
			}
			for _, rawFrame := range frames {
				c.processFrame(ctx, conn, rawFrame)
			}
		}
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			c.recordErr("HJ212_READ_ERROR", err)
			return
		}
	}
}

func (c *Connector) processFrame(ctx context.Context, conn net.Conn, rawFrame []byte) {
	frame, err := Decode(rawFrame)
	if err != nil {
		c.recordErr("HJ212_INVALID_FRAME", err)
		return
	}
	// Verify MN if pinned.
	if c.cfg.Endpoint.MN != nil && frame.MN != *c.cfg.Endpoint.MN {
		c.recordErr("HJ212_MN_MISMATCH", fmt.Errorf("unexpected MN %s", frame.MN))
		return
	}
	// Constant-time PW verification (NEVER log PW plaintext).
	if c.hasPW {
		expected := []byte(c.expectedPW.Value())
		actual := []byte(frame.PW)
		if subtle.ConstantTimeCompare(expected, actual) != 1 {
			c.recordErr("HJ212_PW_MISMATCH", fmt.Errorf("HJ212 access password authentication failed for MN=%s", frame.MN))
			return
		}
	}

	// Send CN=9014 ack when requested and enabled.
	if c.autoAck && frame.AckRequested && frame.QN != "" {
		ackPW := frame.PW
		if c.hasPW {
			ackPW = c.expectedPW.Value()
		}
		if ackPW == "" {
			ackPW = "123456"
		}
		ackST := "91"
		if ackStr, err := EncodeDataAckFrame(frame.QN, ackST, ackPW, frame.MN); err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, wErr := conn.Write([]byte(ackStr)); wErr != nil {
				c.recordErr("HJ212_ACK_WRITE_FAILED", wErr)
			}
		}
	}

	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, m := range c.cfg.Mappings {
		if m.FactorCode == nil {
			continue
		}
		suffix := "Rtd"
		if m.MetricSuffix != nil && *m.MetricSuffix != "" {
			suffix = *m.MetricSuffix
		}
		var rawInput any
		var found bool
		if suffix == "Flag" {
			if fl, ok := frame.FactorFlags[*m.FactorCode]; ok {
				rawInput = fl
				found = true
			}
		} else {
			metricKey := *m.FactorCode + "-" + suffix
			if rat, ok := frame.NumericMetrics[metricKey]; ok {
				rawInput = rat
				found = true
			} else if sc, ok := frame.CPScalars[metricKey]; ok {
				rawInput = sc
				found = true
			}
		}
		if !found {
			continue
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
			c.recordErr("HJ212_CONVERT_FAILED", err)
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

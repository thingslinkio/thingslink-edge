package s7

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

type parsedMapping struct {
	cfg       canonical.ConnectorMapping
	addr      Address
	dataType  string
	readBytes uint16
}

// Connector implements a pure-Go Siemens S7 (RFC 1006/COTP/S7comm) southbound connector.
type Connector struct {
	cfg          canonical.Connector
	onError      func(errCode string)
	logger       *slog.Logger
	client       *Client
	pollInterval time.Duration

	mappings []parsedMapping
	writeMap map[string]parsedMapping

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

// NewConnector builds a validated Siemens S7 connector.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "SIEMENS_S7" {
		return nil, fmt.Errorf("expected connectorType SIEMENS_S7, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}

	port := 102
	if valid.Endpoint.Port != nil && *valid.Endpoint.Port > 0 {
		port = *valid.Endpoint.Port
	}
	rack := 0
	if valid.Endpoint.Rack != nil {
		rack = *valid.Endpoint.Rack
	}
	slot := 1
	if valid.Endpoint.Slot != nil {
		slot = *valid.Endpoint.Slot
	}
	plcModel := "S7_1200"
	if valid.Endpoint.PLCModel != nil {
		plcModel = *valid.Endpoint.PLCModel
	}
	timeout := 3 * time.Second
	if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*valid.Endpoint.TimeoutMs) * time.Millisecond
	}

	c := &Connector{
		cfg:          valid,
		onError:      onError,
		logger:       logger,
		client:       NewClient(*valid.Endpoint.Host, port, rack, slot, plcModel, timeout),
		pollInterval: time.Duration(valid.PollIntervalMs) * time.Millisecond,
		writeMap:     make(map[string]parsedMapping),
	}

	c.mappings = make([]parsedMapping, 0, len(valid.Mappings))
	for i, m := range valid.Mappings {
		if m.S7Address == nil {
			return nil, fmt.Errorf("mappings[%d]: s7Address is required", i)
		}
		addr, err := ParseAddress(*m.S7Address)
		if err != nil {
			return nil, fmt.Errorf("mappings[%d]: %w", i, err)
		}
		dt := DefaultDataType(addr)
		if m.DataType != nil && *m.DataType != "" {
			dt = *m.DataType
		}
		reqBytes, err := RequiredBytes(dt)
		if err != nil {
			return nil, fmt.Errorf("mappings[%d]: %w", i, err)
		}
		pm := parsedMapping{cfg: m, addr: addr, dataType: dt, readBytes: reqBytes}
		c.mappings = append(c.mappings, pm)
		if m.Writable {
			c.writeMap[m.SubDeviceKey+"\x00"+m.PropertyKey] = pm
		}
	}

	return c, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// Start starts the S7 polling loop.
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	if c.running {
		c.runMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.running = true
	c.cancel = cancel
	c.generation = generation
	c.emit = emit
	c.wg.Add(1)
	c.runMu.Unlock()

	go c.pollLoop(runCtx, generation, emit)
	return nil
}

// Stop cancels polling and closes the TCP connection.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	if !c.running {
		c.runMu.Unlock()
		return c.client.Close()
	}
	c.running = false
	cancel := c.cancel
	c.cancel = nil
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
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
	return c.client.Close()
}

// Health returns thread-safe health status.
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

// Write encodes and writes a property value to the mapped S7 PLC address.
func (c *Connector) Write(ctx context.Context, cmd api.WriteCommand) error {
	pm, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok {
		return fmt.Errorf("SIEMENS_S7 mapping for %s.%s is not writable", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	encoded, err := EncodeValue(pm.dataType, cmd.Value)
	if err != nil {
		c.recordErr("S7_ENCODE_ERROR", err)
		return err
	}
	if err := c.client.WriteArea(ctx, pm.addr, encoded); err != nil {
		c.recordErr("S7_WRITE_ERROR", err)
		return err
	}
	return nil
}

func (c *Connector) pollLoop(ctx context.Context, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	c.pollOnce(ctx, generation, emit)

	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pollOnce(ctx, generation, emit)
		}
	}
}

func (c *Connector) pollOnce(ctx context.Context, generation uint64, emit api.SampleHandler) {
	now := time.Now().UTC()
	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, pm := range c.mappings {
		if ctx.Err() != nil {
			return
		}
		raw, err := c.client.ReadArea(ctx, pm.addr, pm.readBytes)
		if err != nil {
			c.recordErr("S7_READ_ERROR", err)
			continue
		}
		val, err := DecodeValue(pm.dataType, pm.addr, raw)
		if err != nil {
			c.recordErr("S7_DECODE_ERROR", err)
			continue
		}
		outJSON, err := converter.Pipeline(val, pm.cfg.Converters)
		if err != nil {
			c.recordErr("S7_CONVERTER_ERROR", err)
			continue
		}
		mv := "1.0.0"
		if pm.cfg.ModelVersion != nil && *pm.cfg.ModelVersion != "" {
			mv = *pm.cfg.ModelVersion
		}
		gk := groupKey{subDeviceKey: pm.cfg.SubDeviceKey, modelVersion: mv}
		if grouped[gk] == nil {
			grouped[gk] = make(map[string]json.RawMessage)
		}
		grouped[gk][pm.cfg.PropertyKey] = outJSON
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
	c.logger.Warn("s7 connector error", "connectorId", c.cfg.ConnectorID, "code", code, "error", err)
}

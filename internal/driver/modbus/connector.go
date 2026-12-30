package modbus

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

// Connector adapts L2 EDGE_CONNECTORS (MODBUS_RTU / MODBUS_TCP) onto L1 RTUClient/TCPClient
// while exposing the protocol-agnostic api.Connector interface to ConnectorHub.
type Connector struct {
	cfg     canonical.Connector
	client  api.ModbusClient
	onError func(errCode string)
	logger  *slog.Logger

	writeMap map[string]canonical.ConnectorMapping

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

// NewConnector constructs an L2 MODBUS_RTU or MODBUS_TCP Connector reusing L1 pure-Go Modbus clients.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithClient(cfg, nil, onError, logger)
}

// NewConnectorWithClient allows injecting a mock or virtual ModbusClient in tests.
func NewConnectorWithClient(cfg canonical.Connector, client api.ModbusClient, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "MODBUS_RTU" && valid.ConnectorType != "MODBUS_TCP" {
		return nil, fmt.Errorf("expected MODBUS_RTU or MODBUS_TCP, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}
	if client == nil {
		timeoutMs := 1500
		if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
			timeoutMs = *valid.Endpoint.TimeoutMs
		}
		if valid.ConnectorType == "MODBUS_RTU" {
			dataBits := 8
			if valid.Endpoint.DataBits != nil {
				dataBits = *valid.Endpoint.DataBits
			}
			parity := "N"
			if valid.Endpoint.Parity != nil {
				parity = *valid.Endpoint.Parity
			}
			stopBits := 1
			if valid.Endpoint.StopBits != nil {
				stopBits = *valid.Endpoint.StopBits
			}
			client = NewRTUClient(config.ModbusRTUBusEntry{
				ID:           valid.ConnectorID,
				Device:       *valid.Endpoint.SerialDevice,
				BaudRate:     *valid.Endpoint.BaudRate,
				DataBits:     dataBits,
				Parity:       parity,
				StopBits:     stopBits,
				TimeoutMs:    timeoutMs,
				FrameDelayMs: 20,
			})
		} else {
			addr := net.JoinHostPort(*valid.Endpoint.Host, fmt.Sprintf("%d", *valid.Endpoint.Port))
			client = NewTCPClient(config.ModbusTCPEndpointEntry{
				ID:        valid.ConnectorID,
				Address:   addr,
				TimeoutMs: timeoutMs,
			})
		}
	}

	writeMap := make(map[string]canonical.ConnectorMapping)
	for _, m := range valid.Mappings {
		if m.Writable {
			writeMap[m.SubDeviceKey+"\x00"+m.PropertyKey] = m
		}
	}
	return &Connector{
		cfg:      valid,
		client:   client,
		onError:  onError,
		logger:   logger,
		writeMap: writeMap,
	}, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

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

func (c *Connector) Write(ctx context.Context, cmd api.WriteCommand) error {
	m, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok {
		return fmt.Errorf("no writable modbus mapping for %s.%s", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	pt := toCanonicalModbusPoint(m)
	regs, coil, err := EncodePointValue(pt, cmd.Value)
	if err != nil {
		return err
	}
	req := api.WriteRequest{
		TargetSubDeviceKey: cmd.SubDeviceKey,
		SlaveAddress:       byte(*m.SlaveAddress),
		RegisterAddress:    uint16(*m.RegisterAddress),
	}
	if coil != nil {
		req.FunctionCode = "05"
		req.Quantity = 1
		if *coil {
			req.RegisterValue = 0xFF00
		}
	} else if len(regs) == 1 && (m.WriteFunctionCode == nil || *m.WriteFunctionCode == "06") {
		req.FunctionCode = "06"
		req.Quantity = 1
		req.RegisterValue = regs[0]
	} else {
		req.FunctionCode = "10"
		req.Quantity = uint16(len(regs))
		req.RegisterValues = regs
	}
	return c.client.Write(ctx, req)
}

func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.running = false
	c.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	err := c.client.Close()
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return err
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
		if m.SlaveAddress == nil || m.FunctionCode == nil || m.RegisterAddress == nil {
			continue
		}
		pt := toCanonicalModbusPoint(m)
		qty := uint16(1)
		if pt.DataType == "INT32" || pt.DataType == "UINT32" || pt.DataType == "FLOAT32" {
			qty = 2
		}
		res, err := c.client.Read(ctx, api.ReadRequest{
			TargetSubDeviceKey: m.SubDeviceKey,
			SlaveAddress:       byte(*m.SlaveAddress),
			FunctionCode:       *m.FunctionCode,
			RegisterAddress:    uint16(*m.RegisterAddress),
			Quantity:           qty,
		})
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.recordErr(api.ErrorCode(err), err)
			continue
		}
		task := canonical.ModbusTask{
			FunctionCode: *m.FunctionCode,
			Quantity:     int(qty),
			Points:       []canonical.ModbusPoint{pt},
		}
		decoded, err := DecodePoints(task, res)
		if err != nil {
			c.recordErr("MODBUS_DECODE_FAILED", err)
			continue
		}
		rawVal, ok := decoded[m.PropertyKey]
		if !ok {
			continue
		}
		if len(m.Converters) > 0 {
			converted, err := converter.Pipeline(rawVal, m.Converters)
			if err != nil {
				c.recordErr("MODBUS_CONVERT_FAILED", err)
				continue
			}
			rawVal = converted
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
		props[m.PropertyKey] = rawVal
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

func toCanonicalModbusPoint(m canonical.ConnectorMapping) canonical.ModbusPoint {
	dt := "UINT16"
	if m.DataType != nil && *m.DataType != "" {
		dt = *m.DataType
	} else if m.FunctionCode != nil && (*m.FunctionCode == "01" || *m.FunctionCode == "02") {
		dt = "BOOL"
	}
	bo := "ABCD"
	if m.ByteOrder != nil && *m.ByteOrder != "" {
		switch *m.ByteOrder {
		case "BIG_ENDIAN":
			bo = "ABCD"
		case "LITTLE_ENDIAN":
			bo = "DCBA"
		default:
			bo = *m.ByteOrder
		}
	}
	sc := "1"
	if m.Scale != nil {
		sc = *m.Scale
	}
	off := "0"
	if m.Offset != nil {
		off = *m.Offset
	}
	return canonical.ModbusPoint{
		PropertyKey:    m.PropertyKey,
		RegisterOffset: 0,
		DataType:       dt,
		ByteOrder:      bo,
		Scale:          &sc,
		Offset:         &off,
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

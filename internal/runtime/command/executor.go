package command

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/modbus"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	// CommandKeyModbusWrite is the controlled built-in commandKey for explicit Modbus writes.
	CommandKeyModbusWrite    = "modbus_write"
	CommandKeyModbusRTUWrite = "modbus_rtu_write"

	errCodeDriverNotConfigured = "DRIVER_NOT_CONFIGURED"
	errCodeUnsupportedCommand  = "UNSUPPORTED_COMMAND"
	errCodeInvalidInput        = "INVALID_COMMAND_INPUT"
	errCodeShadowPersistFailed = "SHADOW_PERSIST_FAILED"
	errCodeInternal            = "INTERNAL_ERROR"
)

// WritablePropertyMapping binds a sub-device propertyKey to a writable Modbus coil or register.
type WritablePropertyMapping struct {
	SubDeviceKey    string
	PropertyKey     string
	BusID           string
	SlaveAddress    byte
	FunctionCode    string // Optional override ("05" | "06" | "10"); inferred from Point.DataType when empty.
	RegisterAddress uint16
	Point           canonical.ModbusPoint
}

type modbusWriteInput struct {
	BusID           string `json:"busId,omitempty"`
	SlaveAddress    int    `json:"slaveAddress"`
	FunctionCode    string `json:"functionCode"`
	RegisterAddress int    `json:"registerAddress"`
	Quantity        int    `json:"quantity,omitempty"`
	RegisterValue   *int   `json:"registerValue,omitempty"`
	CoilValues      []int  `json:"coilValues,omitempty"`
	RegisterValues  []int  `json:"registerValues,omitempty"`
}

// LANDownlinkBridge routes cloud downlink commands & property sets to connected LAN broker sub-devices.
type LANDownlinkBridge interface {
	HasConnectedSubDevice(subDeviceKey string) bool
	PublishDownlinkCommand(subDeviceKey, commandID string, payload []byte) error
	PublishDownlinkPropertySet(subDeviceKey string, payload []byte) error
}

// Executor handles deduplicated cloud downlink commands (down/command/{commandId})
// and property sets (down/property/set), persisting desired shadows and executing
// controlled Modbus writes through the southbound driver manager.
type Executor struct {
	store     *sqlite.Store
	driver    api.ModbusClient
	hub       *api.ConnectorHub
	lanBridge LANDownlinkBridge
	clock     *envelope.ClockGuard
	logger    *slog.Logger

	mu               sync.RWMutex
	writableMappings map[string]WritablePropertyMapping // key: subDeviceKey + "\x00" + propertyKey
	lastDesiredVer   atomic.Int64
}

// New constructs a downlink Command & PropertySet Executor.
func New(store *sqlite.Store, driver api.ModbusClient, clock *envelope.ClockGuard, logger *slog.Logger) *Executor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Executor{
		store:            store,
		driver:           driver,
		clock:            clock,
		logger:           logger,
		writableMappings: make(map[string]WritablePropertyMapping),
	}
}

// RegisterWritableProperty registers a writable Modbus point mapping for down/property/set.
func (e *Executor) RegisterWritableProperty(m WritablePropertyMapping) {
	if m.SubDeviceKey == "" || m.PropertyKey == "" {
		return
	}
	e.mu.Lock()
	e.writableMappings[mappingKey(m.SubDeviceKey, m.PropertyKey)] = m
	e.mu.Unlock()
}

// SetConnectorHub attaches an L2 ConnectorHub for multi-protocol southbound write-back routing.
func (e *Executor) SetConnectorHub(hub *api.ConnectorHub) {
	e.mu.Lock()
	e.hub = hub
	e.mu.Unlock()
}

// SetLANBridge attaches the optional embedded LAN MQTT broker for downlink command/property-set bridging.
func (e *Executor) SetLANBridge(bridge LANDownlinkBridge) {
	e.mu.Lock()
	e.lanBridge = bridge
	e.mu.Unlock()
}

// HandleCommand executes a deduplicated down/command/{commandId} payload and returns a
// validated CommandReplyPayload (never panics).
func (e *Executor) HandleCommand(ctx context.Context, commandID string, cmd envelope.DownlinkCommandPayload) (reply envelope.CommandReplyPayload) {
	now := e.clock.NowUTC()
	msgID, _ := envelope.NewUUIDv7At(now)
	occurredAt := envelope.FormatRFC3339UTC(now)

	defer func() {
		if r := recover(); r != nil {
			e.logger.Error("recovered panic in downlink command handler", "commandId", commandID, "panic", r)
			reply = envelope.CommandReplyPayload{
				MessageID:  msgID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusFailed,
				ErrorCode:  errCodeInternal,
				Message:    "internal error executing command",
			}
		}
	}()

	switch strings.ToLower(strings.TrimSpace(cmd.CommandKey)) {
	case CommandKeyModbusWrite, CommandKeyModbusRTUWrite:
		return e.executeModbusWriteCommand(ctx, msgID, occurredAt, cmd)
	default:
		e.mu.RLock()
		lan := e.lanBridge
		e.mu.RUnlock()
		if lan != nil && cmd.TargetDeviceKey != "" && lan.HasConnectedSubDevice(cmd.TargetDeviceKey) {
			rawCmd, _ := json.Marshal(cmd)
			if err := lan.PublishDownlinkCommand(cmd.TargetDeviceKey, commandID, rawCmd); err != nil {
				return envelope.CommandReplyPayload{
					MessageID:  msgID,
					OccurredAt: occurredAt,
					Status:     envelope.CommandStatusFailed,
					ErrorCode:  "LAN_BRIDGE_DELIVERY_FAILED",
					Message:    sanitizeText(err.Error(), 256),
				}
			}
			outBytes, _ := json.Marshal(map[string]any{
				"bridgedToLan":    true,
				"targetDeviceKey": cmd.TargetDeviceKey,
				"commandKey":      cmd.CommandKey,
			})
			return envelope.CommandReplyPayload{
				MessageID:  msgID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusSuccess,
				Output:     outBytes,
			}
		}
		return envelope.CommandReplyPayload{
			MessageID:  msgID,
			OccurredAt: occurredAt,
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  errCodeUnsupportedCommand,
			Message:    sanitizeText(fmt.Sprintf("unsupported commandKey %q", cmd.CommandKey), 256),
		}
	}
}

func (e *Executor) executeModbusWriteCommand(ctx context.Context, msgID, occurredAt string, cmd envelope.DownlinkCommandPayload) envelope.CommandReplyPayload {
	if !e.driverAvailable() {
		return envelope.CommandReplyPayload{
			MessageID:  msgID,
			OccurredAt: occurredAt,
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  errCodeDriverNotConfigured,
			Message:    "no southbound modbus driver configured",
		}
	}

	var in modbusWriteInput
	if len(cmd.Input) == 0 || json.Unmarshal(cmd.Input, &in) != nil {
		return envelope.CommandReplyPayload{
			MessageID:  msgID,
			OccurredAt: occurredAt,
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  errCodeInvalidInput,
			Message:    "command input must be a valid JSON object",
		}
	}

	req, err := buildWriteRequestFromInput(cmd.TargetDeviceKey, in)
	if err != nil {
		return envelope.CommandReplyPayload{
			MessageID:  msgID,
			OccurredAt: occurredAt,
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  errCodeInvalidInput,
			Message:    sanitizeText(err.Error(), 256),
		}
	}

	if err := e.driver.Write(ctx, req); err != nil {
		return envelope.CommandReplyPayload{
			MessageID:  msgID,
			OccurredAt: occurredAt,
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  sanitizeText(api.ErrorCode(err), 64),
			Message:    sanitizeText(err.Error(), 256),
		}
	}

	outBytes, _ := json.Marshal(map[string]any{
		"targetDeviceKey": cmd.TargetDeviceKey,
		"slaveAddress":    req.SlaveAddress,
		"functionCode":    req.FunctionCode,
		"registerAddress": req.RegisterAddress,
		"quantity":        req.Quantity,
	})
	return envelope.CommandReplyPayload{
		MessageID:  msgID,
		OccurredAt: occurredAt,
		Status:     envelope.CommandStatusSuccess,
		Output:     outBytes,
	}
}

// HandlePropertySet persists desired properties into SQLite local_device_shadow, attempts
// southbound Modbus writes for any matched writable property mapping, and returns a
// validated PropertySetReplyPayload (never panics).
func (e *Executor) HandlePropertySet(ctx context.Context, pset envelope.DownlinkPropertySetPayload) (reply envelope.PropertySetReplyPayload) {
	now := e.clock.NowUTC()
	msgID, _ := envelope.NewUUIDv7At(now)
	occurredAt := envelope.FormatRFC3339UTC(now)

	defer func() {
		if r := recover(); r != nil {
			e.logger.Error("recovered panic in downlink property set handler", "requestId", pset.RequestID, "panic", r)
			reply = envelope.PropertySetReplyPayload{
				MessageID:  msgID,
				RequestID:  pset.RequestID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusFailed,
				ErrorCode:  errCodeInternal,
				Message:    "internal error executing property set",
			}
		}
	}()

	var props map[string]json.RawMessage
	if err := json.Unmarshal(pset.Properties, &props); err != nil || len(props) == 0 {
		return envelope.PropertySetReplyPayload{
			MessageID:  msgID,
			RequestID:  pset.RequestID,
			OccurredAt: occurredAt,
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  errCodeInvalidInput,
			Message:    "properties must be a non-empty JSON object",
		}
	}

	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	desiredVersion := e.nextDesiredVersion(now.UnixMilli())

	// 1. Always persist desired shadow values first so local state survives restarts & offline periods.
	if e.store != nil {
		for _, k := range keys {
			if err := e.store.UpsertDesiredShadow(ctx, pset.TargetDeviceKey, k, string(props[k]), desiredVersion); err != nil {
				return envelope.PropertySetReplyPayload{
					MessageID:  msgID,
					RequestID:  pset.RequestID,
					OccurredAt: occurredAt,
					Status:     envelope.CommandStatusFailed,
					ErrorCode:  errCodeShadowPersistFailed,
					Message:    sanitizeText(fmt.Sprintf("persist desired shadow %s.%s failed: %v", pset.TargetDeviceKey, k, err), 256),
				}
			}
		}
	}

	// 2. Attempt southbound writes for any properties matching registered writable mappings or L2 ConnectorHub.
	written := make([]string, 0)
	e.mu.RLock()
	hub := e.hub
	e.mu.RUnlock()
	for _, k := range keys {
		mapping, ok := e.lookupWritableMapping(pset.TargetDeviceKey, k)
		if !ok {
			if hub != nil && hub.HasWritable(pset.TargetDeviceKey, k) {
				if err := hub.Write(ctx, api.WriteCommand{
					SubDeviceKey: pset.TargetDeviceKey,
					PropertyKey:  k,
					Value:        props[k],
				}); err != nil {
					return envelope.PropertySetReplyPayload{
						MessageID:  msgID,
						RequestID:  pset.RequestID,
						OccurredAt: occurredAt,
						Status:     envelope.CommandStatusFailed,
						ErrorCode:  "CONNECTOR_WRITE_FAILED",
						Message:    sanitizeText(err.Error(), 256),
					}
				}
				if e.store != nil {
					_ = e.store.UpsertReportedShadow(ctx, pset.TargetDeviceKey, k, string(props[k]), now.UnixMilli())
				}
				written = append(written, k)
			}
			continue
		}
		if !e.driverAvailable() {
			return envelope.PropertySetReplyPayload{
				MessageID:  msgID,
				RequestID:  pset.RequestID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusFailed,
				ErrorCode:  errCodeDriverNotConfigured,
				Message:    fmt.Sprintf("no southbound driver configured to write %s.%s", pset.TargetDeviceKey, k),
			}
		}
		req, err := buildWriteRequestFromProperty(mapping, props[k])
		if err != nil {
			return envelope.PropertySetReplyPayload{
				MessageID:  msgID,
				RequestID:  pset.RequestID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusFailed,
				ErrorCode:  errCodeInvalidInput,
				Message:    sanitizeText(fmt.Sprintf("encode %s.%s failed: %v", pset.TargetDeviceKey, k, err), 256),
			}
		}
		if err := e.driver.Write(ctx, req); err != nil {
			return envelope.PropertySetReplyPayload{
				MessageID:  msgID,
				RequestID:  pset.RequestID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusFailed,
				ErrorCode:  sanitizeText(api.ErrorCode(err), 64),
				Message:    sanitizeText(err.Error(), 256),
			}
		}
		if e.store != nil {
			_ = e.store.UpsertReportedShadow(ctx, pset.TargetDeviceKey, k, string(props[k]), now.UnixMilli())
		}
		written = append(written, k)
	}

	bridgedToLan := false
	e.mu.RLock()
	lan := e.lanBridge
	e.mu.RUnlock()
	if lan != nil && pset.TargetDeviceKey != "" && len(written) < len(keys) && lan.HasConnectedSubDevice(pset.TargetDeviceKey) {
		rawPset, _ := json.Marshal(pset)
		if err := lan.PublishDownlinkPropertySet(pset.TargetDeviceKey, rawPset); err != nil {
			return envelope.PropertySetReplyPayload{
				MessageID:  msgID,
				RequestID:  pset.RequestID,
				OccurredAt: occurredAt,
				Status:     envelope.CommandStatusFailed,
				ErrorCode:  "LAN_BRIDGE_DELIVERY_FAILED",
				Message:    sanitizeText(err.Error(), 256),
			}
		}
		bridgedToLan = true
	}

	outMap := map[string]any{
		"shadowUpdated":     true,
		"desiredVersion":    desiredVersion,
		"writtenProperties": written,
	}
	if bridgedToLan {
		outMap["bridgedToLan"] = true
	}
	outBytes, _ := json.Marshal(outMap)
	return envelope.PropertySetReplyPayload{
		MessageID:  msgID,
		RequestID:  pset.RequestID,
		OccurredAt: occurredAt,
		Status:     envelope.CommandStatusSuccess,
		Output:     outBytes,
	}
}

func (e *Executor) driverAvailable() bool {
	if e.driver == nil {
		return false
	}
	if dm, ok := e.driver.(*api.DriverManager); ok {
		return dm.HasClients()
	}
	return true
}

func (e *Executor) lookupWritableMapping(subDeviceKey, propKey string) (WritablePropertyMapping, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	m, ok := e.writableMappings[mappingKey(subDeviceKey, propKey)]
	return m, ok
}

func (e *Executor) nextDesiredVersion(nowMs int64) int64 {
	for {
		prev := e.lastDesiredVer.Load()
		next := nowMs
		if next <= prev {
			next = prev + 1
		}
		if e.lastDesiredVer.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func mappingKey(subDeviceKey, propKey string) string {
	return subDeviceKey + "\x00" + propKey
}

func buildWriteRequestFromInput(targetDeviceKey string, in modbusWriteInput) (api.WriteRequest, error) {
	if in.SlaveAddress < 1 || in.SlaveAddress > 255 {
		return api.WriteRequest{}, fmt.Errorf("slaveAddress %d out of range 1..255", in.SlaveAddress)
	}
	if in.RegisterAddress < 0 || in.RegisterAddress > 65535 {
		return api.WriteRequest{}, fmt.Errorf("registerAddress %d out of range 0..65535", in.RegisterAddress)
	}
	fc := strings.ToUpper(strings.TrimSpace(in.FunctionCode))
	req := api.WriteRequest{
		BusID:              in.BusID,
		TargetSubDeviceKey: targetDeviceKey,
		SlaveAddress:       byte(in.SlaveAddress),
		FunctionCode:       fc,
		RegisterAddress:    uint16(in.RegisterAddress),
	}

	switch fc {
	case "05":
		if in.RegisterValue == nil || (*in.RegisterValue != 0 && *in.RegisterValue != 65280) {
			return api.WriteRequest{}, fmt.Errorf("FC 05 requires registerValue 0 or 65280")
		}
		req.Quantity = 1
		req.RegisterValue = uint16(*in.RegisterValue)
	case "06":
		if in.RegisterValue == nil || *in.RegisterValue < 0 || *in.RegisterValue > 65535 {
			return api.WriteRequest{}, fmt.Errorf("FC 06 requires registerValue in 0..65535")
		}
		req.Quantity = 1
		req.RegisterValue = uint16(*in.RegisterValue)
	case "0F":
		if len(in.CoilValues) == 0 || len(in.CoilValues) > 125 {
			return api.WriteRequest{}, fmt.Errorf("FC 0F requires 1..125 coilValues")
		}
		if in.Quantity != 0 && in.Quantity != len(in.CoilValues) {
			return api.WriteRequest{}, fmt.Errorf("FC 0F quantity %d mismatches coilValues length %d", in.Quantity, len(in.CoilValues))
		}
		coils := make([]bool, len(in.CoilValues))
		for i, v := range in.CoilValues {
			if v != 0 && v != 1 {
				return api.WriteRequest{}, fmt.Errorf("FC 0F coilValues must be 0 or 1")
			}
			coils[i] = v == 1
		}
		req.Quantity = uint16(len(coils))
		req.CoilValues = coils
	case "10":
		if len(in.RegisterValues) == 0 || len(in.RegisterValues) > 123 {
			return api.WriteRequest{}, fmt.Errorf("FC 10 requires 1..123 registerValues")
		}
		if in.Quantity != 0 && in.Quantity != len(in.RegisterValues) {
			return api.WriteRequest{}, fmt.Errorf("FC 10 quantity %d mismatches registerValues length %d", in.Quantity, len(in.RegisterValues))
		}
		regs := make([]uint16, len(in.RegisterValues))
		for i, v := range in.RegisterValues {
			if v < 0 || v > 65535 {
				return api.WriteRequest{}, fmt.Errorf("FC 10 registerValues must be in 0..65535")
			}
			regs[i] = uint16(v)
		}
		req.Quantity = uint16(len(regs))
		req.RegisterValues = regs
	default:
		return api.WriteRequest{}, fmt.Errorf("unsupported write functionCode %q (allowed: 05/06/0F/10)", in.FunctionCode)
	}
	return req, nil
}

func buildWriteRequestFromProperty(m WritablePropertyMapping, rawVal json.RawMessage) (api.WriteRequest, error) {
	regs, coil, err := modbus.EncodePointValue(m.Point, rawVal)
	if err != nil {
		return api.WriteRequest{}, err
	}
	req := api.WriteRequest{
		BusID:              m.BusID,
		TargetSubDeviceKey: m.SubDeviceKey,
		SlaveAddress:       m.SlaveAddress,
		RegisterAddress:    m.RegisterAddress,
	}
	if coil != nil {
		req.FunctionCode = "05"
		req.Quantity = 1
		if *coil {
			req.RegisterValue = 0xFF00
		} else {
			req.RegisterValue = 0x0000
		}
		return req, nil
	}
	if len(regs) == 1 && (m.FunctionCode == "" || strings.ToUpper(m.FunctionCode) == "06") {
		req.FunctionCode = "06"
		req.Quantity = 1
		req.RegisterValue = regs[0]
		return req, nil
	}
	req.FunctionCode = "10"
	req.Quantity = uint16(len(regs))
	req.RegisterValues = regs
	return req, nil
}

func sanitizeText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

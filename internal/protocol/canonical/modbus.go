package canonical

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

const (
	// ModbusConfigType is the configType for ADR 0647 / ADR 0720 Modbus RTU polling & write tasks.
	ModbusConfigType = "EDGE_MODBUS_RTU_POLL_TASKS"
	// ModbusSchemaVersion is the current wire schema version.
	ModbusSchemaVersion = 1
)

var (
	modbusReadFCs   = map[string]struct{}{"01": {}, "02": {}, "03": {}, "04": {}}
	modbusWriteFCs  = map[string]struct{}{"05": {}, "06": {}, "0F": {}, "10": {}}
	modbusPollModes = map[string]struct{}{"PERIODIC": {}, "PERIODIC_ON_CHANGE": {}, "REALTIME": {}}
	modbusDataTypes = map[string]struct{}{
		"BIT": {}, "INT16": {}, "UINT16": {}, "INT32": {}, "UINT32": {}, "FLOAT32": {},
	}
	modbusByteOrders   = map[string]struct{}{"BIG_ENDIAN": {}, "LITTLE_ENDIAN": {}}
	modbusSlaveSources = map[string]struct{}{"EXPLICIT": {}, "SUB_DEVICE": {}}
)

// ModbusPoint matches the canonical ADR 0647 / ADR 0720 Modbus point specification byte-for-byte.
type ModbusPoint struct {
	PropertyKey    string  `json:"propertyKey"`
	DataType       string  `json:"dataType"`
	ByteOrder      string  `json:"byteOrder"`
	Scale          *string `json:"scale"`
	Offset         *string `json:"offset"`
	RegisterOffset int     `json:"registerOffset"`
}

// UnmarshalJSON decodes a wire ModbusPoint where scale and offset appear as unquoted JSON
// numbers (ADR 0647 wire format, e.g. 0.1 or 0), JSON strings, or null, preserving exact
// decimal text without float64 precision loss.
func (p *ModbusPoint) UnmarshalJSON(data []byte) error {
	var raw struct {
		PropertyKey    string          `json:"propertyKey"`
		DataType       string          `json:"dataType"`
		ByteOrder      string          `json:"byteOrder"`
		Scale          json.RawMessage `json:"scale"`
		Offset         json.RawMessage `json:"offset"`
		RegisterOffset int             `json:"registerOffset"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	scale, err := parseOptionalWireDecimal(raw.Scale)
	if err != nil {
		return fmt.Errorf("invalid modbus point scale: %w", err)
	}
	offset, err := parseOptionalWireDecimal(raw.Offset)
	if err != nil {
		return fmt.Errorf("invalid modbus point offset: %w", err)
	}
	p.PropertyKey = raw.PropertyKey
	p.DataType = raw.DataType
	p.ByteOrder = raw.ByteOrder
	p.Scale = scale
	p.Offset = offset
	p.RegisterOffset = raw.RegisterOffset
	return nil
}

func parseOptionalWireDecimal(raw json.RawMessage) (*string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var text string
	if trimmed[0] == '"' {
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return nil, err
		}
	} else {
		text = string(trimmed)
	}
	norm, err := NormalizeDecimal(text, MaxDecimalIntegerDigits)
	if err != nil {
		return nil, err
	}
	return &norm, nil
}

// ModbusTask matches the canonical ADR 0647 / ADR 0720 Modbus task specification byte-for-byte.
type ModbusTask struct {
	TaskID                     string        `json:"taskId"`
	DefinitionVersion          int64         `json:"definitionVersion"`
	Name                       string        `json:"name"`
	TargetSubDeviceKey         string        `json:"targetSubDeviceKey"`
	SlaveAddress               int           `json:"slaveAddress"`
	SlaveAddressSource         string        `json:"slaveAddressSource"`
	FunctionCode               string        `json:"functionCode"`
	RegisterAddress            int           `json:"registerAddress"`
	Quantity                   int           `json:"quantity"`
	PollMode                   string        `json:"pollMode"`
	IntervalSeconds            *int          `json:"intervalSeconds,omitempty"`
	ModelVersion               string        `json:"modelVersion"`
	Points                     []ModbusPoint `json:"points"`
	RegisterValue              *int          `json:"registerValue,omitempty"`
	CoilValues                 []int         `json:"coilValues,omitempty"`
	RegisterValues             []int         `json:"registerValues,omitempty"`
	RegisterAddressPropertyKey *string       `json:"registerAddressPropertyKey,omitempty"`
}

// ValidateAndNormalize checks all ADR 0647 / ADR 0720 invariants on a single point and returns a normalized copy.
func (p ModbusPoint) ValidateAndNormalize() (ModbusPoint, error) {
	if err := ValidateRequiredText(p.PropertyKey, "propertyKey", 64); err != nil {
		return ModbusPoint{}, fmt.Errorf("invalid modbus point: %w", err)
	}
	if _, ok := modbusDataTypes[p.DataType]; !ok {
		return ModbusPoint{}, fmt.Errorf("invalid modbus point dataType: %q", p.DataType)
	}
	if _, ok := modbusByteOrders[p.ByteOrder]; !ok {
		return ModbusPoint{}, fmt.Errorf("invalid modbus point byteOrder: %q", p.ByteOrder)
	}
	if p.RegisterOffset < 0 {
		return ModbusPoint{}, fmt.Errorf("modbus point registerOffset must be non-negative")
	}
	out := p
	if p.Scale != nil {
		norm, err := NormalizeDecimal(*p.Scale, MaxDecimalIntegerDigits)
		if err != nil {
			return ModbusPoint{}, fmt.Errorf("invalid modbus point scale: %w", err)
		}
		out.Scale = &norm
	}
	if p.Offset != nil {
		norm, err := NormalizeDecimal(*p.Offset, MaxDecimalIntegerDigits)
		if err != nil {
			return ModbusPoint{}, fmt.Errorf("invalid modbus point offset: %w", err)
		}
		out.Offset = &norm
	}
	return out, nil
}

// ValidateAndSort checks all ADR 0647 / ADR 0720 invariants on a single task and returns a sorted normalized copy.
func (t ModbusTask) ValidateAndSort() (ModbusTask, error) {
	if err := envelope.ValidateUUIDv7(t.TaskID); err != nil {
		return ModbusTask{}, fmt.Errorf("invalid taskId: %w", err)
	}
	if t.DefinitionVersion < 1 {
		return ModbusTask{}, fmt.Errorf("definitionVersion must be positive")
	}
	if err := ValidateRequiredText(t.Name, "name", 128); err != nil {
		return ModbusTask{}, err
	}
	if err := ValidateDeviceKey(t.TargetSubDeviceKey, "targetSubDeviceKey"); err != nil {
		return ModbusTask{}, err
	}
	if t.SlaveAddress < 1 || t.SlaveAddress > 255 {
		return ModbusTask{}, fmt.Errorf("slaveAddress out of range 1..255")
	}
	if _, ok := modbusSlaveSources[t.SlaveAddressSource]; !ok {
		return ModbusTask{}, fmt.Errorf("invalid slaveAddressSource: %q", t.SlaveAddressSource)
	}
	_, isRead := modbusReadFCs[t.FunctionCode]
	_, isWrite := modbusWriteFCs[t.FunctionCode]
	if !isRead && !isWrite {
		return ModbusTask{}, fmt.Errorf("unsupported functionCode: %q", t.FunctionCode)
	}
	if t.RegisterAddress < 0 || t.RegisterAddress > 65535 || t.Quantity < 1 || t.Quantity > 125 ||
		t.RegisterAddress+t.Quantity > 65536 {
		return ModbusTask{}, fmt.Errorf("register range out of bounds")
	}
	if t.RegisterAddressPropertyKey != nil {
		if err := ValidatePropertyKey(*t.RegisterAddressPropertyKey, "registerAddressPropertyKey"); err != nil {
			return ModbusTask{}, err
		}
	}

	switch {
	case isRead:
		if t.RegisterValue != nil || t.CoilValues != nil || t.RegisterValues != nil ||
			t.RegisterAddressPropertyKey != nil {
			return ModbusTask{}, fmt.Errorf("read functionCode cannot include write fields or dynamic register address")
		}
	case t.FunctionCode == "05":
		if t.Quantity != 1 || t.RegisterValue == nil || (*t.RegisterValue != 0 && *t.RegisterValue != 65280) ||
			t.CoilValues != nil || t.RegisterValues != nil {
			return ModbusTask{}, fmt.Errorf("FC 05 requires quantity=1 and registerValue in {0, 65280}")
		}
	case t.FunctionCode == "06":
		if t.Quantity != 1 || t.RegisterValue == nil || *t.RegisterValue < 0 || *t.RegisterValue > 65535 ||
			t.CoilValues != nil || t.RegisterValues != nil {
			return ModbusTask{}, fmt.Errorf("FC 06 requires quantity=1 and registerValue in 0..65535")
		}
	case t.FunctionCode == "0F":
		if t.RegisterValue != nil || t.RegisterValues != nil || len(t.CoilValues) == 0 ||
			len(t.CoilValues) > 125 || len(t.CoilValues) != t.Quantity {
			return ModbusTask{}, fmt.Errorf("FC 0F requires coilValues length matching quantity (1..125)")
		}
		for _, v := range t.CoilValues {
			if v != 0 && v != 1 {
				return ModbusTask{}, fmt.Errorf("FC 0F coil values must be 0 or 1")
			}
		}
	case t.FunctionCode == "10":
		if t.RegisterValue != nil || t.CoilValues != nil || len(t.RegisterValues) == 0 ||
			len(t.RegisterValues) > 123 || len(t.RegisterValues) != t.Quantity {
			return ModbusTask{}, fmt.Errorf("FC 10 requires registerValues length matching quantity (1..123)")
		}
		for _, v := range t.RegisterValues {
			if v < 0 || v > 65535 {
				return ModbusTask{}, fmt.Errorf("FC 10 register values must be in 0..65535")
			}
		}
	}

	if _, ok := modbusPollModes[t.PollMode]; !ok {
		return ModbusTask{}, fmt.Errorf("invalid pollMode: %q", t.PollMode)
	}
	if t.PollMode == "REALTIME" {
		if t.IntervalSeconds != nil {
			return ModbusTask{}, fmt.Errorf("REALTIME pollMode must not specify intervalSeconds")
		}
	} else if t.IntervalSeconds == nil || *t.IntervalSeconds < 30 || *t.IntervalSeconds > 3600 {
		return ModbusTask{}, fmt.Errorf("periodic pollMode requires intervalSeconds in 30..3600")
	}
	if err := ValidateRequiredText(t.ModelVersion, "modelVersion", 64); err != nil {
		return ModbusTask{}, err
	}

	if isRead && len(t.Points) == 0 {
		return ModbusTask{}, fmt.Errorf("read task requires at least one point")
	}
	points := make([]ModbusPoint, len(t.Points))
	for i, pt := range t.Points {
		norm, err := pt.ValidateAndNormalize()
		if err != nil {
			return ModbusTask{}, err
		}
		if norm.RegisterOffset < 0 || norm.RegisterOffset >= t.Quantity {
			return ModbusTask{}, fmt.Errorf("point registerOffset %d outside quantity %d", norm.RegisterOffset, t.Quantity)
		}
		points[i] = norm
	}
	sort.Slice(points, func(i, j int) bool {
		if points[i].RegisterOffset != points[j].RegisterOffset {
			return points[i].RegisterOffset < points[j].RegisterOffset
		}
		return points[i].PropertyKey < points[j].PropertyKey
	})
	for i := 1; i < len(points); i++ {
		if modbusPointsEqual(points[i-1], points[i]) {
			return ModbusTask{}, fmt.Errorf("duplicate point in task %s", t.TaskID)
		}
	}

	out := t
	out.Points = points
	if t.CoilValues != nil {
		out.CoilValues = append([]int(nil), t.CoilValues...)
	}
	if t.RegisterValues != nil {
		out.RegisterValues = append([]int(nil), t.RegisterValues...)
	}
	return out, nil
}

// ModbusDigestInput produces the exact canonical JSON digest input matching Java EdgeModbusConfig.digestInput.
func ModbusDigestInput(version int64, tasks []ModbusTask) (string, error) {
	if version < 1 {
		return "", fmt.Errorf("deployment version must be positive")
	}
	ordered, err := sortModbusTasks(tasks)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(256 + len(ordered)*256)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, ModbusConfigType)
	b.WriteString(`,"tasks":[`)
	for i, task := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendModbusTask(&b, task)
	}
	b.WriteString(`],"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	return b.String(), nil
}

// ModbusDigest computes "sha256:<64 hex>" byte-identical to Java EdgeModbusConfig.digest.
func ModbusDigest(version int64, tasks []ModbusTask) (string, error) {
	input, err := ModbusDigestInput(version, tasks)
	if err != nil {
		return "", err
	}
	return SHA256Digest(input), nil
}

// ModbusTaskJSON produces the canonical JSON for a single task matching Java EdgeModbusConfig.taskJson.
func ModbusTaskJSON(task ModbusTask) (string, error) {
	sorted, err := task.ValidateAndSort()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(256)
	appendModbusTask(&b, sorted)
	return b.String(), nil
}

// ModbusPayloadJSON validates digest and produces the exact down/config wire payload JSON.
func ModbusPayloadJSON(version int64, digest string, tasks []ModbusTask) (string, error) {
	expected, err := ModbusDigest(version, tasks)
	if err != nil {
		return "", err
	}
	if digest != expected {
		return "", fmt.Errorf("CONFIG_DIGEST_MISMATCH: expected %s, got %s", expected, digest)
	}
	ordered, err := sortModbusTasks(tasks)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(320 + len(ordered)*256)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, ModbusConfigType)
	b.WriteString(`,"digest":`)
	appendQuotedString(&b, digest)
	b.WriteString(`,"tasks":[`)
	for i, task := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendModbusTask(&b, task)
	}
	b.WriteString(`],"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	return b.String(), nil
}

// RequireValidModbus verifies version, task invariants, and exact digest match.
func RequireValidModbus(version int64, digest string, tasks []ModbusTask) error {
	expected, err := ModbusDigest(version, tasks)
	if err != nil {
		return err
	}
	if digest != expected {
		return fmt.Errorf("CONFIG_DIGEST_MISMATCH: expected %s, got %s", expected, digest)
	}
	return nil
}

func sortModbusTasks(tasks []ModbusTask) ([]ModbusTask, error) {
	ordered := make([]ModbusTask, len(tasks))
	for i, task := range tasks {
		valid, err := task.ValidateAndSort()
		if err != nil {
			return nil, err
		}
		ordered[i] = valid
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].TaskID < ordered[j].TaskID
	})
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].TaskID == ordered[i].TaskID {
			return nil, fmt.Errorf("duplicate taskId: %s", ordered[i].TaskID)
		}
	}
	return ordered, nil
}

func appendModbusTask(b *strings.Builder, t ModbusTask) {
	b.WriteString(`{"definitionVersion":`)
	b.WriteString(strconv.FormatInt(t.DefinitionVersion, 10))
	b.WriteString(`,"functionCode":`)
	appendQuotedString(b, t.FunctionCode)
	b.WriteString(`,"modelVersion":`)
	appendQuotedString(b, t.ModelVersion)
	b.WriteString(`,"name":`)
	appendQuotedString(b, t.Name)
	if t.CoilValues != nil {
		b.WriteString(`,"coilValues":[`)
		for i, v := range t.CoilValues {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(v))
		}
		b.WriteByte(']')
	}
	if t.IntervalSeconds != nil {
		b.WriteString(`,"intervalSeconds":`)
		b.WriteString(strconv.Itoa(*t.IntervalSeconds))
	}
	b.WriteString(`,"points":[`)
	for i, p := range t.Points {
		if i > 0 {
			b.WriteByte(',')
		}
		appendModbusPoint(b, p)
	}
	b.WriteString(`],"pollMode":`)
	appendQuotedString(b, t.PollMode)
	b.WriteString(`,"quantity":`)
	b.WriteString(strconv.Itoa(t.Quantity))
	b.WriteString(`,"registerAddress":`)
	b.WriteString(strconv.Itoa(t.RegisterAddress))
	if t.RegisterAddressPropertyKey != nil {
		b.WriteString(`,"registerAddressPropertyKey":`)
		appendQuotedString(b, *t.RegisterAddressPropertyKey)
	}
	if t.RegisterValue != nil {
		b.WriteString(`,"registerValue":`)
		b.WriteString(strconv.Itoa(*t.RegisterValue))
	}
	if t.RegisterValues != nil {
		b.WriteString(`,"registerValues":[`)
		for i, v := range t.RegisterValues {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(v))
		}
		b.WriteByte(']')
	}
	b.WriteString(`,"slaveAddress":`)
	b.WriteString(strconv.Itoa(t.SlaveAddress))
	b.WriteString(`,"slaveAddressSource":`)
	appendQuotedString(b, t.SlaveAddressSource)
	b.WriteString(`,"targetSubDeviceKey":`)
	appendQuotedString(b, t.TargetSubDeviceKey)
	b.WriteString(`,"taskId":`)
	appendQuotedString(b, t.TaskID)
	b.WriteByte('}')
}

func appendModbusPoint(b *strings.Builder, p ModbusPoint) {
	b.WriteString(`{"byteOrder":`)
	appendQuotedString(b, p.ByteOrder)
	b.WriteString(`,"dataType":`)
	appendQuotedString(b, p.DataType)
	b.WriteString(`,"offset":`)
	if p.Offset == nil {
		b.WriteString("null")
	} else {
		b.WriteString(*p.Offset)
	}
	b.WriteString(`,"propertyKey":`)
	appendQuotedString(b, p.PropertyKey)
	b.WriteString(`,"registerOffset":`)
	b.WriteString(strconv.Itoa(p.RegisterOffset))
	b.WriteString(`,"scale":`)
	if p.Scale == nil {
		b.WriteString("null")
	} else {
		b.WriteString(*p.Scale)
	}
	b.WriteByte('}')
}

func modbusPointsEqual(a, b ModbusPoint) bool {
	return a.PropertyKey == b.PropertyKey &&
		a.DataType == b.DataType &&
		a.ByteOrder == b.ByteOrder &&
		a.RegisterOffset == b.RegisterOffset &&
		ptrStringEqual(a.Scale, b.Scale) &&
		ptrStringEqual(a.Offset, b.Offset)
}

func ptrStringEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

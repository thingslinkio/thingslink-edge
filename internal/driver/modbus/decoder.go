package modbus

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// ShadowReader abstracts reading persisted sub-device properties from SQLite local_device_shadow.
type ShadowReader interface {
	GetDeviceShadow(ctx context.Context, subDeviceKey string) ([]sqlite.ShadowProperty, error)
}

// DecodePoints decodes every ModbusPoint configured on a read task into a deterministic
// property map whose values are exact JSON numbers or booleans (zero binary float drift).
func DecodePoints(task canonical.ModbusTask, res api.ReadResult) (map[string]json.RawMessage, error) {
	if len(task.Points) == 0 {
		return nil, fmt.Errorf("modbus read task %s has no configured points", task.TaskID)
	}
	out := make(map[string]json.RawMessage, len(task.Points))
	for _, pt := range task.Points {
		val, err := DecodePoint(task.FunctionCode, pt, res)
		if err != nil {
			return nil, fmt.Errorf("point %q (offset=%d, type=%s): %w", pt.PropertyKey, pt.RegisterOffset, pt.DataType, err)
		}
		out[pt.PropertyKey] = val
	}
	return out, nil
}

// DecodePoint decodes a single canonical.ModbusPoint from a Modbus ReadResult.
//   - BIT -> JSON boolean ("true" | "false")
//   - INT16/UINT16/INT32/UINT32/FLOAT32 -> exact decimal JSON number via math/big.Rat
//   - Rejects out-of-bounds offsets (including registerOffset+1 >= quantity for 32-bit types)
//     and non-finite FLOAT32 values (NaN / +Inf / -Inf).
func DecodePoint(functionCode string, point canonical.ModbusPoint, res api.ReadResult) (json.RawMessage, error) {
	if point.RegisterOffset < 0 {
		return nil, fmt.Errorf("negative registerOffset %d", point.RegisterOffset)
	}
	fc := strings.ToUpper(strings.TrimSpace(functionCode))
	isBitFC := fc == "01" || fc == "02"

	if point.DataType == "BIT" {
		if isBitFC {
			if point.RegisterOffset >= len(res.Coils) {
				return nil, fmt.Errorf("bit offset %d out of coil bounds %d", point.RegisterOffset, len(res.Coils))
			}
			if res.Coils[point.RegisterOffset] {
				return json.RawMessage("true"), nil
			}
			return json.RawMessage("false"), nil
		}
		if point.RegisterOffset >= len(res.Registers) {
			return nil, fmt.Errorf("bit offset %d out of register bounds %d", point.RegisterOffset, len(res.Registers))
		}
		if res.Registers[point.RegisterOffset] != 0 {
			return json.RawMessage("true"), nil
		}
		return json.RawMessage("false"), nil
	}

	if isBitFC {
		return nil, fmt.Errorf("coil/discrete function code %s only supports BIT dataType, got %s", fc, point.DataType)
	}

	var rawRat *big.Rat
	switch point.DataType {
	case "INT16":
		if point.RegisterOffset >= len(res.Registers) {
			return nil, fmt.Errorf("registerOffset %d out of bounds %d", point.RegisterOffset, len(res.Registers))
		}
		rawRat = new(big.Rat).SetInt64(int64(int16(res.Registers[point.RegisterOffset])))

	case "UINT16":
		if point.RegisterOffset >= len(res.Registers) {
			return nil, fmt.Errorf("registerOffset %d out of bounds %d", point.RegisterOffset, len(res.Registers))
		}
		rawRat = new(big.Rat).SetUint64(uint64(res.Registers[point.RegisterOffset]))

	case "INT32", "UINT32", "FLOAT32":
		if point.RegisterOffset+1 >= len(res.Registers) {
			return nil, fmt.Errorf("32-bit point requires registerOffset+1 (%d) < quantity (%d)",
				point.RegisterOffset+1, len(res.Registers))
		}
		first := res.Registers[point.RegisterOffset]
		second := res.Registers[point.RegisterOffset+1]
		var combined uint32
		switch point.ByteOrder {
		case "BIG_ENDIAN":
			combined = (uint32(first) << 16) | uint32(second)
		case "LITTLE_ENDIAN":
			combined = (uint32(second) << 16) | uint32(first)
		default:
			return nil, fmt.Errorf("unsupported byteOrder %q", point.ByteOrder)
		}

		switch point.DataType {
		case "INT32":
			rawRat = new(big.Rat).SetInt64(int64(int32(combined)))
		case "UINT32":
			rawRat = new(big.Rat).SetUint64(uint64(combined))
		case "FLOAT32":
			f := math.Float32frombits(combined)
			if math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
				return nil, fmt.Errorf("NON_FINITE_FLOAT: rejecting NaN/Inf FLOAT32 (bits=0x%08X)", combined)
			}
			// Shortest decimal string representation of IEEE-754 float32 (matches Java Float.toString).
			decStr := strconv.FormatFloat(float64(f), 'g', -1, 32)
			r, ok := new(big.Rat).SetString(decStr)
			if !ok {
				return nil, fmt.Errorf("failed to parse float32 decimal %q", decStr)
			}
			rawRat = r
		}

	default:
		return nil, fmt.Errorf("unsupported dataType %q", point.DataType)
	}

	val := rawRat
	if point.Scale != nil {
		scaleRat, ok := new(big.Rat).SetString(strings.TrimSpace(*point.Scale))
		if !ok {
			return nil, fmt.Errorf("invalid scale decimal %q", *point.Scale)
		}
		val = new(big.Rat).Mul(val, scaleRat)
	}
	if point.Offset != nil {
		offsetRat, ok := new(big.Rat).SetString(strings.TrimSpace(*point.Offset))
		if !ok {
			return nil, fmt.Errorf("invalid offset decimal %q", *point.Offset)
		}
		val = new(big.Rat).Add(val, offsetRat)
	}

	formatted, err := FormatRatExactDecimal(val)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(formatted), nil
}

// FormatRatExactDecimal formats a *big.Rat as an exact normalized JSON decimal string
// with trailing zeros stripped (zero binary floating-point drift).
func FormatRatExactDecimal(r *big.Rat) (string, error) {
	if r == nil || r.Sign() == 0 {
		return "0", nil
	}
	denom := new(big.Int).Set(r.Denom())
	two := big.NewInt(2)
	five := big.NewInt(5)
	zero := big.NewInt(0)
	rem := new(big.Int)

	p2 := 0
	for {
		q, m := new(big.Int).QuoRem(denom, two, rem)
		if m.Cmp(zero) != 0 {
			break
		}
		denom = q
		p2++
	}
	p5 := 0
	for {
		q, m := new(big.Int).QuoRem(denom, five, rem)
		if m.Cmp(zero) != 0 {
			break
		}
		denom = q
		p5++
	}
	prec := p2
	if p5 > prec {
		prec = p5
	}
	if denom.Cmp(big.NewInt(1)) != 0 {
		// Non-terminating decimal fraction: bound precision deterministically.
		prec = 12
	}
	return canonical.NormalizeDecimal(r.FloatString(prec), 0)
}

// ResolveWriteRegisterAddress resolves the target starting register address for a Modbus write task.
// When task.RegisterAddressPropertyKey is set, the property value is read from local_device_shadow
// (preferring ReportedJSON, falling back to DesiredJSON) and strictly validated against 0..65535
// and register + quantity <= 65536 so an out-of-range frame is never transmitted.
func ResolveWriteRegisterAddress(ctx context.Context, shadow ShadowReader, task canonical.ModbusTask) (uint16, error) {
	if task.RegisterAddressPropertyKey == nil {
		if task.RegisterAddress < 0 || task.RegisterAddress > 65535 || task.RegisterAddress+task.Quantity > 65536 {
			return 0, &api.ModbusError{
				Code:    api.ErrCodeDynamicAddress,
				Message: fmt.Sprintf("static register range %d+%d out of bounds", task.RegisterAddress, task.Quantity),
			}
		}
		return uint16(task.RegisterAddress), nil
	}

	propKey := *task.RegisterAddressPropertyKey
	if shadow == nil {
		return 0, &api.ModbusError{
			Code:    api.ErrCodeDynamicAddress,
			Message: fmt.Sprintf("shadow store unavailable for dynamic register property %q", propKey),
		}
	}
	props, err := shadow.GetDeviceShadow(ctx, task.TargetSubDeviceKey)
	if err != nil {
		return 0, &api.ModbusError{
			Code:    api.ErrCodeDynamicAddress,
			Message: fmt.Sprintf("read local shadow for %q failed", task.TargetSubDeviceKey),
			Cause:   err,
		}
	}

	var rawVal string
	var found bool
	for _, sp := range props {
		if sp.PropertyKey != propKey {
			continue
		}
		if sp.ReportedJSON != nil && strings.TrimSpace(*sp.ReportedJSON) != "" {
			rawVal = strings.TrimSpace(*sp.ReportedJSON)
			found = true
		} else if sp.DesiredJSON != nil && strings.TrimSpace(*sp.DesiredJSON) != "" {
			rawVal = strings.TrimSpace(*sp.DesiredJSON)
			found = true
		}
		break
	}
	if !found {
		return 0, &api.ModbusError{
			Code:    api.ErrCodeDynamicAddress,
			Message: fmt.Sprintf("dynamic register address property %s.%s missing in local shadow", task.TargetSubDeviceKey, propKey),
		}
	}

	addr, err := parseStrictRegisterAddress(rawVal)
	if err != nil {
		return 0, &api.ModbusError{
			Code:    api.ErrCodeDynamicAddress,
			Message: fmt.Sprintf("dynamic register address %s.%s invalid (%v)", task.TargetSubDeviceKey, propKey, err),
		}
	}
	if int(addr)+task.Quantity > 65536 {
		return 0, &api.ModbusError{
			Code:    api.ErrCodeDynamicAddress,
			Message: fmt.Sprintf("dynamic register range %d+%d exceeds 65536", addr, task.Quantity),
		}
	}
	return addr, nil
}

// BuildWriteRequestFromTask converts a canonical write ModbusTask into an api.WriteRequest,
// resolving dynamic RegisterAddressPropertyKey from local_device_shadow when configured.
func BuildWriteRequestFromTask(ctx context.Context, shadow ShadowReader, task canonical.ModbusTask) (api.WriteRequest, error) {
	addr, err := ResolveWriteRegisterAddress(ctx, shadow, task)
	if err != nil {
		return api.WriteRequest{}, err
	}
	req := api.WriteRequest{
		TargetSubDeviceKey: task.TargetSubDeviceKey,
		SlaveAddress:       byte(task.SlaveAddress),
		FunctionCode:       task.FunctionCode,
		RegisterAddress:    addr,
		Quantity:           uint16(task.Quantity),
	}
	switch task.FunctionCode {
	case "05", "06":
		if task.RegisterValue == nil {
			return api.WriteRequest{}, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				Message: fmt.Sprintf("FC %s requires registerValue", task.FunctionCode),
			}
		}
		req.RegisterValue = uint16(*task.RegisterValue)
	case "0F":
		coils := make([]bool, len(task.CoilValues))
		for i, v := range task.CoilValues {
			coils[i] = v != 0
		}
		req.CoilValues = coils
	case "10":
		regs := make([]uint16, len(task.RegisterValues))
		for i, v := range task.RegisterValues {
			regs[i] = uint16(v)
		}
		req.RegisterValues = regs
	default:
		return api.WriteRequest{}, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			Message: fmt.Sprintf("task %s is not a write function code (%s)", task.TaskID, task.FunctionCode),
		}
	}
	return req, nil
}

// EncodePointValue encodes a JSON property value into Modbus coil or register words
// applying inverse scaling: raw = (value - offset) / scale via exact big.Rat arithmetic.
func EncodePointValue(point canonical.ModbusPoint, rawJSON json.RawMessage) (regs []uint16, coil *bool, err error) {
	trimmed := strings.TrimSpace(string(rawJSON))
	if trimmed == "" || trimmed == "null" {
		return nil, nil, fmt.Errorf("property value is empty or null")
	}

	if point.DataType == "BIT" {
		var b bool
		if err := json.Unmarshal(rawJSON, &b); err != nil {
			return nil, nil, fmt.Errorf("BIT property requires JSON boolean: %w", err)
		}
		return nil, &b, nil
	}

	if !isJSONNumberLiteral(trimmed) {
		return nil, nil, fmt.Errorf("numeric property %q requires JSON number literal", point.PropertyKey)
	}
	valRat, ok := new(big.Rat).SetString(trimmed)
	if !ok {
		return nil, nil, fmt.Errorf("invalid JSON number %q", trimmed)
	}
	if point.Offset != nil {
		offRat, ok := new(big.Rat).SetString(strings.TrimSpace(*point.Offset))
		if !ok {
			return nil, nil, fmt.Errorf("invalid offset %q", *point.Offset)
		}
		valRat = new(big.Rat).Sub(valRat, offRat)
	}
	if point.Scale != nil {
		scaleRat, ok := new(big.Rat).SetString(strings.TrimSpace(*point.Scale))
		if !ok || scaleRat.Sign() == 0 {
			return nil, nil, fmt.Errorf("invalid or zero scale %q", *point.Scale)
		}
		valRat = new(big.Rat).Quo(valRat, scaleRat)
	}

	switch point.DataType {
	case "INT16":
		n, err := ratToRoundedInt64(valRat)
		if err != nil || n < math.MinInt16 || n > math.MaxInt16 {
			return nil, nil, fmt.Errorf("value out of INT16 range")
		}
		return []uint16{uint16(int16(n))}, nil, nil

	case "UINT16":
		n, err := ratToRoundedInt64(valRat)
		if err != nil || n < 0 || n > math.MaxUint16 {
			return nil, nil, fmt.Errorf("value out of UINT16 range")
		}
		return []uint16{uint16(n)}, nil, nil

	case "INT32":
		n, err := ratToRoundedInt64(valRat)
		if err != nil || n < math.MinInt32 || n > math.MaxInt32 {
			return nil, nil, fmt.Errorf("value out of INT32 range")
		}
		words, err := splitUint32Words(uint32(int32(n)), point.ByteOrder)
		return words, nil, err

	case "UINT32":
		n, err := ratToRoundedInt64(valRat)
		if err != nil || n < 0 || n > math.MaxUint32 {
			return nil, nil, fmt.Errorf("value out of UINT32 range")
		}
		words, err := splitUint32Words(uint32(n), point.ByteOrder)
		return words, nil, err

	case "FLOAT32":
		f64, _ := valRat.Float64()
		f32 := float32(f64)
		if math.IsNaN(float64(f32)) || math.IsInf(float64(f32), 0) {
			return nil, nil, fmt.Errorf("value overflows FLOAT32")
		}
		words, err := splitUint32Words(math.Float32bits(f32), point.ByteOrder)
		return words, nil, err

	default:
		return nil, nil, fmt.Errorf("unsupported dataType %q", point.DataType)
	}
}

func splitUint32Words(v uint32, byteOrder string) ([]uint16, error) {
	hi := uint16(v >> 16)
	lo := uint16(v & 0xFFFF)
	switch byteOrder {
	case "BIG_ENDIAN":
		return []uint16{hi, lo}, nil
	case "LITTLE_ENDIAN":
		return []uint16{lo, hi}, nil
	default:
		return nil, fmt.Errorf("unsupported byteOrder %q", byteOrder)
	}
}

func ratToRoundedInt64(r *big.Rat) (int64, error) {
	// Round half away from zero to nearest integer.
	half := big.NewRat(1, 2)
	adj := new(big.Rat).Set(r)
	if adj.Sign() >= 0 {
		adj.Add(adj, half)
	} else {
		adj.Sub(adj, half)
	}
	q := new(big.Int).Quo(adj.Num(), adj.Denom())
	if !q.IsInt64() {
		return 0, fmt.Errorf("integer overflow")
	}
	return q.Int64(), nil
}

func parseStrictRegisterAddress(raw string) (uint16, error) {
	if !isJSONNumberLiteral(raw) {
		return 0, fmt.Errorf("not a JSON number: %q", raw)
	}
	r, ok := new(big.Rat).SetString(raw)
	if !ok {
		return 0, fmt.Errorf("malformed decimal %q", raw)
	}
	if !r.IsInt() {
		return 0, fmt.Errorf("register address must be an integer, got %q", raw)
	}
	num := r.Num()
	if !num.IsInt64() {
		return 0, fmt.Errorf("register address out of int64 range")
	}
	v := num.Int64()
	if v < 0 || v > 65535 {
		return 0, fmt.Errorf("register address %d outside 0..65535", v)
	}
	return uint16(v), nil
}

func isJSONNumberLiteral(s string) bool {
	if len(s) == 0 {
		return false
	}
	return s[0] == '-' || (s[0] >= '0' && s[0] <= '9')
}

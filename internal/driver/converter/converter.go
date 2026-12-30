package converter

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

// SafeOutputPropertyKey verifies that propertyKey is valid and does not collide with ADR 0017 reserved keys.
func SafeOutputPropertyKey(key string) error {
	if err := canonical.ValidatePropertyKey(key, "propertyKey"); err != nil {
		return err
	}
	if canonical.IsReservedIdentityKey(key) {
		return fmt.Errorf("propertyKey %q is reserved by ADR 0017", key)
	}
	return nil
}

// Pipeline executes a deterministic sequence of canonical.ConverterStep operators on an input value.
// Input may be raw []byte, string, json.RawMessage, float64, int64, bool, or *big.Rat.
// Output is a strictly validated json.RawMessage (rejecting NaN/Inf).
func Pipeline(input any, steps []canonical.ConverterStep) (json.RawMessage, error) {
	cur := input
	var err error
	for i, step := range steps {
		cur, err = applyStep(cur, step)
		if err != nil {
			return nil, fmt.Errorf("converter[%d](%s): %w", i, step.ConverterType, err)
		}
	}
	return toJSONRaw(cur)
}

func applyStep(in any, step canonical.ConverterStep) (any, error) {
	switch step.ConverterType {
	case "JSON_PATH":
		return applyJSONPath(in, derefStr(step.Expression))
	case "REGEX_NAMED_GROUPS":
		return applyRegexNamedGroups(in, derefStr(step.Expression), derefStr(step.GroupName))
	case "HEX_BIT_SLICE":
		return applyHexBitSlice(in, step)
	case "BCD":
		return applyBCD(in, step)
	case "SCALE_OFFSET":
		return applyScaleOffset(in, derefStr(step.Scale), derefStr(step.Offset))
	case "ENUM_MAP":
		return applyEnumMap(in, step.EnumMap)
	case "STATIC_CONST":
		return applyStaticConst(derefStr(step.ConstValue), derefStr(step.ConstValueType))
	default:
		return nil, fmt.Errorf("unsupported converterType %q", step.ConverterType)
	}
}

func applyJSONPath(in any, expr string) (any, error) {
	raw, err := toRawBytes(in)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("decode json: %w", err)
	}

	path := strings.TrimSpace(expr)
	path = strings.TrimPrefix(path, "$")
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		return root, nil
	}

	tokens, err := parseJSONPathTokens(path)
	if err != nil {
		return nil, err
	}
	cur := root
	for _, tok := range tokens {
		if tok.isIndex {
			arr, ok := cur.([]any)
			if !ok {
				return nil, fmt.Errorf("expected JSON array at index [%d]", tok.index)
			}
			if tok.index < 0 || tok.index >= len(arr) {
				return nil, fmt.Errorf("array index [%d] out of range (len=%d)", tok.index, len(arr))
			}
			cur = arr[tok.index]
		} else {
			obj, ok := cur.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("expected JSON object at field %q", tok.field)
			}
			val, exists := obj[tok.field]
			if !exists {
				return nil, fmt.Errorf("field %q not found", tok.field)
			}
			cur = val
		}
	}
	return cur, nil
}

type pathToken struct {
	isIndex bool
	field   string
	index   int
}

func parseJSONPathTokens(path string) ([]pathToken, error) {
	var tokens []pathToken
	parts := strings.Split(path, ".")
	for _, part := range parts {
		if part == "" {
			continue
		}
		for len(part) > 0 {
			openIdx := strings.IndexByte(part, '[')
			if openIdx == -1 {
				tokens = append(tokens, pathToken{field: part})
				break
			}
			if openIdx > 0 {
				tokens = append(tokens, pathToken{field: part[:openIdx]})
			}
			closeIdx := strings.IndexByte(part[openIdx:], ']')
			if closeIdx == -1 {
				return nil, fmt.Errorf("unclosed '[' in json path %q", path)
			}
			idxStr := part[openIdx+1 : openIdx+closeIdx]
			idx, err := strconv.Atoi(idxStr)
			if err != nil || idx < 0 {
				return nil, fmt.Errorf("invalid array index %q in json path", idxStr)
			}
			tokens = append(tokens, pathToken{isIndex: true, index: idx})
			part = part[openIdx+closeIdx+1:]
		}
	}
	return tokens, nil
}

func applyRegexNamedGroups(in any, expr, groupName string) (any, error) {
	s, err := toStringValue(in)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("compile regex: %w", err)
	}
	m := re.FindStringSubmatch(s)
	if m == nil {
		return nil, fmt.Errorf("regex did not match input")
	}
	if groupName != "" {
		idx := re.SubexpIndex(groupName)
		if idx < 0 || idx >= len(m) {
			return nil, fmt.Errorf("named group %q not found in regex", groupName)
		}
		return m[idx], nil
	}
	// If there is a named group, return first non-empty named group; else first capture group; else full match.
	for i, name := range re.SubexpNames() {
		if i > 0 && name != "" && i < len(m) {
			return m[i], nil
		}
	}
	if len(m) > 1 {
		return m[1], nil
	}
	return m[0], nil
}

func applyHexBitSlice(in any, step canonical.ConverterStep) (any, error) {
	raw, err := toBinaryBytes(in)
	if err != nil {
		return nil, err
	}
	offset := 0
	if step.ByteOffset != nil {
		offset = *step.ByteOffset
	}
	length := 1
	if step.ByteLength != nil {
		length = *step.ByteLength
	}
	if offset < 0 || length < 1 || length > 8 || offset+length > len(raw) {
		return nil, fmt.Errorf("slice [%d:%d] out of range (len=%d)", offset, offset+length, len(raw))
	}
	slice := raw[offset : offset+length]
	order := "BIG_ENDIAN"
	if step.ByteOrder != nil && *step.ByteOrder != "" {
		order = *step.ByteOrder
	}

	var buf [8]byte
	var rawU64 uint64
	if order == "LITTLE_ENDIAN" {
		copy(buf[:length], slice)
		rawU64 = binary.LittleEndian.Uint64(buf[:])
	} else {
		copy(buf[8-length:], slice)
		rawU64 = binary.BigEndian.Uint64(buf[:])
	}

	bitLen := length * 8
	if step.BitOffset != nil {
		rawU64 >>= uint(*step.BitOffset)
	}
	if step.BitLength != nil {
		bitLen = *step.BitLength
		if bitLen < 64 {
			mask := (uint64(1) << uint(bitLen)) - 1
			rawU64 &= mask
		}
	}

	if step.Signed != nil && *step.Signed && bitLen > 0 && bitLen <= 64 {
		signBit := uint64(1) << uint(bitLen-1)
		if rawU64&signBit != 0 {
			// Two's complement sign extension into big.Int.
			val := new(big.Int).SetUint64(rawU64)
			mod := new(big.Int).Lsh(big.NewInt(1), uint(bitLen))
			val.Sub(val, mod)
			return new(big.Rat).SetInt(val), nil
		}
	}
	return new(big.Rat).SetInt(new(big.Int).SetUint64(rawU64)), nil
}

func applyBCD(in any, step canonical.ConverterStep) (any, error) {
	raw, err := toBinaryBytes(in)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 16 {
		return nil, fmt.Errorf("BCD input length %d out of range 1..16", len(raw))
	}
	bytesCopy := append([]byte(nil), raw...)
	order := "LITTLE_ENDIAN"
	if step.ByteOrder != nil && *step.ByteOrder != "" {
		order = *step.ByteOrder
	}
	if order == "LITTLE_ENDIAN" {
		for i, j := 0, len(bytesCopy)-1; i < j; i, j = i+1, j-1 {
			bytesCopy[i], bytesCopy[j] = bytesCopy[j], bytesCopy[i]
		}
	}
	negative := false
	if step.Signed != nil && *step.Signed && (bytesCopy[0]&0x80) != 0 {
		negative = true
		bytesCopy[0] &= 0x7F
	}

	var digits strings.Builder
	for i, b := range bytesCopy {
		hi := (b >> 4) & 0x0F
		lo := b & 0x0F
		if hi > 9 || lo > 9 {
			return nil, fmt.Errorf("invalid BCD byte 0x%02X at index %d", b, i)
		}
		digits.WriteByte('0' + hi)
		digits.WriteByte('0' + lo)
	}
	intVal, ok := new(big.Int).SetString(digits.String(), 10)
	if !ok {
		return nil, fmt.Errorf("failed parsing BCD digits")
	}
	if negative {
		intVal.Neg(intVal)
	}
	decPlaces := 0
	if step.DecimalPlaces != nil {
		decPlaces = *step.DecimalPlaces
	}
	denom := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decPlaces)), nil)
	return new(big.Rat).SetFrac(intVal, denom), nil
}

func applyScaleOffset(in any, scaleStr, offsetStr string) (any, error) {
	val, err := toBigRat(in)
	if err != nil {
		return nil, err
	}
	scale, ok := new(big.Rat).SetString(strings.TrimSpace(scaleStr))
	if !ok || scale.Sign() == 0 {
		return nil, fmt.Errorf("invalid scale %q", scaleStr)
	}
	offset := new(big.Rat)
	if strings.TrimSpace(offsetStr) != "" {
		if _, ok := offset.SetString(strings.TrimSpace(offsetStr)); !ok {
			return nil, fmt.Errorf("invalid offset %q", offsetStr)
		}
	}
	res := new(big.Rat).Mul(val, scale)
	res.Add(res, offset)
	return res, nil
}

func applyEnumMap(in any, enumMap map[string]string) (any, error) {
	key, err := toStringValue(in)
	if err != nil {
		return nil, err
	}
	mapped, ok := enumMap[key]
	if !ok {
		return nil, fmt.Errorf("enum key %q not found", key)
	}
	return mapped, nil
}

func applyStaticConst(val, valType string) (any, error) {
	switch strings.ToUpper(strings.TrimSpace(valType)) {
	case "", "STRING":
		return val, nil
	case "BOOLEAN":
		if val == "true" {
			return true, nil
		}
		if val == "false" {
			return false, nil
		}
		return nil, fmt.Errorf("invalid boolean const %q", val)
	case "NUMBER":
		r, ok := new(big.Rat).SetString(strings.TrimSpace(val))
		if !ok {
			return nil, fmt.Errorf("invalid numeric const %q", val)
		}
		return r, nil
	default:
		return nil, fmt.Errorf("unsupported constValueType %q", valType)
	}
}

func toRawBytes(in any) ([]byte, error) {
	switch v := in.(type) {
	case []byte:
		return v, nil
	case json.RawMessage:
		return []byte(v), nil
	case string:
		return []byte(v), nil
	default:
		return json.Marshal(v)
	}
}

func toBinaryBytes(in any) ([]byte, error) {
	switch v := in.(type) {
	case []byte:
		return v, nil
	case json.RawMessage:
		var s string
		if json.Unmarshal(v, &s) == nil {
			return decodeHexOrRaw(s)
		}
		return []byte(v), nil
	case string:
		return decodeHexOrRaw(v)
	default:
		return nil, fmt.Errorf("expected binary bytes or hex string, got %T", in)
	}
}

func decodeHexOrRaw(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(s)
	cleaned = strings.TrimPrefix(strings.TrimPrefix(cleaned, "0x"), "0X")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if len(cleaned) > 0 && len(cleaned)%2 == 0 {
		if b, err := hex.DecodeString(cleaned); err == nil {
			return b, nil
		}
	}
	return []byte(s), nil
}

func toStringValue(in any) (string, error) {
	switch v := in.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	case json.RawMessage:
		trimmed := strings.TrimSpace(string(v))
		var s string
		if json.Unmarshal(v, &s) == nil {
			return s, nil
		}
		return trimmed, nil
	case json.Number:
		return v.String(), nil
	case *big.Rat:
		return formatRatDecimal(v)
	case bool:
		return strconv.FormatBool(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", fmt.Errorf("non-finite float value rejected")
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case int:
		return strconv.Itoa(v), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case uint64:
		return strconv.FormatUint(v, 10), nil
	default:
		return fmt.Sprint(v), nil
	}
}

func toBigRat(in any) (*big.Rat, error) {
	switch v := in.(type) {
	case *big.Rat:
		if v == nil {
			return nil, fmt.Errorf("nil numeric value")
		}
		return new(big.Rat).Set(v), nil
	case json.Number:
		r, ok := new(big.Rat).SetString(strings.TrimSpace(v.String()))
		if !ok {
			return nil, fmt.Errorf("invalid numeric value %q", v.String())
		}
		return r, nil
	case string:
		r, ok := new(big.Rat).SetString(strings.TrimSpace(v))
		if !ok {
			return nil, fmt.Errorf("invalid numeric string %q", v)
		}
		return r, nil
	case []byte:
		r, ok := new(big.Rat).SetString(strings.TrimSpace(string(v)))
		if !ok {
			return nil, fmt.Errorf("invalid numeric bytes %q", string(v))
		}
		return r, nil
	case json.RawMessage:
		s := strings.Trim(strings.TrimSpace(string(v)), `"`)
		r, ok := new(big.Rat).SetString(s)
		if !ok {
			return nil, fmt.Errorf("invalid numeric json %q", string(v))
		}
		return r, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("NaN/Inf value rejected")
		}
		r, ok := new(big.Rat).SetString(strconv.FormatFloat(v, 'f', -1, 64))
		if !ok {
			return nil, fmt.Errorf("cannot convert float64 %v", v)
		}
		return r, nil
	case int:
		return big.NewRat(int64(v), 1), nil
	case int64:
		return big.NewRat(v, 1), nil
	case uint64:
		return new(big.Rat).SetInt(new(big.Int).SetUint64(v)), nil
	default:
		return nil, fmt.Errorf("cannot convert %T to numeric value", in)
	}
}

func toJSONRaw(val any) (json.RawMessage, error) {
	switch v := val.(type) {
	case nil:
		return nil, fmt.Errorf("converter produced nil output")
	case *big.Rat:
		s, err := formatRatDecimal(v)
		if err != nil {
			return nil, err
		}
		return json.RawMessage(s), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("NaN/Inf float output rejected")
		}
		s := strconv.FormatFloat(v, 'f', -1, 64)
		return json.RawMessage(s), nil
	case json.Number:
		norm, err := canonical.NormalizeDecimal(v.String(), 36)
		if err != nil {
			return nil, fmt.Errorf("invalid json number %q: %w", v.String(), err)
		}
		return json.RawMessage(norm), nil
	case json.RawMessage:
		trimmed := bytes.TrimSpace(v)
		if !json.Valid(trimmed) {
			return nil, fmt.Errorf("invalid JSON output")
		}
		return trimmed, nil
	case []byte:
		return json.Marshal(string(v))
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return json.RawMessage(raw), nil
	}
}

// formatRatDecimal converts a *big.Rat to a clean normalized decimal string (up to 12 fractional digits if repeating).
func formatRatDecimal(r *big.Rat) (string, error) {
	if r == nil {
		return "", fmt.Errorf("nil rational")
	}
	if r.IsInt() {
		return r.Num().String(), nil
	}
	// Check if denominator has only factors of 2 and 5 -> exact terminating decimal.
	d := new(big.Int).Set(r.Denom())
	twos, fives := 0, 0
	two := big.NewInt(2)
	five := big.NewInt(5)
	zero := big.NewInt(0)
	rem := new(big.Int)
	for {
		rem.Mod(d, two)
		if rem.Cmp(zero) != 0 {
			break
		}
		d.Div(d, two)
		twos++
	}
	for {
		rem.Mod(d, five)
		if rem.Cmp(zero) != 0 {
			break
		}
		d.Div(d, five)
		fives++
	}
	prec := 12
	if d.Cmp(big.NewInt(1)) == 0 {
		prec = twos
		if fives > prec {
			prec = fives
		}
		if prec > 18 {
			prec = 18
		}
	}
	raw := r.FloatString(prec)
	return canonical.NormalizeDecimal(raw, 36)
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

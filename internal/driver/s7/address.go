package s7

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// S7 area codes per Siemens S7comm specification.
const (
	AreaInputs  byte = 0x81 // I
	AreaOutputs byte = 0x82 // Q
	AreaMerker  byte = 0x83 // M
	AreaDB      byte = 0x84 // DB
)

// Address represents a parsed Siemens S7 memory address (DB/I/Q/M).
type Address struct {
	Raw        string
	Area       byte
	DBNumber   uint16
	ByteOffset uint32
	BitOffset  uint8
	IsBit      bool
	ByteSize   uint16
}

// ParseAddress parses a validated S7 address string (e.g., DB1.DBX0.1, DB1.REAL4, M10.2, MW20, Q0.0).
func ParseAddress(raw string) (Address, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return Address{}, fmt.Errorf("empty S7 address")
	}

	if strings.HasPrefix(s, "DB") {
		dot := strings.IndexByte(s, '.')
		if dot <= 2 {
			return Address{}, fmt.Errorf("invalid DB address %q", raw)
		}
		dbNum, err := strconv.ParseUint(s[2:dot], 10, 16)
		if err != nil || dbNum == 0 {
			return Address{}, fmt.Errorf("invalid DB number in %q", raw)
		}
		rest := s[dot+1:]
		switch {
		case strings.HasPrefix(rest, "DBX"):
			bOff, bit, err := parseByteBit(rest[3:])
			if err != nil {
				return Address{}, fmt.Errorf("invalid DBX address %q: %w", raw, err)
			}
			return Address{Raw: s, Area: AreaDB, DBNumber: uint16(dbNum), ByteOffset: bOff, BitOffset: bit, IsBit: true, ByteSize: 1}, nil
		case strings.HasPrefix(rest, "DBB"):
			bOff, err := parseUint32Offset(rest[3:])
			if err != nil {
				return Address{}, fmt.Errorf("invalid DBB address %q: %w", raw, err)
			}
			return Address{Raw: s, Area: AreaDB, DBNumber: uint16(dbNum), ByteOffset: bOff, ByteSize: 1}, nil
		case strings.HasPrefix(rest, "DBW"):
			bOff, err := parseUint32Offset(rest[3:])
			if err != nil {
				return Address{}, fmt.Errorf("invalid DBW address %q: %w", raw, err)
			}
			return Address{Raw: s, Area: AreaDB, DBNumber: uint16(dbNum), ByteOffset: bOff, ByteSize: 2}, nil
		case strings.HasPrefix(rest, "DBD"):
			bOff, err := parseUint32Offset(rest[3:])
			if err != nil {
				return Address{}, fmt.Errorf("invalid DBD address %q: %w", raw, err)
			}
			return Address{Raw: s, Area: AreaDB, DBNumber: uint16(dbNum), ByteOffset: bOff, ByteSize: 4}, nil
		case strings.HasPrefix(rest, "REAL"):
			bOff, err := parseUint32Offset(rest[4:])
			if err != nil {
				return Address{}, fmt.Errorf("invalid REAL address %q: %w", raw, err)
			}
			return Address{Raw: s, Area: AreaDB, DBNumber: uint16(dbNum), ByteOffset: bOff, ByteSize: 4}, nil
		default:
			return Address{}, fmt.Errorf("unsupported DB member in %q", raw)
		}
	}

	var area byte
	switch s[0] {
	case 'I':
		area = AreaInputs
	case 'Q':
		area = AreaOutputs
	case 'M':
		area = AreaMerker
	default:
		return Address{}, fmt.Errorf("unsupported S7 area in %q", raw)
	}
	rest := s[1:]
	if len(rest) == 0 {
		return Address{}, fmt.Errorf("incomplete S7 address %q", raw)
	}
	switch rest[0] {
	case 'B':
		bOff, err := parseUint32Offset(rest[1:])
		if err != nil {
			return Address{}, fmt.Errorf("invalid byte address %q: %w", raw, err)
		}
		return Address{Raw: s, Area: area, ByteOffset: bOff, ByteSize: 1}, nil
	case 'W':
		bOff, err := parseUint32Offset(rest[1:])
		if err != nil {
			return Address{}, fmt.Errorf("invalid word address %q: %w", raw, err)
		}
		return Address{Raw: s, Area: area, ByteOffset: bOff, ByteSize: 2}, nil
	case 'D':
		bOff, err := parseUint32Offset(rest[1:])
		if err != nil {
			return Address{}, fmt.Errorf("invalid dword address %q: %w", raw, err)
		}
		return Address{Raw: s, Area: area, ByteOffset: bOff, ByteSize: 4}, nil
	case 'X':
		bOff, bit, err := parseByteBit(rest[1:])
		if err != nil {
			return Address{}, fmt.Errorf("invalid bit address %q: %w", raw, err)
		}
		return Address{Raw: s, Area: area, ByteOffset: bOff, BitOffset: bit, IsBit: true, ByteSize: 1}, nil
	default:
		bOff, bit, err := parseByteBit(rest)
		if err != nil {
			return Address{}, fmt.Errorf("invalid bit address %q: %w", raw, err)
		}
		return Address{Raw: s, Area: area, ByteOffset: bOff, BitOffset: bit, IsBit: true, ByteSize: 1}, nil
	}
}

// DefaultDataType derives the canonical S7 dataType from a parsed Address when mapping.dataType is omitted.
func DefaultDataType(addr Address) string {
	if addr.IsBit {
		return "BOOL"
	}
	if strings.Contains(addr.Raw, ".REAL") {
		return "FLOAT32"
	}
	switch addr.ByteSize {
	case 1:
		return "BYTE"
	case 2:
		return "UINT16"
	case 4:
		return "UINT32"
	default:
		return "BYTE"
	}
}

// RequiredBytes returns the byte count required by a supported S7 dataType.
func RequiredBytes(dataType string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(dataType)) {
	case "BOOL", "BYTE":
		return 1, nil
	case "INT16", "UINT16":
		return 2, nil
	case "INT32", "UINT32", "FLOAT32":
		return 4, nil
	default:
		return 0, fmt.Errorf("unsupported S7 dataType %q", dataType)
	}
}

// DecodeValue decodes big-endian Siemens S7 bytes into a Go scalar value for converter.Pipeline.
func DecodeValue(dataType string, addr Address, raw []byte) (any, error) {
	dt := strings.ToUpper(strings.TrimSpace(dataType))
	switch dt {
	case "BOOL":
		if len(raw) < 1 {
			return nil, fmt.Errorf("BOOL requires 1 byte")
		}
		if addr.IsBit {
			return raw[0] != 0, nil
		}
		return (raw[0] & (1 << addr.BitOffset)) != 0, nil
	case "BYTE":
		if len(raw) < 1 {
			return nil, fmt.Errorf("BYTE requires 1 byte")
		}
		return int64(raw[0]), nil
	case "INT16":
		if len(raw) < 2 {
			return nil, fmt.Errorf("INT16 requires 2 bytes")
		}
		return int64(int16(binary.BigEndian.Uint16(raw[:2]))), nil
	case "UINT16":
		if len(raw) < 2 {
			return nil, fmt.Errorf("UINT16 requires 2 bytes")
		}
		return int64(binary.BigEndian.Uint16(raw[:2])), nil
	case "INT32":
		if len(raw) < 4 {
			return nil, fmt.Errorf("INT32 requires 4 bytes")
		}
		return int64(int32(binary.BigEndian.Uint32(raw[:4]))), nil
	case "UINT32":
		if len(raw) < 4 {
			return nil, fmt.Errorf("UINT32 requires 4 bytes")
		}
		return int64(binary.BigEndian.Uint32(raw[:4])), nil
	case "FLOAT32":
		if len(raw) < 4 {
			return nil, fmt.Errorf("FLOAT32 requires 4 bytes")
		}
		f := float64(math.Float32frombits(binary.BigEndian.Uint32(raw[:4])))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("non-finite FLOAT32 value")
		}
		return f, nil
	default:
		return nil, fmt.Errorf("unsupported S7 dataType %q", dataType)
	}
}

// EncodeValue encodes a JSON value into big-endian Siemens S7 bytes for WriteVar.
func EncodeValue(dataType string, raw json.RawMessage) ([]byte, error) {
	dt := strings.ToUpper(strings.TrimSpace(dataType))
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("decode write JSON value: %w", err)
	}
	switch dt {
	case "BOOL":
		switch b := v.(type) {
		case bool:
			if b {
				return []byte{1}, nil
			}
			return []byte{0}, nil
		case json.Number:
			n, err := b.Int64()
			if err != nil || (n != 0 && n != 1) {
				return nil, fmt.Errorf("BOOL expects boolean or 0/1")
			}
			return []byte{byte(n)}, nil
		default:
			return nil, fmt.Errorf("BOOL expects boolean")
		}
	case "BYTE":
		n, err := asInt64(v)
		if err != nil || n < 0 || n > 255 {
			return nil, fmt.Errorf("BYTE expects 0..255")
		}
		return []byte{byte(n)}, nil
	case "INT16":
		n, err := asInt64(v)
		if err != nil || n < math.MinInt16 || n > math.MaxInt16 {
			return nil, fmt.Errorf("INT16 out of range")
		}
		buf := make([]byte, 2)
		binary.BigEndian.PutUint16(buf, uint16(int16(n)))
		return buf, nil
	case "UINT16":
		n, err := asInt64(v)
		if err != nil || n < 0 || n > math.MaxUint16 {
			return nil, fmt.Errorf("UINT16 out of range")
		}
		buf := make([]byte, 2)
		binary.BigEndian.PutUint16(buf, uint16(n))
		return buf, nil
	case "INT32":
		n, err := asInt64(v)
		if err != nil || n < math.MinInt32 || n > math.MaxInt32 {
			return nil, fmt.Errorf("INT32 out of range")
		}
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, uint32(int32(n)))
		return buf, nil
	case "UINT32":
		n, err := asInt64(v)
		if err != nil || n < 0 || n > math.MaxUint32 {
			return nil, fmt.Errorf("UINT32 out of range")
		}
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, uint32(n))
		return buf, nil
	case "FLOAT32":
		f, err := asFloat64(v)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("FLOAT32 expects finite number")
		}
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, math.Float32bits(float32(f)))
		return buf, nil
	default:
		return nil, fmt.Errorf("unsupported S7 dataType %q", dataType)
	}
}

func parseByteBit(s string) (uint32, uint8, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("expected <byte>.<bit>")
	}
	bOff, err := parseUint32Offset(parts[0])
	if err != nil {
		return 0, 0, err
	}
	bit, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil || bit > 7 {
		return 0, 0, fmt.Errorf("bit must be 0..7")
	}
	return bOff, uint8(bit), nil
}

func parseUint32Offset(s string) (uint32, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v > 65535 {
		return 0, fmt.Errorf("offset out of bounds")
	}
	return uint32(v), nil
}

func asInt64(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("expected numeric value")
	}
	return num.Int64()
}

func asFloat64(v any) (float64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("expected numeric value")
	}
	return num.Float64()
}

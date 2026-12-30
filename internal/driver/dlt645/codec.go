package dlt645

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

const (
	MaxFrameBytes    = 512
	MinFrameBytes    = 12
	MaxPreambleBytes = 4
	FrameStart       = byte(0x68)
	FrameEnd         = byte(0x16)
	PreambleByte     = byte(0xFE)
	DataOffset       = byte(0x33)

	CtrlReadRequest        = byte(0x11)
	CtrlReadReplyNormal    = byte(0x91)
	CtrlReadReplyMore      = byte(0xB1)
	CtrlReadReplyException = byte(0xD1)
)

// DIPreset mirrors Java IndustrialProtocolPresets.Dlt645DiPreset (16 national standard DIs).
type DIPreset struct {
	DIHex         string
	Name          string
	PropertyKey   string
	PayloadBytes  int
	DecimalPlaces int
	Signed        bool
	Unit          string
}

var builtinPresets = []DIPreset{
	{DIHex: "00010000", Name: "正向有功总电能", PropertyKey: "positive_active_energy", PayloadBytes: 4, DecimalPlaces: 2, Signed: false, Unit: "kWh"},
	{DIHex: "00010100", Name: "正向有功尖电能", PropertyKey: "positive_active_energy_sharp", PayloadBytes: 4, DecimalPlaces: 2, Signed: false, Unit: "kWh"},
	{DIHex: "00010200", Name: "正向有功峰电能", PropertyKey: "positive_active_energy_peak", PayloadBytes: 4, DecimalPlaces: 2, Signed: false, Unit: "kWh"},
	{DIHex: "00010300", Name: "正向有功平电能", PropertyKey: "positive_active_energy_flat", PayloadBytes: 4, DecimalPlaces: 2, Signed: false, Unit: "kWh"},
	{DIHex: "00010400", Name: "正向有功谷电能", PropertyKey: "positive_active_energy_valley", PayloadBytes: 4, DecimalPlaces: 2, Signed: false, Unit: "kWh"},
	{DIHex: "02010100", Name: "A相电压", PropertyKey: "voltage_a", PayloadBytes: 2, DecimalPlaces: 1, Signed: false, Unit: "V"},
	{DIHex: "02010200", Name: "B相电压", PropertyKey: "voltage_b", PayloadBytes: 2, DecimalPlaces: 1, Signed: false, Unit: "V"},
	{DIHex: "02010300", Name: "C相电压", PropertyKey: "voltage_c", PayloadBytes: 2, DecimalPlaces: 1, Signed: false, Unit: "V"},
	{DIHex: "02020100", Name: "A相电流", PropertyKey: "current_a", PayloadBytes: 3, DecimalPlaces: 3, Signed: true, Unit: "A"},
	{DIHex: "02020200", Name: "B相电流", PropertyKey: "current_b", PayloadBytes: 3, DecimalPlaces: 3, Signed: true, Unit: "A"},
	{DIHex: "02020300", Name: "C相电流", PropertyKey: "current_c", PayloadBytes: 3, DecimalPlaces: 3, Signed: true, Unit: "A"},
	{DIHex: "02030000", Name: "瞬时总有功功率", PropertyKey: "active_power_total", PayloadBytes: 3, DecimalPlaces: 4, Signed: true, Unit: "kW"},
	{DIHex: "02030100", Name: "瞬时A相有功功率", PropertyKey: "active_power_a", PayloadBytes: 3, DecimalPlaces: 4, Signed: true, Unit: "kW"},
	{DIHex: "02030200", Name: "瞬时B相有功功率", PropertyKey: "active_power_b", PayloadBytes: 3, DecimalPlaces: 4, Signed: true, Unit: "kW"},
	{DIHex: "02030300", Name: "瞬时C相有功功率", PropertyKey: "active_power_c", PayloadBytes: 3, DecimalPlaces: 4, Signed: true, Unit: "kW"},
	{DIHex: "02060000", Name: "总功率因数", PropertyKey: "power_factor_total", PayloadBytes: 2, DecimalPlaces: 3, Signed: true, Unit: ""},
}

var presetsByDI = func() map[string]DIPreset {
	m := make(map[string]DIPreset, len(builtinPresets))
	for _, p := range builtinPresets {
		m[p.DIHex] = p
	}
	return m
}()

// BuiltinPresets returns a copy of all 16 national standard DL/T 645-2007 DI presets.
func BuiltinPresets() []DIPreset {
	out := make([]DIPreset, len(builtinPresets))
	copy(out, builtinPresets)
	return out
}

// FindPreset looks up a built-in DL/T 645-2007 DI preset by 8-char hex DI.
func FindPreset(diHex string) (DIPreset, bool) {
	p, ok := presetsByDI[strings.ToUpper(strings.TrimSpace(diHex))]
	return p, ok
}

// DecodedFrame represents a structurally validated DL/T 645-2007 frame.
type DecodedFrame struct {
	MeterAddress          string
	ControlCode           byte
	DIHex                 string
	RawPayload            []byte
	NumericValue          *big.Rat
	ExceptionReply        bool
	ExceptionCode         byte
	StrippedPreambleBytes int
}

// FrameError represents a structured DL/T 645-2007 frame decoding error.
type FrameError struct {
	ReasonCode string
	Message    string
}

func (e *FrameError) Error() string {
	return fmt.Sprintf("INVALID_FRAME(%s): %s", e.ReasonCode, e.Message)
}

// ComputeChecksum computes the mod-256 sum over raw[start : start+length].
func ComputeChecksum(raw []byte, start, length int) byte {
	var sum byte
	for i := start; i < start+length; i++ {
		sum += raw[i]
	}
	return sum
}

// EncodeReadFrame builds a DL/T 645-2007 active read request frame (control code 0x11) with 0..4 0xFE preamble bytes.
func EncodeReadFrame(meterAddress, diHex string, preambleBytes int) ([]byte, error) {
	if preambleBytes < 0 || preambleBytes > MaxPreambleBytes {
		return nil, fmt.Errorf("preambleBytes must be in 0..4")
	}
	addrLE, err := encodeMeterAddress(meterAddress)
	if err != nil {
		return nil, err
	}
	diLE, err := encodeDI(diHex)
	if err != nil {
		return nil, err
	}

	frame := make([]byte, preambleBytes+MinFrameBytes+4)
	for i := 0; i < preambleBytes; i++ {
		frame[i] = PreambleByte
	}
	pos := preambleBytes
	frame[pos] = FrameStart
	copy(frame[pos+1:pos+7], addrLE)
	frame[pos+7] = FrameStart
	frame[pos+8] = CtrlReadRequest
	frame[pos+9] = 0x04
	for i := 0; i < 4; i++ {
		frame[pos+10+i] = diLE[i] + DataOffset
	}
	frame[pos+14] = ComputeChecksum(frame, pos, 14)
	frame[pos+15] = FrameEnd
	return frame, nil
}

// EncodeReadReplyFrame builds a DL/T 645-2007 normal read reply frame (0x91) for loopback/golden tests.
func EncodeReadReplyFrame(meterAddress, diHex string, rawPayloadLE []byte, preambleBytes int) ([]byte, error) {
	if preambleBytes < 0 || preambleBytes > MaxPreambleBytes {
		return nil, fmt.Errorf("preambleBytes must be in 0..4")
	}
	dataLen := 4 + len(rawPayloadLE)
	if dataLen > 200 {
		return nil, fmt.Errorf("payload too large")
	}
	addrLE, err := encodeMeterAddress(meterAddress)
	if err != nil {
		return nil, err
	}
	diLE, err := encodeDI(diHex)
	if err != nil {
		return nil, err
	}

	frame := make([]byte, preambleBytes+MinFrameBytes+dataLen)
	for i := 0; i < preambleBytes; i++ {
		frame[i] = PreambleByte
	}
	pos := preambleBytes
	frame[pos] = FrameStart
	copy(frame[pos+1:pos+7], addrLE)
	frame[pos+7] = FrameStart
	frame[pos+8] = CtrlReadReplyNormal
	frame[pos+9] = byte(dataLen)
	for i := 0; i < 4; i++ {
		frame[pos+10+i] = diLE[i] + DataOffset
	}
	for i, b := range rawPayloadLE {
		frame[pos+14+i] = b + DataOffset
	}
	frame[pos+10+dataLen] = ComputeChecksum(frame, pos, 10+dataLen)
	frame[pos+11+dataLen] = FrameEnd
	return frame, nil
}

// Decode decodes and strictly validates a single DL/T 645-2007 frame (stripping 0..4 0xFE preamble bytes).
func Decode(raw []byte) (DecodedFrame, error) {
	if len(raw) == 0 {
		return DecodedFrame{}, &FrameError{"DLT645_EMPTY_FRAME", "frame is empty"}
	}
	if len(raw) > MaxFrameBytes {
		return DecodedFrame{}, &FrameError{"DLT645_FRAME_TOO_LARGE", "frame exceeds 512 bytes"}
	}

	offset := 0
	for offset < len(raw) && raw[offset] == PreambleByte {
		offset++
	}
	if offset > MaxPreambleBytes {
		return DecodedFrame{}, &FrameError{"DLT645_PREAMBLE_EXCESSIVE", "more than 4 preamble 0xFE bytes"}
	}

	remaining := len(raw) - offset
	if remaining < MinFrameBytes {
		return DecodedFrame{}, &FrameError{"DLT645_FRAME_TOO_SHORT", "frame shorter than 12 bytes"}
	}
	if raw[offset] != FrameStart || raw[offset+7] != FrameStart {
		return DecodedFrame{}, &FrameError{"DLT645_START_DELIMITER_INVALID", "missing dual 0x68 delimiters"}
	}

	ctrl := raw[offset+8]
	dataLen := int(raw[offset+9])
	if remaining != MinFrameBytes+dataLen {
		return DecodedFrame{}, &FrameError{"DLT645_LENGTH_MISMATCH", "declared data length mismatches frame size"}
	}
	if raw[offset+11+dataLen] != FrameEnd {
		return DecodedFrame{}, &FrameError{"DLT645_END_DELIMITER_INVALID", "missing 0x16 end byte"}
	}
	expectedCS := ComputeChecksum(raw, offset, 10+dataLen)
	if expectedCS != raw[offset+10+dataLen] {
		return DecodedFrame{}, &FrameError{"DLT645_CHECKSUM_MISMATCH", "CS checksum mismatch"}
	}

	allowWildcard := ctrl == CtrlReadRequest
	meterAddr, ok := decodeMeterAddress(raw[offset+1:offset+7], allowWildcard)
	if !ok {
		return DecodedFrame{}, &FrameError{"DLT645_ADDRESS_BCD_INVALID", "meter address BCD invalid"}
	}

	decoded := make([]byte, dataLen)
	for i := 0; i < dataLen; i++ {
		decoded[i] = raw[offset+10+i] - DataOffset
	}

	if ctrl == CtrlReadReplyException {
		if dataLen != 1 {
			return DecodedFrame{}, &FrameError{"DLT645_EXCEPTION_LENGTH_INVALID", "exception frame must carry 1 byte"}
		}
		return DecodedFrame{
			MeterAddress:          meterAddr,
			ControlCode:           ctrl,
			ExceptionReply:        true,
			ExceptionCode:         decoded[0],
			StrippedPreambleBytes: offset,
		}, nil
	}

	if ctrl == CtrlReadRequest {
		if dataLen < 4 {
			return DecodedFrame{}, &FrameError{"DLT645_DI_MISSING", "read request missing 4-byte DI"}
		}
		diHex := decodeDI(decoded[:4])
		payload := append([]byte(nil), decoded[4:]...)
		return DecodedFrame{
			MeterAddress:          meterAddr,
			ControlCode:           ctrl,
			DIHex:                 diHex,
			RawPayload:            payload,
			StrippedPreambleBytes: offset,
		}, nil
	}

	if ctrl == CtrlReadReplyNormal || ctrl == CtrlReadReplyMore {
		if dataLen < 4 {
			return DecodedFrame{}, &FrameError{"DLT645_DI_MISSING", "read reply missing 4-byte DI"}
		}
		diHex := decodeDI(decoded[:4])
		payload := append([]byte(nil), decoded[4:]...)
		var numVal *big.Rat
		if preset, exists := FindPreset(diHex); exists {
			if len(payload) != preset.PayloadBytes {
				return DecodedFrame{}, &FrameError{"DLT645_PAYLOAD_LENGTH_MISMATCH", "payload length mismatches DI preset"}
			}
			v, valid := DecodeBCDDecimal(payload, preset.DecimalPlaces, preset.Signed)
			if !valid {
				return DecodedFrame{}, &FrameError{"DLT645_PAYLOAD_BCD_INVALID", "invalid BCD nibbles in payload"}
			}
			numVal = v
		} else if len(payload) >= 1 && len(payload) <= 8 {
			if v, valid := DecodeBCDDecimal(payload, 0, false); valid {
				numVal = v
			}
		}
		return DecodedFrame{
			MeterAddress:          meterAddr,
			ControlCode:           ctrl,
			DIHex:                 diHex,
			RawPayload:            payload,
			NumericValue:          numVal,
			StrippedPreambleBytes: offset,
		}, nil
	}

	return DecodedFrame{}, &FrameError{"DLT645_UNSUPPORTED_CONTROL_CODE", fmt.Sprintf("unsupported control code 0x%02X", ctrl)}
}

// DecodeBCDDecimal decodes little-endian packed BCD bytes (after -0x33) into an exact *big.Rat.
func DecodeBCDDecimal(leBytes []byte, decimalPlaces int, signed bool) (*big.Rat, bool) {
	if len(leBytes) == 0 || len(leBytes) > 8 || decimalPlaces < 0 {
		return nil, false
	}
	negative := false
	var val int64
	for i := len(leBytes) - 1; i >= 0; i-- {
		b := leBytes[i]
		if signed && i == len(leBytes)-1 && (b&0x80) != 0 {
			negative = true
			b &= 0x7F
		}
		hi := (b >> 4) & 0x0F
		lo := b & 0x0F
		if hi > 9 || lo > 9 {
			return nil, false
		}
		val = val*100 + int64(hi)*10 + int64(lo)
	}
	if negative && val != 0 {
		val = -val
	}
	denom := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimalPlaces)), nil)
	return new(big.Rat).SetFrac(big.NewInt(val), denom), true
}

// SplitFrames extracts complete DL/T 645-2007 frames from a sticky/fragmented byte stream.
func SplitFrames(stream []byte) (frames [][]byte, remainder []byte) {
	i := 0
	for i < len(stream) {
		start := i
		feCount := 0
		for start < len(stream) && stream[start] == PreambleByte && feCount < MaxPreambleBytes {
			start++
			feCount++
		}
		if start >= len(stream) {
			return frames, append([]byte(nil), stream[i:]...)
		}
		if stream[start] != FrameStart {
			i++
			continue
		}
		if len(stream)-start < MinFrameBytes {
			return frames, append([]byte(nil), stream[i:]...)
		}
		if stream[start+7] != FrameStart {
			i = start + 1
			continue
		}
		dataLen := int(stream[start+9])
		frameTotal := MinFrameBytes + dataLen
		if frameTotal > MaxFrameBytes {
			i = start + 1
			continue
		}
		if len(stream)-start < frameTotal {
			return frames, append([]byte(nil), stream[i:]...)
		}
		endIdx := start + frameTotal
		if stream[endIdx-1] != FrameEnd || ComputeChecksum(stream, start, 10+dataLen) != stream[endIdx-2] {
			i = start + 1
			continue
		}
		frame := append([]byte(nil), stream[i:endIdx]...)
		frames = append(frames, frame)
		i = endIdx
	}
	return frames, nil
}

func decodeMeterAddress(addrLE []byte, allowWildcard bool) (string, bool) {
	if len(addrLE) != 6 {
		return "", false
	}
	var sb strings.Builder
	sb.Grow(12)
	for i := 5; i >= 0; i-- {
		b := addrLE[i]
		if allowWildcard && b == 0xAA {
			sb.WriteString("AA")
			continue
		}
		hi := (b >> 4) & 0x0F
		lo := b & 0x0F
		if hi > 9 || lo > 9 {
			return "", false
		}
		sb.WriteByte('0' + hi)
		sb.WriteByte('0' + lo)
	}
	return sb.String(), true
}

func encodeMeterAddress(meterAddress string) ([]byte, error) {
	clean := strings.ToUpper(strings.TrimSpace(meterAddress))
	if len(clean) != 12 {
		return nil, fmt.Errorf("meterAddress must be 12 characters")
	}
	if clean != "AAAAAAAAAAAA" {
		for i := 0; i < 12; i++ {
			if clean[i] < '0' || clean[i] > '9' {
				return nil, fmt.Errorf("meterAddress must be 12 decimal digits or AAAAAAAAAAAA")
			}
		}
	}
	rawBE, err := hex.DecodeString(clean)
	if err != nil || len(rawBE) != 6 {
		return nil, fmt.Errorf("invalid meterAddress hex")
	}
	le := make([]byte, 6)
	for i := 0; i < 6; i++ {
		le[i] = rawBE[5-i]
	}
	return le, nil
}

func decodeDI(diLE []byte) string {
	be := []byte{diLE[3], diLE[2], diLE[1], diLE[0]}
	return strings.ToUpper(hex.EncodeToString(be))
}

func encodeDI(diHex string) ([]byte, error) {
	clean := strings.ToUpper(strings.TrimSpace(diHex))
	if len(clean) != 8 {
		return nil, fmt.Errorf("diHex must be 8 hex chars")
	}
	be, err := hex.DecodeString(clean)
	if err != nil || len(be) != 4 {
		return nil, fmt.Errorf("diHex invalid hex: %w", err)
	}
	return []byte{be[3], be[2], be[1], be[0]}, nil
}

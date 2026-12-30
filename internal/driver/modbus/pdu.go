package modbus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
)

const (
	FCReadCoils              byte = 0x01
	FCReadDiscreteInputs     byte = 0x02
	FCReadHoldingRegisters   byte = 0x03
	FCReadInputRegisters     byte = 0x04
	FCWriteSingleCoil        byte = 0x05
	FCWriteSingleRegister    byte = 0x06
	FCWriteMultipleCoils     byte = 0x0F
	FCWriteMultipleRegisters byte = 0x10
)

// CRC16 computes standard CRC-16/Modbus (init 0xFFFF, reflected polynomial 0xA001).
// Wire order in RTU frames is little-endian: [low byte, high byte].
func CRC16(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&0x0001 != 0 {
				crc = (crc >> 1) ^ 0xA001
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

// AppendCRC16 appends the little-endian CRC-16/Modbus trailer to frame.
func AppendCRC16(frame []byte) []byte {
	crc := CRC16(frame)
	return append(frame, byte(crc&0xFF), byte(crc>>8))
}

// VerifyCRC16 checks that an RTU frame has at least 4 bytes and a valid trailing CRC-16/Modbus.
func VerifyCRC16(frame []byte) bool {
	if len(frame) < 4 {
		return false
	}
	want := CRC16(frame[:len(frame)-2])
	got := binary.LittleEndian.Uint16(frame[len(frame)-2:])
	return want == got
}

// ParseReadFunctionCode maps "01".."04" to its Modbus function code byte.
func ParseReadFunctionCode(fc string) (byte, error) {
	switch strings.ToUpper(strings.TrimSpace(fc)) {
	case "01":
		return FCReadCoils, nil
	case "02":
		return FCReadDiscreteInputs, nil
	case "03":
		return FCReadHoldingRegisters, nil
	case "04":
		return FCReadInputRegisters, nil
	default:
		return 0, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			Message: fmt.Sprintf("unsupported read function code %q", fc),
		}
	}
}

// ParseWriteFunctionCode maps "05", "06", "0F", "10" to its Modbus function code byte.
func ParseWriteFunctionCode(fc string) (byte, error) {
	switch strings.ToUpper(strings.TrimSpace(fc)) {
	case "05":
		return FCWriteSingleCoil, nil
	case "06":
		return FCWriteSingleRegister, nil
	case "0F":
		return FCWriteMultipleCoils, nil
	case "10":
		return FCWriteMultipleRegisters, nil
	default:
		return 0, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			Message: fmt.Sprintf("unsupported write function code %q", fc),
		}
	}
}

// IsWriteFunctionCode returns true if fc is one of "05", "06", "0F", "10".
func IsWriteFunctionCode(fc string) bool {
	_, err := ParseWriteFunctionCode(fc)
	return err == nil
}

// IsReadFunctionCode returns true if fc is one of "01", "02", "03", "04".
func IsReadFunctionCode(fc string) bool {
	_, err := ParseReadFunctionCode(fc)
	return err == nil
}

// EncodeReadPDU validates a ReadRequest and builds the 5-byte Modbus request PDU.
func EncodeReadPDU(req api.ReadRequest) (byte, []byte, error) {
	if req.SlaveAddress == 0 {
		return 0, nil, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			BusID:   req.BusID,
			Message: "slave address must be in 1..255",
		}
	}
	fc, err := ParseReadFunctionCode(req.FunctionCode)
	if err != nil {
		return 0, nil, err
	}
	maxQty := uint16(125)
	if fc == FCReadCoils || fc == FCReadDiscreteInputs {
		maxQty = 2000
	}
	if req.Quantity < 1 || req.Quantity > maxQty {
		return 0, nil, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			BusID:   req.BusID,
			Message: fmt.Sprintf("read quantity %d out of range 1..%d for FC 0x%02X", req.Quantity, maxQty, fc),
		}
	}
	if uint32(req.RegisterAddress)+uint32(req.Quantity) > 65536 {
		return 0, nil, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			BusID:   req.BusID,
			Message: fmt.Sprintf("register range %d+%d exceeds 65536", req.RegisterAddress, req.Quantity),
		}
	}
	pdu := make([]byte, 5)
	pdu[0] = fc
	binary.BigEndian.PutUint16(pdu[1:3], req.RegisterAddress)
	binary.BigEndian.PutUint16(pdu[3:5], req.Quantity)
	return fc, pdu, nil
}

// EncodeWritePDU validates a WriteRequest and builds the Modbus write request PDU.
func EncodeWritePDU(req api.WriteRequest) (byte, []byte, error) {
	if req.SlaveAddress == 0 {
		return 0, nil, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			BusID:   req.BusID,
			Message: "slave address must be in 1..255",
		}
	}
	fc, err := ParseWriteFunctionCode(req.FunctionCode)
	if err != nil {
		return 0, nil, err
	}
	switch fc {
	case FCWriteSingleCoil:
		if req.Quantity != 0 && req.Quantity != 1 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: "FC 05 requires quantity 1",
			}
		}
		if req.RegisterValue != 0x0000 && req.RegisterValue != 0xFF00 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 05 requires registerValue 0x0000 or 0xFF00, got 0x%04X", req.RegisterValue),
			}
		}
		pdu := make([]byte, 5)
		pdu[0] = fc
		binary.BigEndian.PutUint16(pdu[1:3], req.RegisterAddress)
		binary.BigEndian.PutUint16(pdu[3:5], req.RegisterValue)
		return fc, pdu, nil

	case FCWriteSingleRegister:
		if req.Quantity != 0 && req.Quantity != 1 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: "FC 06 requires quantity 1",
			}
		}
		pdu := make([]byte, 5)
		pdu[0] = fc
		binary.BigEndian.PutUint16(pdu[1:3], req.RegisterAddress)
		binary.BigEndian.PutUint16(pdu[3:5], req.RegisterValue)
		return fc, pdu, nil

	case FCWriteMultipleCoils:
		qty := len(req.CoilValues)
		if qty < 1 || qty > 1968 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 0F coilValues length %d out of range 1..1968", qty),
			}
		}
		if req.Quantity != 0 && int(req.Quantity) != qty {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 0F quantity %d does not match coilValues length %d", req.Quantity, qty),
			}
		}
		if uint32(req.RegisterAddress)+uint32(qty) > 65536 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 0F coil range %d+%d exceeds 65536", req.RegisterAddress, qty),
			}
		}
		byteCount := (qty + 7) / 8
		pdu := make([]byte, 6+byteCount)
		pdu[0] = fc
		binary.BigEndian.PutUint16(pdu[1:3], req.RegisterAddress)
		binary.BigEndian.PutUint16(pdu[3:5], uint16(qty))
		pdu[5] = byte(byteCount)
		for i, on := range req.CoilValues {
			if on {
				pdu[6+i/8] |= 1 << uint(i%8)
			}
		}
		return fc, pdu, nil

	case FCWriteMultipleRegisters:
		qty := len(req.RegisterValues)
		if qty < 1 || qty > 123 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 10 registerValues length %d out of range 1..123", qty),
			}
		}
		if req.Quantity != 0 && int(req.Quantity) != qty {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 10 quantity %d does not match registerValues length %d", req.Quantity, qty),
			}
		}
		if uint32(req.RegisterAddress)+uint32(qty) > 65536 {
			return 0, nil, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				BusID:   req.BusID,
				Message: fmt.Sprintf("FC 10 register range %d+%d exceeds 65536", req.RegisterAddress, qty),
			}
		}
		byteCount := qty * 2
		pdu := make([]byte, 6+byteCount)
		pdu[0] = fc
		binary.BigEndian.PutUint16(pdu[1:3], req.RegisterAddress)
		binary.BigEndian.PutUint16(pdu[3:5], uint16(qty))
		pdu[5] = byte(byteCount)
		for i, v := range req.RegisterValues {
			binary.BigEndian.PutUint16(pdu[6+i*2:6+i*2+2], v)
		}
		return fc, pdu, nil

	default:
		return 0, nil, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			BusID:   req.BusID,
			Message: fmt.Sprintf("unsupported write function code 0x%02X", fc),
		}
	}
}

// BuildRTUReadFrame builds a complete Modbus RTU request frame [slave] + PDU + [crcLo, crcHi].
func BuildRTUReadFrame(req api.ReadRequest) ([]byte, error) {
	_, pdu, err := EncodeReadPDU(req)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, 1+len(pdu)+2)
	frame = append(frame, req.SlaveAddress)
	frame = append(frame, pdu...)
	return AppendCRC16(frame), nil
}

// BuildRTUWriteFrame builds a complete Modbus RTU write request frame [slave] + PDU + [crcLo, crcHi].
func BuildRTUWriteFrame(req api.WriteRequest) ([]byte, error) {
	_, pdu, err := EncodeWritePDU(req)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, 1+len(pdu)+2)
	frame = append(frame, req.SlaveAddress)
	frame = append(frame, pdu...)
	return AppendCRC16(frame), nil
}

// DecodeReadResponsePDU validates and decodes a Modbus read response PDU into coils or uint16 registers.
func DecodeReadResponsePDU(busID string, reqFC byte, qty uint16, pdu []byte) (api.ReadResult, error) {
	if len(pdu) < 2 {
		return api.ReadResult{}, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("read response PDU too short: %d bytes", len(pdu)),
		}
	}
	if pdu[0] == reqFC|0x80 {
		if len(pdu) != 2 {
			return api.ReadResult{}, &api.ModbusError{
				Code:    api.ErrCodeFrameInvalid,
				BusID:   busID,
				Message: fmt.Sprintf("invalid exception PDU length %d", len(pdu)),
			}
		}
		return api.ReadResult{}, newModbusException(busID, pdu[1])
	}
	if pdu[0] != reqFC {
		return api.ReadResult{}, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("unexpected response function code 0x%02X (expected 0x%02X)", pdu[0], reqFC),
		}
	}

	byteCount := int(pdu[1])
	if len(pdu) != 2+byteCount {
		return api.ReadResult{}, &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("response PDU length %d does not match byteCount %d", len(pdu), byteCount),
		}
	}
	data := pdu[2:]
	res := api.ReadResult{
		BusID:       busID,
		RawResponse: append([]byte(nil), pdu...),
	}

	switch reqFC {
	case FCReadCoils, FCReadDiscreteInputs:
		wantBytes := (int(qty) + 7) / 8
		if byteCount != wantBytes {
			return api.ReadResult{}, &api.ModbusError{
				Code:    api.ErrCodeFrameInvalid,
				BusID:   busID,
				Message: fmt.Sprintf("coil byte count %d does not match expected %d for quantity %d", byteCount, wantBytes, qty),
			}
		}
		coils := make([]bool, qty)
		for i := 0; i < int(qty); i++ {
			coils[i] = (data[i/8] & (1 << uint(i%8))) != 0
		}
		res.Coils = coils
		return res, nil

	case FCReadHoldingRegisters, FCReadInputRegisters:
		wantBytes := int(qty) * 2
		if byteCount != wantBytes {
			return api.ReadResult{}, &api.ModbusError{
				Code:    api.ErrCodeFrameInvalid,
				BusID:   busID,
				Message: fmt.Sprintf("register byte count %d does not match expected %d for quantity %d", byteCount, wantBytes, qty),
			}
		}
		regs := make([]uint16, qty)
		for i := 0; i < int(qty); i++ {
			regs[i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
		}
		res.Registers = regs
		return res, nil

	default:
		return api.ReadResult{}, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			BusID:   busID,
			Message: fmt.Sprintf("unexpected read FC 0x%02X", reqFC),
		}
	}
}

// VerifyWriteResponsePDU validates a Modbus write response PDU against the request PDU.
func VerifyWriteResponsePDU(busID string, reqFC byte, reqPDU, respPDU []byte) error {
	if len(respPDU) < 2 {
		return &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("write response PDU too short: %d bytes", len(respPDU)),
		}
	}
	if respPDU[0] == reqFC|0x80 {
		if len(respPDU) != 2 {
			return &api.ModbusError{
				Code:    api.ErrCodeFrameInvalid,
				BusID:   busID,
				Message: fmt.Sprintf("invalid exception PDU length %d", len(respPDU)),
			}
		}
		return newModbusException(busID, respPDU[1])
	}
	if respPDU[0] != reqFC {
		return &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("unexpected write response FC 0x%02X (expected 0x%02X)", respPDU[0], reqFC),
		}
	}
	if len(respPDU) != 5 {
		return &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: fmt.Sprintf("write response PDU length %d != 5", len(respPDU)),
		}
	}
	if !bytes.Equal(respPDU, reqPDU[:5]) {
		return &api.ModbusError{
			Code:    api.ErrCodeFrameInvalid,
			BusID:   busID,
			Message: "write response echo does not match request header",
		}
	}
	return nil
}

func newModbusException(busID string, code byte) *api.ModbusError {
	desc := "unknown exception"
	switch code {
	case 0x01:
		desc = "illegal function"
	case 0x02:
		desc = "illegal data address"
	case 0x03:
		desc = "illegal data value"
	case 0x04:
		desc = "server device failure"
	case 0x05:
		desc = "acknowledge"
	case 0x06:
		desc = "server device busy"
	case 0x08:
		desc = "memory parity error"
	case 0x0A:
		desc = "gateway path unavailable"
	case 0x0B:
		desc = "gateway target device failed to respond"
	}
	return &api.ModbusError{
		Code:          api.ErrCodeException,
		ExceptionCode: code,
		BusID:         busID,
		Message:       desc,
	}
}

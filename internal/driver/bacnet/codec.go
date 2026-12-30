package bacnet

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// ASHRAE 135 BACnet/IP BVLC & APDU constants.
const (
	BVLCTypeBACnetIP   byte = 0x81
	BVLCFuncUnicast    byte = 0x0A
	BVLCFuncBroadcast  byte = 0x0B
	NPDUVersion        byte = 0x01
	PDUConfirmedReq    byte = 0x00
	PDUUnconfirmedReq  byte = 0x10
	PDUSimpleACK       byte = 0x20
	PDUComplexACK      byte = 0x30
	PDUError           byte = 0x50
	PDUReject          byte = 0x60
	PDUAbort           byte = 0x70
	SvcIAm             byte = 0x00
	SvcWhoIs           byte = 0x08
	SvcReadProperty    byte = 0x0C
	SvcWriteProperty   byte = 0x0F
	MaxBACnetPacketLen      = 2048
)

// Standard ASHRAE 135 BACnet object type codes.
const (
	ObjAnalogInput      uint16 = 0
	ObjAnalogOutput     uint16 = 1
	ObjAnalogValue      uint16 = 2
	ObjBinaryInput      uint16 = 3
	ObjBinaryOutput     uint16 = 4
	ObjBinaryValue      uint16 = 5
	ObjDevice           uint16 = 8
	ObjMultiStateInput  uint16 = 13
	ObjMultiStateOutput uint16 = 14
	ObjMultiStateValue  uint16 = 19
)

// Standard ASHRAE 135 BACnet property identifier codes.
const (
	PropOutOfService uint32 = 81
	PropPresentValue uint32 = 85
	PropStatusFlags  uint32 = 111
)

// ObjectTypeCode maps canonical objectType enum names to ASHRAE 135 numeric codes.
func ObjectTypeCode(name string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "ANALOG_INPUT":
		return ObjAnalogInput, nil
	case "ANALOG_OUTPUT":
		return ObjAnalogOutput, nil
	case "ANALOG_VALUE":
		return ObjAnalogValue, nil
	case "BINARY_INPUT":
		return ObjBinaryInput, nil
	case "BINARY_OUTPUT":
		return ObjBinaryOutput, nil
	case "BINARY_VALUE":
		return ObjBinaryValue, nil
	case "MULTI_STATE_INPUT":
		return ObjMultiStateInput, nil
	case "MULTI_STATE_OUTPUT":
		return ObjMultiStateOutput, nil
	case "MULTI_STATE_VALUE":
		return ObjMultiStateValue, nil
	default:
		return 0, fmt.Errorf("unsupported BACnet objectType %q", name)
	}
}

// PropertyIDCode maps canonical propertyId enum names to ASHRAE 135 numeric codes.
func PropertyIDCode(name string) (uint32, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "PRESENT_VALUE":
		return PropPresentValue, nil
	case "STATUS_FLAGS":
		return PropStatusFlags, nil
	case "OUT_OF_SERVICE":
		return PropOutOfService, nil
	default:
		return 0, fmt.Errorf("unsupported BACnet propertyId %q", name)
	}
}

// EncodeObjectID packs a 10-bit object type and 22-bit instance number into a 32-bit BACnet ObjectIdentifier.
func EncodeObjectID(objType uint16, instance uint32) uint32 {
	return (uint32(objType&0x03FF) << 22) | (instance & 0x003FFFFF)
}

// DecodeObjectID unpacks a 32-bit BACnet ObjectIdentifier into (objectType, instance).
func DecodeObjectID(raw uint32) (uint16, uint32) {
	return uint16((raw >> 22) & 0x03FF), raw & 0x003FFFFF
}

// EncodeReadPropertyRequest builds a BVLC + NPDU + ConfirmedRequest(ReadProperty) UDP datagram.
func EncodeReadPropertyRequest(invokeID byte, objType uint16, instance uint32, propID uint32) []byte {
	apdu := make([]byte, 0, 24)
	apdu = append(apdu, PDUConfirmedReq, 0x05, invokeID, SvcReadProperty)
	// Context tag 0, length 4: ObjectIdentifier
	apdu = append(apdu, 0x0C)
	apdu = binary.BigEndian.AppendUint32(apdu, EncodeObjectID(objType, instance))
	// Context tag 1: PropertyIdentifier
	apdu = appendContextUnsigned(apdu, 1, propID)
	return wrapBVLC(BVLCFuncUnicast, true, apdu)
}

// EncodeWritePropertyRequest builds a BVLC + NPDU + ConfirmedRequest(WriteProperty) UDP datagram.
func EncodeWritePropertyRequest(invokeID byte, objType uint16, instance uint32, propID uint32, value json.RawMessage, priority int) ([]byte, error) {
	appVal, err := encodeAppValue(objType, propID, value)
	if err != nil {
		return nil, err
	}
	apdu := make([]byte, 0, 32+len(appVal))
	apdu = append(apdu, PDUConfirmedReq, 0x05, invokeID, SvcWriteProperty)
	apdu = append(apdu, 0x0C)
	apdu = binary.BigEndian.AppendUint32(apdu, EncodeObjectID(objType, instance))
	apdu = appendContextUnsigned(apdu, 1, propID)
	apdu = append(apdu, 0x3E) // Opening context tag 3
	apdu = append(apdu, appVal...)
	apdu = append(apdu, 0x3F) // Closing context tag 3
	if priority >= 1 && priority <= 16 {
		apdu = appendContextUnsigned(apdu, 4, uint32(priority))
	}
	return wrapBVLC(BVLCFuncUnicast, true, apdu), nil
}

// EncodeWhoIsRequest builds an unconfirmed BACnet/IP Who-Is datagram (broadcast or unicast).
func EncodeWhoIsRequest(broadcast bool) []byte {
	fn := BVLCFuncUnicast
	if broadcast {
		fn = BVLCFuncBroadcast
	}
	return wrapBVLC(fn, false, []byte{PDUUnconfirmedReq, SvcWhoIs})
}

// IAmInfo represents a parsed BACnet I-Am discovery response.
type IAmInfo struct {
	DeviceInstance uint32
	MaxAPDULength  uint32
	Segmentation   uint32
	VendorID       uint32
}

// EncodeIAmResponse builds a BACnet/IP I-Am unconfirmed datagram (used by simulators and tests).
func EncodeIAmResponse(info IAmInfo) []byte {
	apdu := []byte{PDUUnconfirmedReq, SvcIAm}
	// Application tag 12 (ObjectIdentifier), length 4
	apdu = append(apdu, 0xC4)
	apdu = binary.BigEndian.AppendUint32(apdu, EncodeObjectID(ObjDevice, info.DeviceInstance))
	// Application tag 2 (Unsigned): maxAPDU
	apdu = appendAppUnsigned(apdu, info.MaxAPDULength)
	// Application tag 9 (Enumerated): segmentation
	apdu = appendAppEnumerated(apdu, info.Segmentation)
	// Application tag 2 (Unsigned): vendorID
	apdu = appendAppUnsigned(apdu, info.VendorID)
	return wrapBVLC(BVLCFuncBroadcast, false, apdu)
}

// DecodeIAmResponse parses a BACnet/IP packet and returns IAmInfo if it is an I-Am response.
func DecodeIAmResponse(pkt []byte) (IAmInfo, error) {
	apdu, err := unwrapBVLCAndNPDU(pkt)
	if err != nil {
		return IAmInfo{}, err
	}
	if len(apdu) < 2 || (apdu[0]&0xF0) != PDUUnconfirmedReq || apdu[1] != SvcIAm {
		return IAmInfo{}, fmt.Errorf("not a BACnet I-Am APDU")
	}
	pos := 2
	// 1. ObjectIdentifier (application tag 12, len 4)
	val1, next, err := decodeAppTag(apdu, pos)
	if err != nil {
		return IAmInfo{}, fmt.Errorf("decode I-Am objectId: %w", err)
	}
	objID, ok := val1.(uint32)
	if !ok {
		return IAmInfo{}, fmt.Errorf("I-Am objectId unexpected type")
	}
	objType, devInst := DecodeObjectID(objID)
	if objType != ObjDevice {
		return IAmInfo{}, fmt.Errorf("I-Am objectType %d is not Device(8)", objType)
	}
	pos = next

	// 2. MaxAPDU (Unsigned)
	val2, next, err := decodeAppTag(apdu, pos)
	if err != nil {
		return IAmInfo{}, fmt.Errorf("decode I-Am maxAPDU: %w", err)
	}
	maxAPDU, ok := val2.(uint64)
	if !ok {
		return IAmInfo{}, fmt.Errorf("I-Am maxAPDU unexpected type")
	}
	pos = next

	// 3. Segmentation (Enumerated)
	val3, next, err := decodeAppTag(apdu, pos)
	if err != nil {
		return IAmInfo{}, fmt.Errorf("decode I-Am segmentation: %w", err)
	}
	seg, ok := val3.(uint64)
	if !ok {
		return IAmInfo{}, fmt.Errorf("I-Am segmentation unexpected type")
	}
	pos = next

	// 4. VendorID (Unsigned)
	val4, _, err := decodeAppTag(apdu, pos)
	if err != nil {
		return IAmInfo{}, fmt.Errorf("decode I-Am vendorID: %w", err)
	}
	vendor, ok := val4.(uint64)
	if !ok {
		return IAmInfo{}, fmt.Errorf("I-Am vendorID unexpected type")
	}

	return IAmInfo{
		DeviceInstance: devInst,
		MaxAPDULength:  uint32(maxAPDU),
		Segmentation:   uint32(seg),
		VendorID:       uint32(vendor),
	}, nil
}

// DecodeReadPropertyAck parses a ComplexACK(ReadProperty) and extracts the decoded property value.
func DecodeReadPropertyAck(pkt []byte, expectedInvokeID byte) (any, error) {
	apdu, err := unwrapBVLCAndNPDU(pkt)
	if err != nil {
		return nil, err
	}
	if len(apdu) < 3 {
		return nil, fmt.Errorf("BACnet APDU too short")
	}
	pduType := apdu[0] & 0xF0
	switch pduType {
	case PDUError, PDUReject, PDUAbort:
		return nil, fmt.Errorf("BACnet remote returned error/reject/abort pdu=0x%02X", pduType)
	case PDUComplexACK:
	default:
		return nil, fmt.Errorf("expected ComplexACK (0x30), got 0x%02X", pduType)
	}
	if apdu[1] != expectedInvokeID {
		return nil, fmt.Errorf("BACnet invokeID mismatch: got %d want %d", apdu[1], expectedInvokeID)
	}
	if apdu[2] != SvcReadProperty {
		return nil, fmt.Errorf("BACnet service choice mismatch: got 0x%02X", apdu[2])
	}

	pos := 3
	// Skip context tag 0 (ObjectID), context tag 1 (PropertyID), optional context tag 2 (ArrayIndex)
	// until opening tag 3 (0x3E).
	foundOpen := false
	for pos < len(apdu) {
		b := apdu[pos]
		if b == 0x3E {
			pos++
			foundOpen = true
			break
		}
		_, _, _, next, err := skipTag(apdu, pos)
		if err != nil {
			return nil, fmt.Errorf("scan ReadPropertyAck header: %w", err)
		}
		pos = next
	}
	if !foundOpen || pos >= len(apdu) {
		return nil, fmt.Errorf("ReadPropertyAck missing propertyValue opening tag 0x3E")
	}

	val, next, err := decodeAppTag(apdu, pos)
	if err != nil {
		return nil, fmt.Errorf("decode ReadPropertyAck value: %w", err)
	}
	if next >= len(apdu) || apdu[next] != 0x3F {
		return nil, fmt.Errorf("ReadPropertyAck missing propertyValue closing tag 0x3F")
	}
	// Normalize uint64/uint32 into int64 for converter.Pipeline compatibility.
	switch typed := val.(type) {
	case uint64:
		return int64(typed), nil
	case uint32:
		return int64(typed), nil
	default:
		return val, nil
	}
}

// DecodeSimpleAck verifies a SimpleACK response for WriteProperty.
func DecodeSimpleAck(pkt []byte, expectedInvokeID, expectedService byte) error {
	apdu, err := unwrapBVLCAndNPDU(pkt)
	if err != nil {
		return err
	}
	if len(apdu) < 3 {
		return fmt.Errorf("BACnet SimpleACK too short")
	}
	pduType := apdu[0] & 0xF0
	if pduType == PDUError || pduType == PDUReject || pduType == PDUAbort {
		return fmt.Errorf("BACnet write rejected pdu=0x%02X", pduType)
	}
	if pduType != PDUSimpleACK {
		return fmt.Errorf("expected SimpleACK (0x20), got 0x%02X", pduType)
	}
	if apdu[1] != expectedInvokeID {
		return fmt.Errorf("BACnet SimpleACK invokeID mismatch: got %d want %d", apdu[1], expectedInvokeID)
	}
	if apdu[2] != expectedService {
		return fmt.Errorf("BACnet SimpleACK service mismatch: got 0x%02X", apdu[2])
	}
	return nil
}

func wrapBVLC(bvlcFunc byte, expectingReply bool, apdu []byte) []byte {
	npduCtrl := byte(0x00)
	if expectingReply {
		npduCtrl = 0x04
	}
	totalLen := 4 + 2 + len(apdu)
	pkt := make([]byte, totalLen)
	pkt[0] = BVLCTypeBACnetIP
	pkt[1] = bvlcFunc
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[4] = NPDUVersion
	pkt[5] = npduCtrl
	copy(pkt[6:], apdu)
	return pkt
}

func unwrapBVLCAndNPDU(pkt []byte) ([]byte, error) {
	if len(pkt) < 6 || len(pkt) > MaxBACnetPacketLen {
		return nil, fmt.Errorf("BACnet packet length %d out of bounds", len(pkt))
	}
	if pkt[0] != BVLCTypeBACnetIP {
		return nil, fmt.Errorf("invalid BVLC type 0x%02X", pkt[0])
	}
	bvlcLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if bvlcLen < 6 || bvlcLen > len(pkt) {
		return nil, fmt.Errorf("invalid BVLC length %d (received %d)", bvlcLen, len(pkt))
	}
	bvlcFunc := pkt[1]
	npduOff := 4
	if bvlcFunc == 0x04 {
		// Forwarded-NPDU carries 6-byte originating B/IP address before NPDU.
		npduOff = 10
	}
	if npduOff+2 > bvlcLen {
		return nil, fmt.Errorf("truncated NPDU header")
	}
	if pkt[npduOff] != NPDUVersion {
		return nil, fmt.Errorf("unsupported NPDU version 0x%02X", pkt[npduOff])
	}
	ctrl := pkt[npduOff+1]
	if (ctrl & 0x80) != 0 {
		return nil, fmt.Errorf("network layer message without APDU")
	}
	pos := npduOff + 2
	// Destination specifier (bit 5)
	if (ctrl & 0x20) != 0 {
		if pos+3 > bvlcLen {
			return nil, fmt.Errorf("truncated NPDU destination")
		}
		dlen := int(pkt[pos+2])
		pos += 3 + dlen
	}
	// Source specifier (bit 3)
	if (ctrl & 0x08) != 0 {
		if pos+3 > bvlcLen {
			return nil, fmt.Errorf("truncated NPDU source")
		}
		slen := int(pkt[pos+2])
		pos += 3 + slen
	}
	// Hop count if destination present
	if (ctrl & 0x20) != 0 {
		pos++
	}
	if pos >= bvlcLen {
		return nil, fmt.Errorf("missing APDU payload")
	}
	return pkt[pos:bvlcLen], nil
}

func appendContextUnsigned(dst []byte, tagNum byte, v uint32) []byte {
	enc := encodeUintMinBytes(v)
	dst = append(dst, (tagNum<<4)|0x08|byte(len(enc)))
	return append(dst, enc...)
}

func appendAppUnsigned(dst []byte, v uint32) []byte {
	enc := encodeUintMinBytes(v)
	dst = append(dst, (2<<4)|byte(len(enc)))
	return append(dst, enc...)
}

func appendAppEnumerated(dst []byte, v uint32) []byte {
	enc := encodeUintMinBytes(v)
	dst = append(dst, (9<<4)|byte(len(enc)))
	return append(dst, enc...)
}

func encodeUintMinBytes(v uint32) []byte {
	switch {
	case v <= 0xFF:
		return []byte{byte(v)}
	case v <= 0xFFFF:
		return []byte{byte(v >> 8), byte(v)}
	case v <= 0xFFFFFF:
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
}

func encodeAppValue(objType uint16, propID uint32, raw json.RawMessage) ([]byte, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("decode BACnet write value: %w", err)
	}
	if propID == PropOutOfService {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("OUT_OF_SERVICE expects boolean")
		}
		if b {
			return []byte{0x11}, nil
		}
		return []byte{0x10}, nil
	}
	switch objType {
	case ObjAnalogInput, ObjAnalogOutput, ObjAnalogValue:
		num, ok := v.(json.Number)
		if !ok {
			return nil, fmt.Errorf("analog object expects numeric value")
		}
		f, err := num.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("analog value must be finite number")
		}
		buf := make([]byte, 5)
		buf[0] = 0x44 // Application tag 4 (Real), length 4
		binary.BigEndian.PutUint32(buf[1:], math.Float32bits(float32(f)))
		return buf, nil
	case ObjBinaryInput, ObjBinaryOutput, ObjBinaryValue:
		var enumVal byte
		switch b := v.(type) {
		case bool:
			if b {
				enumVal = 1
			}
		case json.Number:
			n, err := b.Int64()
			if err != nil || (n != 0 && n != 1) {
				return nil, fmt.Errorf("binary object expects boolean or 0/1")
			}
			enumVal = byte(n)
		default:
			return nil, fmt.Errorf("binary object expects boolean or 0/1")
		}
		return []byte{0x91, enumVal}, nil // Application tag 9 (Enumerated), length 1
	case ObjMultiStateInput, ObjMultiStateOutput, ObjMultiStateValue:
		num, ok := v.(json.Number)
		if !ok {
			return nil, fmt.Errorf("multi-state object expects unsigned integer")
		}
		n, err := num.Int64()
		if err != nil || n < 1 || n > 0xFFFF {
			return nil, fmt.Errorf("multi-state value out of range")
		}
		return appendAppUnsigned(nil, uint32(n)), nil
	default:
		return nil, fmt.Errorf("unsupported BACnet writable objectType %d", objType)
	}
}

func skipTag(buf []byte, pos int) (tagNum byte, isContext bool, lvt int, next int, err error) {
	if pos >= len(buf) {
		return 0, false, 0, 0, fmt.Errorf("unexpected EOF at tag")
	}
	b := buf[pos]
	pos++
	tagNum = b >> 4
	isContext = (b & 0x08) != 0
	lvt = int(b & 0x07)
	if tagNum == 0x0F {
		if pos >= len(buf) {
			return 0, false, 0, 0, fmt.Errorf("truncated extended tag")
		}
		tagNum = buf[pos]
		pos++
	}
	if isContext && (lvt == 6 || lvt == 7) {
		return tagNum, isContext, lvt, pos, nil
	}
	// Application boolean encodes value in LVT (0 bytes follow).
	if !isContext && tagNum == 1 {
		return tagNum, isContext, lvt, pos, nil
	}
	length := lvt
	if length == 5 {
		if pos >= len(buf) {
			return 0, false, 0, 0, fmt.Errorf("truncated extended length")
		}
		ext := int(buf[pos])
		pos++
		switch ext {
		case 254:
			if pos+2 > len(buf) {
				return 0, false, 0, 0, fmt.Errorf("truncated 16-bit length")
			}
			length = int(binary.BigEndian.Uint16(buf[pos : pos+2]))
			pos += 2
		case 255:
			if pos+4 > len(buf) {
				return 0, false, 0, 0, fmt.Errorf("truncated 32-bit length")
			}
			rawLen := binary.BigEndian.Uint32(buf[pos : pos+4])
			pos += 4
			if rawLen > uint32(len(buf)-pos) {
				return 0, false, 0, 0, fmt.Errorf("32-bit extended tag length %d exceeds APDU bounds", rawLen)
			}
			length = int(rawLen)
		default:
			length = ext
		}
	}
	if length < 0 || length > len(buf)-pos {
		return 0, false, 0, 0, fmt.Errorf("tag payload exceeds APDU bounds")
	}
	return tagNum, isContext, length, pos + length, nil
}

func decodeAppTag(buf []byte, pos int) (any, int, error) {
	if pos >= len(buf) {
		return nil, 0, fmt.Errorf("unexpected EOF in application tag")
	}
	b := buf[pos]
	if (b & 0x08) != 0 {
		return nil, 0, fmt.Errorf("expected application tag, got context tag 0x%02X", b)
	}
	tagNum := b >> 4
	lvt := int(b & 0x07)
	pos++
	if tagNum == 0x0F {
		if pos >= len(buf) {
			return nil, 0, fmt.Errorf("truncated extended tag")
		}
		tagNum = buf[pos]
		pos++
	}
	if tagNum == 0 { // Null
		return nil, pos, nil
	}
	if tagNum == 1 { // Boolean: LVT is 0 or 1
		return lvt != 0, pos, nil
	}
	length := lvt
	if length == 5 {
		if pos >= len(buf) {
			return nil, 0, fmt.Errorf("truncated extended length")
		}
		ext := int(buf[pos])
		pos++
		switch ext {
		case 254:
			if pos+2 > len(buf) {
				return nil, 0, fmt.Errorf("truncated uint16 length")
			}
			length = int(binary.BigEndian.Uint16(buf[pos : pos+2]))
			pos += 2
		case 255:
			if pos+4 > len(buf) {
				return nil, 0, fmt.Errorf("truncated 32-bit length")
			}
			rawLen := binary.BigEndian.Uint32(buf[pos : pos+4])
			pos += 4
			if rawLen > uint32(len(buf)-pos) {
				return nil, 0, fmt.Errorf("32-bit extended tag length %d exceeds APDU bounds", rawLen)
			}
			length = int(rawLen)
		default:
			length = ext
		}
	}
	if length < 0 || length > len(buf)-pos {
		return nil, 0, fmt.Errorf("application tag value out of bounds")
	}
	data := buf[pos : pos+length]
	next := pos + length

	switch tagNum {
	case 2, 9: // Unsigned or Enumerated
		if length == 0 || length > 8 {
			return nil, 0, fmt.Errorf("invalid unsigned/enum length %d", length)
		}
		var u uint64
		for _, c := range data {
			u = (u << 8) | uint64(c)
		}
		return u, next, nil
	case 3: // Signed
		if length == 0 || length > 8 {
			return nil, 0, fmt.Errorf("invalid signed length %d", length)
		}
		var v int64
		if (data[0] & 0x80) != 0 {
			v = -1
		}
		for _, c := range data {
			v = (v << 8) | int64(c)
		}
		return v, next, nil
	case 4: // Real (float32)
		if length != 4 {
			return nil, 0, fmt.Errorf("invalid Real length %d", length)
		}
		f := float64(math.Float32frombits(binary.BigEndian.Uint32(data)))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, 0, fmt.Errorf("non-finite BACnet Real")
		}
		return f, next, nil
	case 5: // Double (float64)
		if length != 8 {
			return nil, 0, fmt.Errorf("invalid Double length %d", length)
		}
		f := math.Float64frombits(binary.BigEndian.Uint64(data))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, 0, fmt.Errorf("non-finite BACnet Double")
		}
		return f, next, nil
	case 7: // CharacterString (first byte is charset, 0x00 = UTF-8)
		if length < 1 {
			return "", next, nil
		}
		return string(data[1:]), next, nil
	case 8: // BitString (first byte is unused bits)
		if length < 1 {
			return int64(0), next, nil
		}
		if length == 2 {
			return int64(data[1]), next, nil
		}
		return fmt.Sprintf("%x", data[1:]), next, nil
	case 12: // ObjectIdentifier
		if length != 4 {
			return nil, 0, fmt.Errorf("invalid ObjectIdentifier length %d", length)
		}
		return binary.BigEndian.Uint32(data), next, nil
	default:
		return fmt.Sprintf("%x", data), next, nil
	}
}

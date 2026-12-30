package modbus

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func strPtr(s string) *string { return &s }
func intPtr(v int) *int       { return &v }

// memSlave is a thread-safe in-memory Modbus slave supporting all 8 function codes
// for both RTU (over net.Pipe) and TCP (over loopback TCP) tests.
type memSlave struct {
	mu              sync.Mutex
	slaveID         byte
	coils           [256]bool
	discreteInputs  [256]bool
	holdingRegs     [256]uint16
	inputRegs       [256]uint16
	corruptNextCRC  bool
	exceptionCode   byte
	responseDelay   time.Duration
	wrongTxIDOnce   bool
	activeInFlight  atomic.Int32
	maxConcurrency  atomic.Int32
	transactionHits atomic.Int32
}

func (s *memSlave) handlePDU(unitID byte, pdu []byte) []byte {
	cur := s.activeInFlight.Add(1)
	for {
		prev := s.maxConcurrency.Load()
		if cur <= prev || s.maxConcurrency.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer s.activeInFlight.Add(-1)
	s.transactionHits.Add(1)

	s.mu.Lock()
	delay := s.responseDelay
	exc := s.exceptionCode
	s.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if len(pdu) < 5 {
		return []byte{pdu[0] | 0x80, 0x03}
	}
	fc := pdu[0]
	if exc != 0 {
		return []byte{fc | 0x80, exc}
	}
	addr := binary.BigEndian.Uint16(pdu[1:3])

	s.mu.Lock()
	defer s.mu.Unlock()
	switch fc {
	case FCReadCoils, FCReadDiscreteInputs:
		qty := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr)+int(qty) > len(s.coils) {
			return []byte{fc | 0x80, 0x02}
		}
		bc := (int(qty) + 7) / 8
		resp := make([]byte, 2+bc)
		resp[0] = fc
		resp[1] = byte(bc)
		src := &s.coils
		if fc == FCReadDiscreteInputs {
			src = &s.discreteInputs
		}
		for i := 0; i < int(qty); i++ {
			if src[int(addr)+i] {
				resp[2+i/8] |= 1 << uint(i%8)
			}
		}
		return resp

	case FCReadHoldingRegisters, FCReadInputRegisters:
		qty := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr)+int(qty) > len(s.holdingRegs) {
			return []byte{fc | 0x80, 0x02}
		}
		resp := make([]byte, 2+int(qty)*2)
		resp[0] = fc
		resp[1] = byte(qty * 2)
		src := &s.holdingRegs
		if fc == FCReadInputRegisters {
			src = &s.inputRegs
		}
		for i := 0; i < int(qty); i++ {
			binary.BigEndian.PutUint16(resp[2+i*2:2+i*2+2], src[int(addr)+i])
		}
		return resp

	case FCWriteSingleCoil:
		val := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr) >= len(s.coils) {
			return []byte{fc | 0x80, 0x02}
		}
		if val != 0x0000 && val != 0xFF00 {
			return []byte{fc | 0x80, 0x03}
		}
		s.coils[addr] = val == 0xFF00
		return append([]byte(nil), pdu[:5]...)

	case FCWriteSingleRegister:
		val := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr) >= len(s.holdingRegs) {
			return []byte{fc | 0x80, 0x02}
		}
		s.holdingRegs[addr] = val
		return append([]byte(nil), pdu[:5]...)

	case FCWriteMultipleCoils:
		qty := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr)+int(qty) > len(s.coils) {
			return []byte{fc | 0x80, 0x02}
		}
		data := pdu[6:]
		for i := 0; i < int(qty); i++ {
			s.coils[int(addr)+i] = (data[i/8] & (1 << uint(i%8))) != 0
		}
		return append([]byte(nil), pdu[:5]...)

	case FCWriteMultipleRegisters:
		qty := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr)+int(qty) > len(s.holdingRegs) {
			return []byte{fc | 0x80, 0x02}
		}
		data := pdu[6:]
		for i := 0; i < int(qty); i++ {
			s.holdingRegs[int(addr)+i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
		}
		return append([]byte(nil), pdu[:5]...)

	default:
		return []byte{fc | 0x80, 0x01}
	}
}

func (s *memSlave) serveRTU(conn net.Conn) {
	defer conn.Close()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		var req []byte
		switch hdr[1] {
		case FCReadCoils, FCReadDiscreteInputs, FCReadHoldingRegisters, FCReadInputRegisters, FCWriteSingleCoil, FCWriteSingleRegister:
			req = make([]byte, 8)
			req[0], req[1] = hdr[0], hdr[1]
			if _, err := io.ReadFull(conn, req[2:]); err != nil {
				return
			}
		case FCWriteMultipleCoils, FCWriteMultipleRegisters:
			var meta [5]byte
			if _, err := io.ReadFull(conn, meta[:]); err != nil {
				return
			}
			bc := int(meta[4])
			req = make([]byte, 7+bc+2)
			req[0], req[1] = hdr[0], hdr[1]
			copy(req[2:7], meta[:])
			if _, err := io.ReadFull(conn, req[7:]); err != nil {
				return
			}
		default:
			return
		}
		if !VerifyCRC16(req) {
			continue
		}
		respPDU := s.handlePDU(req[0], req[1:len(req)-2])
		resp := AppendCRC16(append([]byte{req[0]}, respPDU...))
		s.mu.Lock()
		corrupt := s.corruptNextCRC
		s.corruptNextCRC = false
		s.mu.Unlock()
		if corrupt {
			resp[len(resp)-1] ^= 0xFF
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (s *memSlave) startTCP(t *testing.T) (string, func(), func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			go func(nc net.Conn) {
				defer func() {
					mu.Lock()
					delete(conns, nc)
					mu.Unlock()
					_ = nc.Close()
				}()
				for {
					var mbap [7]byte
					if _, err := io.ReadFull(nc, mbap[:]); err != nil {
						return
					}
					txID := binary.BigEndian.Uint16(mbap[0:2])
					length := int(binary.BigEndian.Uint16(mbap[4:6]))
					unitID := mbap[6]
					pdu := make([]byte, length-1)
					if _, err := io.ReadFull(nc, pdu); err != nil {
						return
					}
					respPDU := s.handlePDU(unitID, pdu)
					s.mu.Lock()
					if s.wrongTxIDOnce {
						txID++
						s.wrongTxIDOnce = false
					}
					s.mu.Unlock()
					frame := BuildMBAPFrame(txID, unitID, respPDU)
					if _, err := nc.Write(frame); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	dropAll := func() {
		mu.Lock()
		for c := range conns {
			_ = c.Close()
			delete(conns, c)
		}
		mu.Unlock()
	}
	stop := func() {
		_ = ln.Close()
		dropAll()
	}
	return ln.Addr().String(), dropAll, stop
}

func TestADR0647GoldenRTUFrameAndCRC16(t *testing.T) {
	// ADR 0647 §2.9(3): slave=1, fc=03, addr=0, qty=2 -> 01 03 00 00 00 02 C4 0B
	frame, err := BuildRTUReadFrame(api.ReadRequest{
		SlaveAddress:    1,
		FunctionCode:    "03",
		RegisterAddress: 0,
		Quantity:        2,
	})
	if err != nil {
		t.Fatalf("BuildRTUReadFrame: %v", err)
	}
	want, _ := hex.DecodeString("010300000002c40b")
	if !bytes.Equal(frame, want) {
		t.Fatalf("ADR 0647 golden frame mismatch: got %X, want %X", frame, want)
	}
	if !VerifyCRC16(frame) {
		t.Fatal("VerifyCRC16 failed on valid golden frame")
	}

	// ADR 0647 §4: slave=1, fc=03, addr=0, qty=1 -> 01 03 00 00 00 01 84 0A
	frame1, err := BuildRTUReadFrame(api.ReadRequest{
		SlaveAddress:    1,
		FunctionCode:    "03",
		RegisterAddress: 0,
		Quantity:        1,
	})
	if err != nil {
		t.Fatalf("BuildRTUReadFrame qty=1: %v", err)
	}
	want1, _ := hex.DecodeString("010300000001840a")
	if !bytes.Equal(frame1, want1) {
		t.Fatalf("ADR 0647 qty=1 frame mismatch: got %X, want %X", frame1, want1)
	}

	corrupted := append([]byte(nil), frame...)
	corrupted[len(corrupted)-1] ^= 0x01
	if VerifyCRC16(corrupted) {
		t.Fatal("VerifyCRC16 accepted corrupted CRC")
	}
}

func TestModbusRTUAll8FunctionCodesErrorsAndMutexSerialization(t *testing.T) {
	ctx := context.Background()
	slave := &memSlave{slaveID: 1}
	slave.discreteInputs[0] = true
	slave.discreteInputs[2] = true
	slave.inputRegs[0] = 235
	slave.inputRegs[1] = 560

	clientPipe, serverPipe := net.Pipe()
	go slave.serveRTU(serverPipe)

	rtu := NewRTUClientWithTransport(config.ModbusRTUBusEntry{
		ID: "rs485-test", Device: "pipe", BaudRate: 9600, DataBits: 8, Parity: "N", StopBits: 1,
		TimeoutMs: 250, FrameDelayMs: 5,
	}, clientPipe)
	defer rtu.Close()

	// FC 05: Write Single Coil (0xFF00 -> ON)
	if err := rtu.Write(ctx, api.WriteRequest{
		SlaveAddress: 1, FunctionCode: "05", RegisterAddress: 2, Quantity: 1, RegisterValue: 0xFF00,
	}); err != nil {
		t.Fatalf("FC 05 write ON: %v", err)
	}
	// FC 01: Read Coils
	res01, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "01", RegisterAddress: 0, Quantity: 4})
	if err != nil || len(res01.Coils) != 4 || res01.Coils[0] || !res01.Coils[2] {
		t.Fatalf("FC 01 unexpected: %+v err=%v", res01, err)
	}
	// FC 0F: Write Multiple Coils
	if err := rtu.Write(ctx, api.WriteRequest{
		SlaveAddress: 1, FunctionCode: "0F", RegisterAddress: 0, Quantity: 4, CoilValues: []bool{true, false, false, true},
	}); err != nil {
		t.Fatalf("FC 0F write: %v", err)
	}
	res01, err = rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "01", RegisterAddress: 0, Quantity: 4})
	if err != nil || !res01.Coils[0] || res01.Coils[1] || res01.Coils[2] || !res01.Coils[3] {
		t.Fatalf("FC 01 after 0F unexpected: %+v err=%v", res01, err)
	}

	// FC 02: Read Discrete Inputs
	res02, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "02", RegisterAddress: 0, Quantity: 3})
	if err != nil || len(res02.Coils) != 3 || !res02.Coils[0] || res02.Coils[1] || !res02.Coils[2] {
		t.Fatalf("FC 02 unexpected: %+v err=%v", res02, err)
	}

	// FC 06: Write Single Register
	if err := rtu.Write(ctx, api.WriteRequest{
		SlaveAddress: 1, FunctionCode: "06", RegisterAddress: 10, Quantity: 1, RegisterValue: 1234,
	}); err != nil {
		t.Fatalf("FC 06 write: %v", err)
	}
	// FC 10: Write Multiple Registers
	if err := rtu.Write(ctx, api.WriteRequest{
		SlaveAddress: 1, FunctionCode: "10", RegisterAddress: 11, Quantity: 2, RegisterValues: []uint16{0x1234, 0x5678},
	}); err != nil {
		t.Fatalf("FC 10 write: %v", err)
	}
	// FC 03: Read Holding Registers
	res03, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 10, Quantity: 3})
	if err != nil || len(res03.Registers) != 3 || res03.Registers[0] != 1234 || res03.Registers[1] != 0x1234 || res03.Registers[2] != 0x5678 {
		t.Fatalf("FC 03 unexpected: %+v err=%v", res03, err)
	}

	// FC 04: Read Input Registers
	res04, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "04", RegisterAddress: 0, Quantity: 2})
	if err != nil || len(res04.Registers) != 2 || res04.Registers[0] != 235 || res04.Registers[1] != 560 {
		t.Fatalf("FC 04 unexpected: %+v err=%v", res04, err)
	}

	// CRC error detection
	slave.mu.Lock()
	slave.corruptNextCRC = true
	slave.mu.Unlock()
	if _, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 0, Quantity: 1}); api.ErrorCode(err) != api.ErrCodeCRCMismatch {
		t.Fatalf("expected MODBUS_CRC_MISMATCH, got %v", err)
	}

	// Modbus Exception response (fc|0x80 + code 0x02)
	slave.mu.Lock()
	slave.exceptionCode = 0x02
	slave.mu.Unlock()
	_, err = rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 0, Quantity: 1})
	var me *api.ModbusError
	if !errors.As(err, &me) || me.Code != api.ErrCodeException || me.ExceptionCode != 0x02 {
		t.Fatalf("expected MODBUS_EXCEPTION(0x02), got %v", err)
	}
	slave.mu.Lock()
	slave.exceptionCode = 0
	slave.mu.Unlock()

	// Concurrent callers MUST be strictly serialized by bus mutex (maxConcurrency == 1).
	slave.mu.Lock()
	slave.responseDelay = 10 * time.Millisecond
	slave.mu.Unlock()
	slave.maxConcurrency.Store(0)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				if _, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 10, Quantity: 1}); err != nil {
					t.Errorf("concurrent read failed: %v", err)
				}
			} else {
				if err := rtu.Write(ctx, api.WriteRequest{SlaveAddress: 1, FunctionCode: "06", RegisterAddress: 20, Quantity: 1, RegisterValue: uint16(idx)}); err != nil {
					t.Errorf("concurrent write failed: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
	if got := slave.maxConcurrency.Load(); got != 1 {
		t.Fatalf("RTU bus mutex failed to serialize concurrent calls: maxConcurrency=%d", got)
	}

	// Timeout enforcement
	slave.mu.Lock()
	slave.responseDelay = 500 * time.Millisecond
	slave.mu.Unlock()
	if _, err := rtu.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 0, Quantity: 1}); api.ErrorCode(err) != api.ErrCodeTimeout {
		t.Fatalf("expected MODBUS_TIMEOUT, got %v", err)
	}
}

func TestModbusTCPAll8FCsAutoReconnectAndMismatch(t *testing.T) {
	ctx := context.Background()
	slave := &memSlave{slaveID: 1}
	slave.inputRegs[0] = 420
	addr, dropAll, stop := slave.startTCP(t)
	defer stop()

	tcp := NewTCPClient(config.ModbusTCPEndpointEntry{
		ID: "plc-loopback", Address: addr, TimeoutMs: 300,
	})
	defer tcp.Close()

	// Write & read registers & coils across TCP.
	if err := tcp.Write(ctx, api.WriteRequest{SlaveAddress: 1, FunctionCode: "05", RegisterAddress: 1, Quantity: 1, RegisterValue: 0xFF00}); err != nil {
		t.Fatalf("TCP FC 05: %v", err)
	}
	if err := tcp.Write(ctx, api.WriteRequest{SlaveAddress: 1, FunctionCode: "0F", RegisterAddress: 2, Quantity: 2, CoilValues: []bool{true, false}}); err != nil {
		t.Fatalf("TCP FC 0F: %v", err)
	}
	res01, err := tcp.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "01", RegisterAddress: 1, Quantity: 3})
	if err != nil || !res01.Coils[0] || !res01.Coils[1] || res01.Coils[2] {
		t.Fatalf("TCP FC 01: %+v err=%v", res01, err)
	}
	if err := tcp.Write(ctx, api.WriteRequest{SlaveAddress: 1, FunctionCode: "06", RegisterAddress: 5, Quantity: 1, RegisterValue: 777}); err != nil {
		t.Fatalf("TCP FC 06: %v", err)
	}
	if err := tcp.Write(ctx, api.WriteRequest{SlaveAddress: 1, FunctionCode: "10", RegisterAddress: 6, Quantity: 2, RegisterValues: []uint16{11, 22}}); err != nil {
		t.Fatalf("TCP FC 10: %v", err)
	}
	res03, err := tcp.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 5, Quantity: 3})
	if err != nil || len(res03.Registers) != 3 || res03.Registers[0] != 777 || res03.Registers[1] != 11 || res03.Registers[2] != 22 {
		t.Fatalf("TCP FC 03: %+v err=%v", res03, err)
	}

	// Simulate abrupt peer disconnect -> TCPClient MUST auto-reconnect seamlessly!
	dropAll()
	time.Sleep(20 * time.Millisecond)
	res04, err := tcp.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "04", RegisterAddress: 0, Quantity: 1})
	if err != nil || len(res04.Registers) != 1 || res04.Registers[0] != 420 {
		t.Fatalf("TCP auto-reconnect read failed: %+v err=%v", res04, err)
	}

	// Transaction ID mismatch MUST return MODBUS_TX_MISMATCH and recover on next call.
	slave.mu.Lock()
	slave.wrongTxIDOnce = true
	slave.mu.Unlock()
	if _, err := tcp.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "04", RegisterAddress: 0, Quantity: 1}); api.ErrorCode(err) != api.ErrCodeTransactionMismatch {
		t.Fatalf("expected MODBUS_TX_MISMATCH, got %v", err)
	}
	if _, err := tcp.Read(ctx, api.ReadRequest{SlaveAddress: 1, FunctionCode: "04", RegisterAddress: 0, Quantity: 1}); err != nil {
		t.Fatalf("recovery after tx mismatch failed: %v", err)
	}
}

func TestPointDecoderAllTypesEndiannessExactDecimalAndDynamicAddress(t *testing.T) {
	// Test exact decimal math with zero binary float drift:
	// INT16 372 * 0.1 + (-10) = 27.2 (in binary float64 this would drift to 27.200000000000003!)
	// INT16 -235 * 0.1 = -23.5
	// UINT16 65535 * 0.01 = 655.35
	// INT32 BIG_ENDIAN (-100000 = 0xFFFE7960) -> regs [0xFFFE, 0x7960]
	// UINT32 LITTLE_ENDIAN (0x12345678 -> word-swapped [0x5678, 0x1234])
	// FLOAT32 BIG_ENDIAN (26.5 = 0x41D40000) -> regs [0x41D4, 0x0000]
	// FLOAT32 LITTLE_ENDIAN (-12.25 = 0xC1440000 -> word-swapped [0x0000, 0xC144])
	f32BE := math.Float32bits(26.5)
	f32LE := math.Float32bits(-12.25)
	neg235 := int16(-235)
	regs := []uint16{
		372,
		uint16(neg235),
		65535,
		0xFFFE, 0x7960, // INT32 BE = -100000
		0x5678, 0x1234, // UINT32 LE = 0x12345678 = 305419896
		uint16(f32BE >> 16), uint16(f32BE & 0xFFFF), // FLOAT32 BE = 26.5
		uint16(f32LE & 0xFFFF), uint16(f32LE >> 16), // FLOAT32 LE = -12.25
	}

	task := canonical.ModbusTask{
		TaskID: "01920000-0000-7000-8000-000000000001", FunctionCode: "03", Quantity: len(regs),
		Points: []canonical.ModbusPoint{
			{PropertyKey: "t_drift_free", DataType: "INT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.1"), Offset: strPtr("-10"), RegisterOffset: 0},
			{PropertyKey: "t_neg", DataType: "INT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.1"), Offset: strPtr("0"), RegisterOffset: 1},
			{PropertyKey: "u16", DataType: "UINT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.01"), RegisterOffset: 2},
			{PropertyKey: "i32_be", DataType: "INT32", ByteOrder: "BIG_ENDIAN", RegisterOffset: 3},
			{PropertyKey: "u32_le", DataType: "UINT32", ByteOrder: "LITTLE_ENDIAN", RegisterOffset: 5},
			{PropertyKey: "f32_be", DataType: "FLOAT32", ByteOrder: "BIG_ENDIAN", Scale: strPtr("1"), RegisterOffset: 7},
			{PropertyKey: "f32_le", DataType: "FLOAT32", ByteOrder: "LITTLE_ENDIAN", Offset: strPtr("0.25"), RegisterOffset: 9},
		},
	}

	got, err := DecodePoints(task, api.ReadResult{Registers: regs})
	if err != nil {
		t.Fatalf("DecodePoints failed: %v", err)
	}
	expected := map[string]string{
		"t_drift_free": "27.2",
		"t_neg":        "-23.5",
		"u16":          "655.35",
		"i32_be":       "-100000",
		"u32_le":       "305419896",
		"f32_be":       "26.5",
		"f32_le":       "-12",
	}
	for k, want := range expected {
		if string(got[k]) != want {
			t.Errorf("decoded %s = %s, want %s", k, string(got[k]), want)
		}
	}

	// BIT decoding from coils (FC 01) -> JSON boolean true/false.
	bitVal, err := DecodePoint("01", canonical.ModbusPoint{PropertyKey: "pump", DataType: "BIT", ByteOrder: "BIG_ENDIAN", RegisterOffset: 1}, api.ReadResult{Coils: []bool{false, true}})
	if err != nil || string(bitVal) != "true" {
		t.Fatalf("BIT coil decode = %q err=%v", string(bitVal), err)
	}

	// Reject NaN and +Inf/-Inf FLOAT32.
	for name, bits := range map[string]uint32{
		"NaN":  0x7FC00000,
		"+Inf": 0x7F800000,
		"-Inf": 0xFF800000,
	} {
		_, err := DecodePoint("03", canonical.ModbusPoint{
			PropertyKey: "f", DataType: "FLOAT32", ByteOrder: "BIG_ENDIAN", RegisterOffset: 0,
		}, api.ReadResult{Registers: []uint16{uint16(bits >> 16), uint16(bits & 0xFFFF)}})
		if err == nil {
			t.Errorf("expected FLOAT32 %s to be rejected", name)
		}
	}

	// Reject 32-bit point when registerOffset+1 >= quantity.
	if _, err := DecodePoint("03", canonical.ModbusPoint{
		PropertyKey: "short", DataType: "INT32", ByteOrder: "BIG_ENDIAN", RegisterOffset: 0,
	}, api.ReadResult{Registers: []uint16{1234}}); err == nil {
		t.Fatal("expected out-of-bounds 32-bit point to be rejected")
	}

	// Dynamic RegisterAddressPropertyKey resolution from SQLite local_device_shadow.
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "dyn.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	writeTask := canonical.ModbusTask{
		TaskID:                     "01920000-0000-7000-8000-000000000002",
		TargetSubDeviceKey:         "plc-01",
		SlaveAddress:               1,
		FunctionCode:               "06",
		RegisterAddress:            0,
		Quantity:                   1,
		RegisterValue:              intPtr(99),
		RegisterAddressPropertyKey: strPtr("dyn_addr"),
	}
	// Missing property -> MODBUS_DYNAMIC_ADDRESS_INVALID
	if _, err := ResolveWriteRegisterAddress(ctx, st, writeTask); api.ErrorCode(err) != api.ErrCodeDynamicAddress {
		t.Fatalf("expected MODBUS_DYNAMIC_ADDRESS_INVALID when missing, got %v", err)
	}
	// Valid address -> 120
	_ = st.UpsertReportedShadow(ctx, "plc-01", "dyn_addr", "120", 1000)
	addr, err := ResolveWriteRegisterAddress(ctx, st, writeTask)
	if err != nil || addr != 120 {
		t.Fatalf("expected dynamic addr 120, got %d err=%v", addr, err)
	}
	// Out of range (70000) -> MODBUS_DYNAMIC_ADDRESS_INVALID
	_ = st.UpsertReportedShadow(ctx, "plc-01", "dyn_addr", "70000", 2000)
	if _, err := ResolveWriteRegisterAddress(ctx, st, writeTask); api.ErrorCode(err) != api.ErrCodeDynamicAddress {
		t.Fatalf("expected MODBUS_DYNAMIC_ADDRESS_INVALID for 70000, got %v", err)
	}
	// Fractional (12.5) -> MODBUS_DYNAMIC_ADDRESS_INVALID
	_ = st.UpsertReportedShadow(ctx, "plc-01", "dyn_addr", "12.5", 3000)
	if _, err := ResolveWriteRegisterAddress(ctx, st, writeTask); api.ErrorCode(err) != api.ErrCodeDynamicAddress {
		t.Fatalf("expected MODBUS_DYNAMIC_ADDRESS_INVALID for 12.5, got %v", err)
	}
}

package s7

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

// simS7PLC implements a loopback RFC 1006 + COTP + S7comm PLC simulator with DB1 and Merker memory.
type simS7PLC struct {
	mu     sync.Mutex
	db1    [256]byte
	merker [256]byte
	ln     net.Listener
	wg     sync.WaitGroup
}

func startSimS7PLC(t *testing.T) *simS7PLC {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sim S7 PLC: %v", err)
	}
	plc := &simS7PLC{ln: ln}
	// Seed DB1.REAL4 = 12.5, DB1.DBW0 = 320, DB1.DBX8.3 = true, MW10 = -15
	binary.BigEndian.PutUint16(plc.db1[0:2], 320)
	binary.BigEndian.PutUint32(plc.db1[4:8], math.Float32bits(12.5))
	plc.db1[8] = 1 << 3
	neg15 := int16(-15)
	binary.BigEndian.PutUint16(plc.merker[10:12], uint16(neg15))

	plc.wg.Add(1)
	go func() {
		defer plc.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			plc.wg.Add(1)
			go func(c net.Conn) {
				defer plc.wg.Done()
				defer c.Close()
				plc.handleConn(c)
			}(conn)
		}
	}()
	return plc
}

func (p *simS7PLC) addr() (string, int) {
	ta := p.ln.Addr().(*net.TCPAddr)
	return ta.IP.String(), ta.Port
}

func (p *simS7PLC) close() {
	_ = p.ln.Close()
	p.wg.Wait()
}

func (p *simS7PLC) handleConn(conn net.Conn) {
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if totalLen < 5 || totalLen > maxTPKTBytes {
			return
		}
		payload := make([]byte, totalLen-4)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		if len(payload) < 2 {
			return
		}
		switch payload[1] {
		case cotpCR:
			cc := []byte{6, cotpCC, 0x00, 0x01, 0x00, 0x01, 0x00}
			p.writeTPKT(conn, cc)
		case cotpDT:
			s7 := payload[1+int(payload[0]):]
			if len(s7) < 10 || s7[0] != s7ProtocolID {
				return
			}
			pduRef := binary.BigEndian.Uint16(s7[4:6])
			paramLen := int(binary.BigEndian.Uint16(s7[6:8]))
			dataLen := int(binary.BigEndian.Uint16(s7[8:10]))
			if len(s7) < 10+paramLen+dataLen {
				return
			}
			param := s7[10 : 10+paramLen]
			data := s7[10+paramLen : 10+paramLen+dataLen]
			switch param[0] {
			case s7FuncSetup:
				respParam := []byte{s7FuncSetup, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0}
				p.writeS7Ack(conn, pduRef, respParam, nil)
			case s7FuncReadVar:
				respData := p.handleReadVar(param)
				p.writeS7Ack(conn, pduRef, []byte{s7FuncReadVar, 0x01}, respData)
			case s7FuncWriteVar:
				ret := p.handleWriteVar(param, data)
				p.writeS7Ack(conn, pduRef, []byte{s7FuncWriteVar, 0x01}, []byte{ret})
			}
		}
	}
}

func (p *simS7PLC) handleReadVar(param []byte) []byte {
	if len(param) < 14 {
		return []byte{0x05, 0x00, 0x00, 0x00}
	}
	ts := param[5]
	count := int(binary.BigEndian.Uint16(param[6:8]))
	area := param[10]
	bitAddr := (uint32(param[11]) << 16) | (uint32(param[12]) << 8) | uint32(param[13])
	byteOff := int(bitAddr / 8)
	bitOff := uint8(bitAddr % 8)

	p.mu.Lock()
	defer p.mu.Unlock()
	mem := p.areaBuf(area)
	if mem == nil || byteOff+count > len(mem) {
		return []byte{0x05, 0x00, 0x00, 0x00}
	}
	if ts == 0x01 { // BIT
		val := byte(0)
		if (mem[byteOff] & (1 << bitOff)) != 0 {
			val = 1
		}
		return []byte{s7RetSuccess, 0x03, 0x00, 0x01, val}
	}
	out := make([]byte, 4+count)
	out[0] = s7RetSuccess
	out[1] = 0x04 // BYTE (length in bits)
	binary.BigEndian.PutUint16(out[2:4], uint16(count*8))
	copy(out[4:], mem[byteOff:byteOff+count])
	return out
}

func (p *simS7PLC) handleWriteVar(param, data []byte) byte {
	if len(param) < 14 || len(data) < 5 {
		return 0x05
	}
	ts := param[5]
	count := int(binary.BigEndian.Uint16(param[6:8]))
	area := param[10]
	bitAddr := (uint32(param[11]) << 16) | (uint32(param[12]) << 8) | uint32(param[13])
	byteOff := int(bitAddr / 8)
	bitOff := uint8(bitAddr % 8)

	p.mu.Lock()
	defer p.mu.Unlock()
	mem := p.areaBuf(area)
	if mem == nil || byteOff+count > len(mem) {
		return 0x05
	}
	if ts == 0x01 { // BIT
		if data[4] != 0 {
			mem[byteOff] |= 1 << bitOff
		} else {
			mem[byteOff] &^= 1 << bitOff
		}
		return s7RetSuccess
	}
	if len(data) < 4+count {
		return 0x05
	}
	copy(mem[byteOff:byteOff+count], data[4:4+count])
	return s7RetSuccess
}

func (p *simS7PLC) areaBuf(area byte) []byte {
	switch area {
	case AreaDB:
		return p.db1[:]
	case AreaMerker:
		return p.merker[:]
	default:
		return nil
	}
}

func (p *simS7PLC) writeS7Ack(conn net.Conn, pduRef uint16, param, data []byte) {
	s7 := make([]byte, 12+len(param)+len(data))
	s7[0] = s7ProtocolID
	s7[1] = s7AckData
	binary.BigEndian.PutUint16(s7[4:6], pduRef)
	binary.BigEndian.PutUint16(s7[6:8], uint16(len(param)))
	binary.BigEndian.PutUint16(s7[8:10], uint16(len(data)))
	copy(s7[12:], param)
	copy(s7[12+len(param):], data)
	dt := append([]byte{0x02, cotpDT, 0x80}, s7...)
	p.writeTPKT(conn, dt)
}

func (p *simS7PLC) writeTPKT(conn net.Conn, payload []byte) {
	total := 4 + len(payload)
	frame := make([]byte, total)
	frame[0] = tpktVersion
	binary.BigEndian.PutUint16(frame[2:4], uint16(total))
	copy(frame[4:], payload)
	_, _ = conn.Write(frame)
}

func TestS7AddressParserAndCodec(t *testing.T) {
	cases := []struct {
		raw   string
		area  byte
		db    uint16
		byteO uint32
		bitO  uint8
		isBit bool
	}{
		{"DB1.REAL4", AreaDB, 1, 4, 0, false},
		{"DB10.DBX8.3", AreaDB, 10, 8, 3, true},
		{"MW20", AreaMerker, 0, 20, 0, false},
		{"Q0.5", AreaOutputs, 0, 0, 5, true},
		{"IX2.7", AreaInputs, 0, 2, 7, true},
	}
	for _, tc := range cases {
		a, err := ParseAddress(tc.raw)
		if err != nil {
			t.Fatalf("ParseAddress(%q) failed: %v", tc.raw, err)
		}
		if a.Area != tc.area || a.DBNumber != tc.db || a.ByteOffset != tc.byteO || a.BitOffset != tc.bitO || a.IsBit != tc.isBit {
			t.Fatalf("ParseAddress(%q) mismatch: got %+v", tc.raw, a)
		}
	}
	for _, bad := range []string{"", "DB0.DBX0.0", "DB1.DBX0.8", "X10", "DB1.STRING0"} {
		if _, err := ParseAddress(bad); err == nil {
			t.Fatalf("expected ParseAddress(%q) to fail", bad)
		}
	}
}

func TestS7ConnectorReadWriteAndProbeLoopback(t *testing.T) {
	plc := startSimS7PLC(t)
	defer plc.close()
	host, port := plc.addr()

	// 1. Controlled Probe succeeds and negotiates PDU size.
	pduSize, err := Probe(context.Background(), host, port, 0, 1, "S7_1200", 2*time.Second)
	if err != nil || pduSize < 240 {
		t.Fatalf("S7 Probe failed: pdu=%d err=%v", pduSize, err)
	}

	// 2. Connector reads DB1.REAL4, DB1.DBW0, DB1.DBX8.3, MW10 and writes DB1.REAL4 + DB1.DBX8.3.
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000201",
		ConnectorType:     "SIEMENS_S7",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "sim-s7",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Host:      strPtr(host),
			PLCModel:  strPtr("S7_1200"),
			Port:      intPtr(port),
			Rack:      intPtr(0),
			Slot:      intPtr(1),
			TimeoutMs: intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{
			{DataType: strPtr("FLOAT32"), ModelVersion: strPtr("1.0.0"), PropertyKey: "pressure", S7Address: strPtr("DB1.REAL4"), SubDeviceKey: "plc_s7_01", Writable: true},
			{DataType: strPtr("UINT16"), ModelVersion: strPtr("1.0.0"), PropertyKey: "rpm", S7Address: strPtr("DB1.DBW0"), SubDeviceKey: "plc_s7_01"},
			{DataType: strPtr("BOOL"), ModelVersion: strPtr("1.0.0"), PropertyKey: "running", S7Address: strPtr("DB1.DBX8.3"), SubDeviceKey: "plc_s7_01", Writable: true},
			{DataType: strPtr("INT16"), ModelVersion: strPtr("1.0.0"), PropertyKey: "offset_temp", S7Address: strPtr("MW10"), SubDeviceKey: "plc_s7_01"},
		},
	}

	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector failed: %v", err)
	}
	sampleCh := make(chan api.PointSample, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Start(ctx, 9, func(_ context.Context, s api.PointSample) {
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = conn.Stop(context.Background()) }()

	select {
	case s := <-sampleCh:
		if string(s.Properties["pressure"]) != "12.5" || string(s.Properties["rpm"]) != "320" ||
			string(s.Properties["running"]) != "true" || string(s.Properties["offset_temp"]) != "-15" {
			t.Fatalf("unexpected S7 sample properties: %v", s.Properties)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for S7 sample; health=%+v", conn.Health())
	}

	// Write back FLOAT32 and BOOL.
	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "plc_s7_01", PropertyKey: "pressure", Value: json.RawMessage(`24.75`),
	}); err != nil {
		t.Fatalf("S7 write pressure failed: %v", err)
	}
	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "plc_s7_01", PropertyKey: "running", Value: json.RawMessage(`false`),
	}); err != nil {
		t.Fatalf("S7 write running failed: %v", err)
	}

	plc.mu.Lock()
	gotFloat := math.Float32frombits(binary.BigEndian.Uint32(plc.db1[4:8]))
	gotBit := (plc.db1[8] & (1 << 3)) != 0
	plc.mu.Unlock()
	if gotFloat != 24.75 || gotBit {
		t.Fatalf("expected PLC memory pressure=24.75 running=false, got %v %v", gotFloat, gotBit)
	}
}

func TestS7TimeoutIsolationAgainstStalledPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(5 * time.Second) // Deliberately stall without answering COTP CR.
	}()
	ta := ln.Addr().(*net.TCPAddr)
	start := time.Now()
	_, err = Probe(context.Background(), ta.IP.String(), ta.Port, 0, 1, "S7_1200", 200*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected stalled peer to time out")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected strict timeout isolation (<1.5s), took %v", elapsed)
	}
}

func TestS7MalformedCOTPHeaderLengthNeverPanics(t *testing.T) {
	cases := []struct {
		name string
		tpdu []byte
	}{
		{
			name: "cotp_hdr_len_0xFF_out_of_bounds",
			tpdu: []byte{0xFF, cotpDT, 0x80, 0x32, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		},
		{
			name: "cotp_hdr_len_0x00_too_short",
			tpdu: []byte{0x00, cotpDT, 0x80, 0x32, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientSide, serverSide := net.Pipe()
			defer clientSide.Close()
			defer serverSide.Close()

			go func() {
				total := 4 + len(tc.tpdu)
				frame := make([]byte, total)
				frame[0] = tpktVersion
				binary.BigEndian.PutUint16(frame[2:4], uint16(total))
				copy(frame[4:], tc.tpdu)
				_, _ = serverSide.Write(frame)
			}()

			cl := NewClient("127.0.0.1", 102, 0, 1, "S7_1200", time.Second)
			_, _, err := cl.readS7AckData(context.Background(), clientSide, 1)
			if err == nil {
				t.Fatalf("expected malformed COTP frame (%s) to return error", tc.name)
			}
		})
	}
}

func TestS7DefaultDataTypeInferenceAndNilDataTypeReadWrite(t *testing.T) {
	plc := startSimS7PLC(t)
	defer plc.close()
	plc.mu.Lock()
	plc.db1[0] = 1 << 1                                               // DB1.DBX0.1 = true
	plc.db1[1] = 0x2A                                                 // DB1.DBB1 = 42
	binary.BigEndian.PutUint16(plc.db1[2:4], 1024)                    // DB1.DBW2 = 1024
	binary.BigEndian.PutUint32(plc.db1[4:8], 70000)                   // DB1.DBD4 = 70000
	binary.BigEndian.PutUint32(plc.db1[8:12], math.Float32bits(36.5)) // DB1.REAL8 = 36.5
	plc.merker[0] = 1                                                 // M0.0 = true
	plc.mu.Unlock()

	expectTypes := map[string]string{
		"DB1.DBX0.1": "BOOL",
		"DB1.DBB1":   "BYTE",
		"DB1.DBW2":   "UINT16",
		"DB1.DBD4":   "UINT32",
		"DB1.REAL8":  "FLOAT32",
		"M0.0":       "BOOL",
	}
	for raw, want := range expectTypes {
		a, err := ParseAddress(raw)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", raw, err)
		}
		if got := DefaultDataType(a); got != want {
			t.Fatalf("DefaultDataType(%q) = %q, want %q", raw, got, want)
		}
	}

	host, port := plc.addr()
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000202",
		ConnectorType:     "SIEMENS_S7",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "sim-s7-default-dt",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Host:      strPtr(host),
			PLCModel:  strPtr("S7_1200"),
			Port:      intPtr(port),
			Rack:      intPtr(0),
			Slot:      intPtr(1),
			TimeoutMs: intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{
			{ModelVersion: strPtr("1.0.0"), PropertyKey: "bit_flag", S7Address: strPtr("DB1.DBX0.1"), SubDeviceKey: "plc_s7_02", Writable: true},
			{ModelVersion: strPtr("1.0.0"), PropertyKey: "byte_val", S7Address: strPtr("DB1.DBB1"), SubDeviceKey: "plc_s7_02", Writable: true},
			{ModelVersion: strPtr("1.0.0"), PropertyKey: "word_val", S7Address: strPtr("DB1.DBW2"), SubDeviceKey: "plc_s7_02", Writable: true},
			{ModelVersion: strPtr("1.0.0"), PropertyKey: "dword_val", S7Address: strPtr("DB1.DBD4"), SubDeviceKey: "plc_s7_02", Writable: true},
			{ModelVersion: strPtr("1.0.0"), PropertyKey: "real_val", S7Address: strPtr("DB1.REAL8"), SubDeviceKey: "plc_s7_02", Writable: true},
			{ModelVersion: strPtr("1.0.0"), PropertyKey: "m_bit", S7Address: strPtr("M0.0"), SubDeviceKey: "plc_s7_02", Writable: true},
		},
	}

	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector with nil DataType failed: %v", err)
	}
	sampleCh := make(chan api.PointSample, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = conn.Stop(context.Background()) }()

	select {
	case s := <-sampleCh:
		if string(s.Properties["bit_flag"]) != "true" ||
			string(s.Properties["byte_val"]) != "42" ||
			string(s.Properties["word_val"]) != "1024" ||
			string(s.Properties["dword_val"]) != "70000" ||
			string(s.Properties["real_val"]) != "36.5" ||
			string(s.Properties["m_bit"]) != "true" {
			t.Fatalf("unexpected default-inferred S7 sample: %v", s.Properties)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for default-dataType S7 sample; health=%+v", conn.Health())
	}

	// Verify write-back with nil DataType across REAL and BOOL.
	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "plc_s7_02", PropertyKey: "real_val", Value: json.RawMessage(`99.25`),
	}); err != nil {
		t.Fatalf("write real_val failed: %v", err)
	}
	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "plc_s7_02", PropertyKey: "m_bit", Value: json.RawMessage(`false`),
	}); err != nil {
		t.Fatalf("write m_bit failed: %v", err)
	}
	plc.mu.Lock()
	gotReal := math.Float32frombits(binary.BigEndian.Uint32(plc.db1[8:12]))
	gotMBit := (plc.merker[0] & 1) != 0
	plc.mu.Unlock()
	if gotReal != 99.25 || gotMBit {
		t.Fatalf("expected PLC memory real_val=99.25 m_bit=false, got %v %v", gotReal, gotMBit)
	}
}

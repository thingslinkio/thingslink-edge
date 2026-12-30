//go:build linux || darwin

package modbus

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
)

// TestPureGoPOSIXSerialOpenTermiosAndModbusRTUOverPTY exercises OpenSerial, configureTermios,
// unix.Poll deadlines, and RTUClient over a virtual kernel PTY (/dev/ptmx), without touching
// any physical USB serial hardware.
func TestPureGoPOSIXSerialOpenTermiosAndModbusRTUOverPTY(t *testing.T) {
	// Verify raw termios configuration across parity/databits/stopbits combinations.
	for _, tc := range []config.ModbusRTUBusEntry{
		{ID: "pty-8n1", BaudRate: 9600, DataBits: 8, Parity: "N", StopBits: 1, TimeoutMs: 250, FrameDelayMs: 2},
		{ID: "pty-8e1", BaudRate: 19200, DataBits: 8, Parity: "E", StopBits: 1, TimeoutMs: 250, FrameDelayMs: 0},
		{ID: "pty-7o2", BaudRate: 115200, DataBits: 7, Parity: "O", StopBits: 2, TimeoutMs: 250, FrameDelayMs: 0},
	} {
		m, sPath, err := openTestPTYPair()
		if err != nil {
			t.Skipf("virtual PTY unavailable in this sandbox: %v", err)
		}
		tc.Device = sPath
		p, err := OpenSerial(tc)
		if err != nil {
			_ = m.Close()
			t.Fatalf("OpenSerial(%s): %v", tc.ID, err)
		}
		if err := p.Close(); err != nil {
			_ = m.Close()
			t.Fatalf("Close(%s): %v", tc.ID, err)
		}
		_ = m.Close()
	}

	// Allocate a fresh PTY pair for end-to-end Modbus RTU master/slave communication.
	master, slavePath, err := openTestPTYPair()
	if err != nil {
		t.Skipf("virtual PTY unavailable in this sandbox: %v", err)
	}
	defer master.Close()

	// Pre-open the slave port with OpenSerial BEFORE reading from master so the kernel PTY
	// line discipline is already in raw binary mode and has an open slave reference.
	port, err := OpenSerial(config.ModbusRTUBusEntry{
		ID: "pty-rtu", Device: slavePath, BaudRate: 115200, DataBits: 8, Parity: "N", StopBits: 1, TimeoutMs: 400, FrameDelayMs: 5,
	})
	if err != nil {
		t.Fatalf("OpenSerial(pty-rtu): %v", err)
	}

	slave := &memSlave{slaveID: 1}
	slave.holdingRegs[0] = 315
	slave.holdingRegs[1] = 620

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var hdr [2]byte
			if _, err := io.ReadFull(master, hdr[:]); err != nil {
				return
			}
			req := make([]byte, 8)
			req[0], req[1] = hdr[0], hdr[1]
			if _, err := io.ReadFull(master, req[2:]); err != nil {
				return
			}
			if !VerifyCRC16(req) {
				continue
			}
			respPDU := slave.handlePDU(req[0], req[1:len(req)-2])
			resp := AppendCRC16(append([]byte{req[0]}, respPDU...))
			if _, err := master.Write(resp); err != nil {
				return
			}
		}
	}()

	rtu := NewRTUClientWithTransport(config.ModbusRTUBusEntry{
		ID: "pty-rtu", Device: slavePath, BaudRate: 115200, DataBits: 8, Parity: "N", StopBits: 1, TimeoutMs: 400, FrameDelayMs: 5,
	}, port)
	defer func() {
		_ = rtu.Close()
		_ = master.Close()
		<-done
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res, err := rtu.Read(ctx, api.ReadRequest{
		SlaveAddress: 1, FunctionCode: "03", RegisterAddress: 0, Quantity: 2,
	})
	if err != nil {
		t.Fatalf("RTU over virtual PTY Read failed: %v", err)
	}
	if len(res.Registers) != 2 || res.Registers[0] != 315 || res.Registers[1] != 620 {
		t.Fatalf("unexpected PTY registers: %+v", res.Registers)
	}

	if err := rtu.Write(ctx, api.WriteRequest{
		SlaveAddress: 1, FunctionCode: "05", RegisterAddress: 0, Quantity: 1, RegisterValue: 0xFF00,
	}); err != nil {
		t.Fatalf("RTU over virtual PTY Write FC 05 failed: %v", err)
	}
	res01, err := rtu.Read(ctx, api.ReadRequest{
		SlaveAddress: 1, FunctionCode: "01", RegisterAddress: 0, Quantity: 1,
	})
	if err != nil || len(res01.Coils) != 1 || !res01.Coils[0] {
		t.Fatalf("unexpected PTY coil read after FC 05: %+v err=%v", res01, err)
	}
}

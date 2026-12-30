package command

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

type stubModbus struct {
	writes []api.WriteRequest
}

func (s *stubModbus) Read(_ context.Context, _ api.ReadRequest) (api.ReadResult, error) {
	return api.ReadResult{}, nil
}
func (s *stubModbus) Write(_ context.Context, req api.WriteRequest) error {
	s.writes = append(s.writes, req)
	return nil
}
func (s *stubModbus) Close() error { return nil }

func strPtr(s string) *string { return &s }

func TestCommandExecutorModbusWriteAndPropertySet(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "cmd.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	// 1. Unconfigured driver returns clean structured FAILED reply without panic.
	emptyDM := api.NewDriverManager()
	execNoDrv := New(st, emptyDM, envelope.NewClockGuard(time.Now), nil)
	rep := execNoDrv.HandleCommand(ctx, "cmd-1", envelope.DownlinkCommandPayload{
		TargetDeviceKey: "relay-1",
		CommandKey:      CommandKeyModbusWrite,
		Input:           json.RawMessage(`{"slaveAddress":1,"functionCode":"05","registerAddress":0,"registerValue":65280}`),
		Attempt:         1,
	})
	if rep.Status != envelope.CommandStatusFailed || rep.ErrorCode != errCodeDriverNotConfigured {
		t.Fatalf("expected DRIVER_NOT_CONFIGURED, got %+v", rep)
	}

	// Unknown command returns UNSUPPORTED_COMMAND.
	repUnk := execNoDrv.HandleCommand(ctx, "cmd-2", envelope.DownlinkCommandPayload{
		TargetDeviceKey: "relay-1", CommandKey: "reboot_now", Input: json.RawMessage(`{}`), Attempt: 1,
	})
	if repUnk.Status != envelope.CommandStatusFailed || repUnk.ErrorCode != errCodeUnsupportedCommand {
		t.Fatalf("expected UNSUPPORTED_COMMAND, got %+v", repUnk)
	}

	// 2. Configured driver executes modbus_write FC 05 cleanly.
	stub := &stubModbus{}
	dm := api.NewDriverManager()
	_ = dm.Register("bus-0", api.KindModbusRTU, "pipe", stub)
	exec := New(st, dm, envelope.NewClockGuard(time.Now), nil)

	okRep := exec.HandleCommand(ctx, "cmd-3", envelope.DownlinkCommandPayload{
		TargetDeviceKey: "relay-1",
		CommandKey:      CommandKeyModbusWrite,
		Input:           json.RawMessage(`{"slaveAddress":2,"functionCode":"05","registerAddress":3,"registerValue":65280}`),
		Attempt:         1,
	})
	if okRep.Status != envelope.CommandStatusSuccess {
		t.Fatalf("expected SUCCESS, got %+v", okRep)
	}
	if len(stub.writes) != 1 || stub.writes[0].SlaveAddress != 2 || stub.writes[0].RegisterAddress != 3 || stub.writes[0].RegisterValue != 0xFF00 {
		t.Fatalf("unexpected write: %+v", stub.writes)
	}

	// 3. down/property/set without writable mapping persists desired shadow and returns SUCCESS.
	reqID1, _ := envelope.NewUUIDv7()
	pRep1 := exec.HandlePropertySet(ctx, envelope.DownlinkPropertySetPayload{
		TargetDeviceKey: "sensor-01",
		RequestID:       reqID1,
		Properties:      json.RawMessage(`{"target_addr":120}`),
		Attempt:         1,
	})
	if pRep1.Status != envelope.CommandStatusSuccess {
		t.Fatalf("property set shadow-only failed: %+v", pRep1)
	}
	shadow, err := st.GetDeviceShadow(ctx, "sensor-01")
	if err != nil || len(shadow) != 1 || shadow[0].DesiredJSON == nil || *shadow[0].DesiredJSON != "120" {
		t.Fatalf("desired shadow not persisted: %+v err=%v", shadow, err)
	}

	// 4. down/property/set WITH registered writable mapping writes Modbus register + updates shadow.
	exec.RegisterWritableProperty(WritablePropertyMapping{
		SubDeviceKey:    "hvac-01",
		PropertyKey:     "setpoint",
		SlaveAddress:    4,
		RegisterAddress: 10,
		Point: canonical.ModbusPoint{
			PropertyKey: "setpoint", DataType: "INT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.1"),
		},
	})
	reqID2, _ := envelope.NewUUIDv7()
	pRep2 := exec.HandlePropertySet(ctx, envelope.DownlinkPropertySetPayload{
		TargetDeviceKey: "hvac-01",
		RequestID:       reqID2,
		Properties:      json.RawMessage(`{"setpoint":24.5}`),
		Attempt:         1,
	})
	if pRep2.Status != envelope.CommandStatusSuccess {
		t.Fatalf("writable property set failed: %+v", pRep2)
	}
	if len(stub.writes) != 2 || stub.writes[1].FunctionCode != "06" || stub.writes[1].RegisterAddress != 10 || stub.writes[1].RegisterValue != 245 {
		t.Fatalf("unexpected writable property Modbus write: %+v", stub.writes)
	}
}

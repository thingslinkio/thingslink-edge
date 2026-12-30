package canonical

import (
	"encoding/json"
	"strings"
	"testing"
)

const adr0647GoldenTaskID = "01920000-0000-7000-8000-000000000001"
const adr0647GoldenDigest = "sha256:30e699b150e7ef801447e2200a209b80725fb602064640afe39ac679d495083a"

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

// TestModbusPeriodicDigestMatchesADR0647Vector verifies byte-for-byte parity
// with the canonical ADR 0647 cross-language periodic Modbus digest vector.
func TestModbusPeriodicDigestMatchesADR0647Vector(t *testing.T) {
	task := ModbusTask{
		TaskID:             adr0647GoldenTaskID,
		DefinitionVersion:  1,
		Name:               "温室轮询",
		TargetSubDeviceKey: "sub-1",
		SlaveAddress:       1,
		SlaveAddressSource: "EXPLICIT",
		FunctionCode:       "03",
		RegisterAddress:    0,
		Quantity:           2,
		PollMode:           "PERIODIC",
		IntervalSeconds:    intPtr(60),
		ModelVersion:       "1.0.0",
		Points: []ModbusPoint{
			{
				PropertyKey:    "temperature",
				DataType:       "INT16",
				ByteOrder:      "BIG_ENDIAN",
				Scale:          strPtr("0.10"), // verifies trailing-zero normalization to "0.1"
				Offset:         strPtr("0.00"), // verifies normalization to "0"
				RegisterOffset: 0,
			},
			{
				PropertyKey:    "humidity",
				DataType:       "UINT16",
				ByteOrder:      "BIG_ENDIAN",
				Scale:          nil,
				Offset:         nil,
				RegisterOffset: 1,
			},
		},
	}

	gotDigest, err := ModbusDigest(1, []ModbusTask{task})
	if err != nil {
		t.Fatalf("ModbusDigest failed: %v", err)
	}
	if gotDigest != adr0647GoldenDigest {
		input, _ := ModbusDigestInput(1, []ModbusTask{task})
		t.Fatalf("ADR0647 cross-language digest mismatch:\n got:  %s\n want: %s\n canonical: %s",
			gotDigest, adr0647GoldenDigest, input)
	}

	payload, err := ModbusPayloadJSON(1, gotDigest, []ModbusTask{task})
	if err != nil {
		t.Fatalf("ModbusPayloadJSON failed: %v", err)
	}
	if !strings.Contains(payload, `"digest":"`+adr0647GoldenDigest+`"`) {
		t.Fatalf("payload missing golden digest: %s", payload)
	}

	// Verify wire JSON round-trip (unquoted numeric scale=0.1, offset=0) unmarshals cleanly and preserves digest!
	var wire struct {
		Version int64        `json:"version"`
		Digest  string       `json:"digest"`
		Tasks   []ModbusTask `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(payload), &wire); err != nil {
		t.Fatalf("json.Unmarshal(ModbusPayloadJSON) failed: %v", err)
	}
	if err := RequireValidModbus(wire.Version, wire.Digest, wire.Tasks); err != nil {
		t.Fatalf("RequireValidModbus after wire round-trip failed: %v", err)
	}
}

func TestModbusRealtimeAndWriteFunctionCodes(t *testing.T) {
	rt := ModbusTask{
		TaskID:             adr0647GoldenTaskID,
		DefinitionVersion:  2,
		Name:               "实时",
		TargetSubDeviceKey: "sub-1",
		SlaveAddress:       2,
		SlaveAddressSource: "SUB_DEVICE",
		FunctionCode:       "01",
		RegisterAddress:    10,
		Quantity:           8,
		PollMode:           "REALTIME",
		ModelVersion:       "1.0.0",
		Points: []ModbusPoint{
			{PropertyKey: "b", DataType: "BIT", ByteOrder: "BIG_ENDIAN", RegisterOffset: 3},
			{PropertyKey: "a", DataType: "BIT", ByteOrder: "BIG_ENDIAN", RegisterOffset: 0},
		},
	}
	jsonText, err := ModbusTaskJSON(rt)
	if err != nil {
		t.Fatalf("ModbusTaskJSON(rt) failed: %v", err)
	}
	if strings.Contains(jsonText, "intervalSeconds") {
		t.Fatalf("REALTIME task must omit intervalSeconds: %s", jsonText)
	}
	if strings.Index(jsonText, `"propertyKey":"a"`) >= strings.Index(jsonText, `"propertyKey":"b"`) {
		t.Fatalf("points were not sorted by registerOffset: %s", jsonText)
	}

	// All 4 write function codes (ADR 0720).
	writes := []ModbusTask{
		{
			TaskID: adr0647GoldenTaskID, DefinitionVersion: 1, Name: "写单线圈",
			TargetSubDeviceKey: "sub-1", SlaveAddress: 1, SlaveAddressSource: "SUB_DEVICE",
			FunctionCode: "05", RegisterAddress: 10, Quantity: 1, PollMode: "PERIODIC",
			IntervalSeconds: intPtr(60), ModelVersion: "1.0.0", RegisterValue: intPtr(65280),
		},
		{
			TaskID: adr0647GoldenTaskID, DefinitionVersion: 1, Name: "写单寄存器",
			TargetSubDeviceKey: "sub-1", SlaveAddress: 1, SlaveAddressSource: "EXPLICIT",
			FunctionCode: "06", RegisterAddress: 20, Quantity: 1, PollMode: "PERIODIC",
			IntervalSeconds: intPtr(60), ModelVersion: "1.0.0", RegisterValue: intPtr(1234),
			RegisterAddressPropertyKey: strPtr("dyn_addr"),
		},
		{
			TaskID: adr0647GoldenTaskID, DefinitionVersion: 1, Name: "写多线圈",
			TargetSubDeviceKey: "sub-1", SlaveAddress: 1, SlaveAddressSource: "EXPLICIT",
			FunctionCode: "0F", RegisterAddress: 0, Quantity: 3, PollMode: "REALTIME",
			ModelVersion: "1.0.0", CoilValues: []int{1, 0, 1},
		},
		{
			TaskID: adr0647GoldenTaskID, DefinitionVersion: 1, Name: "写多寄存器",
			TargetSubDeviceKey: "sub-1", SlaveAddress: 1, SlaveAddressSource: "SUB_DEVICE",
			FunctionCode: "10", RegisterAddress: 30, Quantity: 2, PollMode: "PERIODIC_ON_CHANGE",
			IntervalSeconds: intPtr(30), ModelVersion: "1.0.0", RegisterValues: []int{100, 200},
			RegisterAddressPropertyKey: strPtr("dyn_addr"),
		},
	}
	for _, w := range writes {
		if _, err := ModbusTaskJSON(w); err != nil {
			t.Errorf("valid write task FC %s rejected: %v", w.FunctionCode, err)
		}
	}
}

func TestModbusRejectsTamperAndInvalidGuards(t *testing.T) {
	if err := RequireValidModbus(1, "sha256:"+strings.Repeat("0", 64), nil); err == nil {
		t.Fatal("expected tampered digest to be rejected")
	}

	badFC05 := ModbusTask{
		TaskID: adr0647GoldenTaskID, DefinitionVersion: 1, Name: "坏单线圈",
		TargetSubDeviceKey: "sub-1", SlaveAddress: 1, SlaveAddressSource: "EXPLICIT",
		FunctionCode: "05", RegisterAddress: 0, Quantity: 1, PollMode: "PERIODIC",
		IntervalSeconds: intPtr(60), ModelVersion: "1.0.0", RegisterValue: intPtr(1),
	}
	if _, err := badFC05.ValidateAndSort(); err == nil {
		t.Fatal("expected FC 05 with value 1 to be rejected")
	}

	badReadDyn := ModbusTask{
		TaskID: adr0647GoldenTaskID, DefinitionVersion: 1, Name: "读禁动态地址",
		TargetSubDeviceKey: "sub-1", SlaveAddress: 1, SlaveAddressSource: "EXPLICIT",
		FunctionCode: "03", RegisterAddress: 0, Quantity: 1, PollMode: "PERIODIC",
		IntervalSeconds: intPtr(60), ModelVersion: "1.0.0",
		Points:                     []ModbusPoint{{PropertyKey: "a", DataType: "INT16", ByteOrder: "BIG_ENDIAN", RegisterOffset: 0}},
		RegisterAddressPropertyKey: strPtr("dyn_addr"),
	}
	if _, err := badReadDyn.ValidateAndSort(); err == nil {
		t.Fatal("expected read FC with dynamic register address to be rejected")
	}
}

func TestNormalizeDecimalEdgeCases(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"0", "0"},
		{"-0.000", "0"},
		{"0.10", "0.1"},
		{"100.00", "100"},
		{"1e2", "100"},
		{"1E-3", "0.001"},
		{"-12.3400", "-12.34"},
		{"999999999999999999.50", "999999999999999999.5"},
	}
	for _, tc := range cases {
		got, err := NormalizeDecimal(tc.in, MaxDecimalIntegerDigits)
		if err != nil {
			t.Errorf("NormalizeDecimal(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeDecimal(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := NormalizeDecimal("1000000000000000000", MaxDecimalIntegerDigits); err == nil {
		t.Error("expected 19 integer digits to be rejected")
	}
}

package converter

import (
	"math"
	"testing"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }
func boolPtr(b bool) *bool    { return &b }

func TestDeterministicConverterPipelineAll7Operators(t *testing.T) {
	// 1. JSON_PATH + SCALE_OFFSET (exact big.Rat arithmetic without float drift: 0.1 * 3 + 0.05 = 0.35)
	rawJSON := `{"telemetry":{"sensors":[{"temp":3}]}}`
	out, err := Pipeline(rawJSON, []canonical.ConverterStep{
		{ConverterType: "JSON_PATH", Expression: strPtr("$.telemetry.sensors[0].temp")},
		{ConverterType: "SCALE_OFFSET", Scale: strPtr("0.1"), Offset: strPtr("0.05")},
	})
	if err != nil {
		t.Fatalf("JSON_PATH+SCALE_OFFSET: %v", err)
	}
	if string(out) != "0.35" {
		t.Fatalf("got %s, want 0.35", out)
	}

	// 2. REGEX_NAMED_GROUPS + ENUM_MAP
	out, err = Pipeline("STATUS=FAULT_CODE_D;TEMP=25", []canonical.ConverterStep{
		{ConverterType: "REGEX_NAMED_GROUPS", Expression: strPtr(`STATUS=FAULT_CODE_(?P<st>[A-Z])`), GroupName: strPtr("st")},
		{ConverterType: "ENUM_MAP", EnumMap: map[string]string{"D": "FAULT", "N": "NORMAL"}},
	})
	if err != nil {
		t.Fatalf("REGEX+ENUM: %v", err)
	}
	if string(out) != `"FAULT"` {
		t.Fatalf("got %s, want \"FAULT\"", out)
	}

	// 3. HEX_BIT_SLICE signed 16-bit big endian (-5 -> 0xFFFB) + SCALE_OFFSET
	out, err = Pipeline([]byte{0xAA, 0xFF, 0xFB, 0x55}, []canonical.ConverterStep{
		{
			ConverterType: "HEX_BIT_SLICE",
			ByteOffset:    intPtr(1),
			ByteLength:    intPtr(2),
			ByteOrder:     strPtr("BIG_ENDIAN"),
			Signed:        boolPtr(true),
		},
		{ConverterType: "SCALE_OFFSET", Scale: strPtr("0.1"), Offset: strPtr("0")},
	})
	if err != nil {
		t.Fatalf("HEX_BIT_SLICE: %v", err)
	}
	if string(out) != "-0.5" {
		t.Fatalf("got %s, want -0.5", out)
	}

	// 4. BCD signed little-endian (DLT645 style: -12.345 -> [0x45, 0x23, 0x81])
	out, err = Pipeline([]byte{0x45, 0x23, 0x81}, []canonical.ConverterStep{
		{
			ConverterType: "BCD",
			ByteOrder:     strPtr("LITTLE_ENDIAN"),
			DecimalPlaces: intPtr(3),
			Signed:        boolPtr(true),
		},
	})
	if err != nil {
		t.Fatalf("BCD: %v", err)
	}
	if string(out) != "-12.345" {
		t.Fatalf("got %s, want -12.345", out)
	}

	// 5. STATIC_CONST (BOOLEAN / NUMBER / STRING)
	out, err = Pipeline("ignored", []canonical.ConverterStep{
		{ConverterType: "STATIC_CONST", ConstValue: strPtr("true"), ConstValueType: strPtr("BOOLEAN")},
	})
	if err != nil || string(out) != "true" {
		t.Fatalf("STATIC_CONST bool: %s %v", out, err)
	}

	// 6. NaN/Inf rejected; ADR 0017 reserved keys rejected.
	if _, err := Pipeline(math.NaN(), nil); err == nil {
		t.Fatal("expected NaN to be rejected")
	}
	if _, err := Pipeline(math.Inf(1), nil); err == nil {
		t.Fatal("expected +Inf to be rejected")
	}
	for _, reserved := range []string{"tenantId", "projectId", "deviceId", "gatewayId", "credentialVersion", "messageId"} {
		if err := SafeOutputPropertyKey(reserved); err == nil {
			t.Fatalf("expected reserved key %q to be rejected", reserved)
		}
	}
}

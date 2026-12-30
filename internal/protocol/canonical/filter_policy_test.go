package canonical

import "testing"

const (
	// Byte-for-byte identical golden vector locked in Java EdgeL2CanonicalConfigTests.
	goldenFilterPolicyV5Input  = `{"configType":"EDGE_FILTER_POLICY","policies":[{"bypassOnLocalAlarm":true,"deadbandAbs":"0.5","deadbandPercent":"2.5","definitionVersion":1,"enabled":true,"maxSilenceIntervalMs":300000,"minReportIntervalMs":1000,"mode":"DEADBAND","name":"温度死区省流","policyId":"01944000-0000-7000-8000-000000000101","propertyKey":"temperature","subDeviceKey":"meter_01"},{"aggregateFunc":"AVG","bypassOnLocalAlarm":true,"definitionVersion":2,"enabled":true,"mode":"WINDOW_AGGREGATE","name":"全网关电压滑窗均值","policyId":"01944000-0000-7000-8000-000000000102","propertyKey":"voltage_a","subDeviceKey":"*","windowSeconds":60}],"schemaVersion":1,"version":5}`
	goldenFilterPolicyV5Digest = "sha256:379985d0a85f2c339365edc87fd3829f47db261642250630aab63934eb1c7c6b"
)

func TestFilterPolicyGoldenVectorMatchesJavaByteForByte(t *testing.T) {
	deadband := FilterPolicy{
		PolicyID:             "01944000-0000-7000-8000-000000000101",
		DefinitionVersion:    1,
		Name:                 "温度死区省流",
		Enabled:              true,
		SubDeviceKey:         "meter_01",
		PropertyKey:          "temperature",
		Mode:                 "DEADBAND",
		DeadbandAbs:          strPtr("0.500"),
		DeadbandPercent:      strPtr("2.50"),
		MinReportIntervalMs:  intPtr(1000),
		MaxSilenceIntervalMs: intPtr(300000),
		BypassOnLocalAlarm:   true,
	}
	window := FilterPolicy{
		PolicyID:           "01944000-0000-7000-8000-000000000102",
		DefinitionVersion:  2,
		Name:               "全网关电压滑窗均值",
		Enabled:            true,
		SubDeviceKey:       "*",
		PropertyKey:        "voltage_a",
		Mode:               "WINDOW_AGGREGATE",
		WindowSeconds:      intPtr(60),
		AggregateFunc:      strPtr("AVG"),
		BypassOnLocalAlarm: true,
	}

	gotInput, err := FilterPolicyDigestInput(5, []FilterPolicy{window, deadband})
	if err != nil {
		t.Fatalf("FilterPolicyDigestInput: %v", err)
	}
	if gotInput != goldenFilterPolicyV5Input {
		t.Fatalf("digestInput mismatch:\ngot:  %s\nwant: %s", gotInput, goldenFilterPolicyV5Input)
	}

	gotDigest, err := FilterPolicyDigest(5, []FilterPolicy{window, deadband})
	if err != nil {
		t.Fatalf("FilterPolicyDigest: %v", err)
	}
	if gotDigest != goldenFilterPolicyV5Digest {
		t.Fatalf("digest mismatch: got %s, want %s", gotDigest, goldenFilterPolicyV5Digest)
	}

	payload, err := FilterPolicyPayloadJSON(5, gotDigest, []FilterPolicy{deadband, window})
	if err != nil {
		t.Fatalf("FilterPolicyPayloadJSON: %v", err)
	}
	if len(payload) == 0 {
		t.Fatal("empty payload")
	}
}

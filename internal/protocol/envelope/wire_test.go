package envelope

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBatchAndConfigReplyAndStatusWireFormats(t *testing.T) {
	msgID, err := NewUUIDv7()
	if err != nil {
		t.Fatalf("NewUUIDv7: %v", err)
	}
	now := FormatRFC3339UTC(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))

	batch := BatchUplinkPayload{
		Devices: []BatchDeviceItem{
			{
				MessageID:    msgID,
				DeviceKey:    "sub-01",
				OccurredAt:   now,
				ModelVersion: "1.0.0",
				Payload:      json.RawMessage(`{"temperature":25.3}`),
			},
		},
	}
	rawBatch, err := batch.Encode()
	if err != nil {
		t.Fatalf("BatchUplinkPayload.Encode: %v", err)
	}
	if !strings.Contains(string(rawBatch), `"devices":[{"messageId":"`) {
		t.Fatalf("unexpected batch JSON: %s", rawBatch)
	}

	// Config reply APPLIED must omit errorCode and message.
	digest := "sha256:" + strings.Repeat("a", 64)
	applied := ConfigReplyPayload{
		MessageID:      msgID,
		ConfigType:     "EDGE_LOCAL_RULES",
		Version:        2,
		Status:         ConfigStatusApplied,
		OccurredAt:     now,
		Digest:         digest,
		AppliedVersion: 2,
		AppliedDigest:  &digest,
	}
	rawApplied, err := applied.Encode()
	if err != nil {
		t.Fatalf("ConfigReply APPLIED Encode: %v", err)
	}
	if strings.Contains(string(rawApplied), "errorCode") || strings.Contains(string(rawApplied), "message\":") {
		t.Fatalf("APPLIED config reply leaked errorCode/message: %s", rawApplied)
	}
	appliedWithErr := applied
	appliedWithErr.ErrorCode = "SHOULD_FAIL"
	if _, err := appliedWithErr.Encode(); err == nil {
		t.Fatal("expected APPLIED with errorCode to be rejected")
	}

	// Config reply REJECTED requires errorCode.
	rejected := ConfigReplyPayload{
		MessageID:      msgID,
		ConfigType:     "EDGE_LOCAL_RULES",
		Version:        3,
		Status:         ConfigStatusRejected,
		OccurredAt:     now,
		Digest:         digest,
		AppliedVersion: 2,
		AppliedDigest:  &digest,
		ErrorCode:      "CONFIG_DIGEST_MISMATCH",
		Message:        "digest mismatch",
	}
	rawRejected, err := rejected.Encode()
	if err != nil {
		t.Fatalf("ConfigReply REJECTED Encode: %v", err)
	}
	if !strings.Contains(string(rawRejected), `"errorCode":"CONFIG_DIGEST_MISMATCH"`) {
		t.Fatalf("REJECTED missing errorCode: %s", rawRejected)
	}

	// Config reply REJECTED without digest (e.g., legacy MODBUS_POINT_MAPPING) MUST omit "digest" rather than emitting "".
	rejectedNoDigest := ConfigReplyPayload{
		MessageID:      msgID,
		ConfigType:     "MODBUS_POINT_MAPPING",
		Version:        1,
		Status:         ConfigStatusRejected,
		OccurredAt:     now,
		AppliedVersion: 0,
		ErrorCode:      "UNSUPPORTED_CONFIG_TYPE",
		Message:        "MODBUS_POINT_MAPPING",
	}
	rawRejectedNoDigest, err := rejectedNoDigest.Encode()
	if err != nil {
		t.Fatalf("ConfigReply REJECTED (no digest) Encode: %v", err)
	}
	if strings.Contains(string(rawRejectedNoDigest), `"digest"`) {
		t.Fatalf("REJECTED without digest must omit digest field (Java DeviceConfigReply rejects empty string): %s", rawRejectedNoDigest)
	}

	// Edge status 64-bit counters encoded as decimal strings, null digests preserved.
	status := EdgeStatusPayload{
		MessageID:             msgID,
		OccurredAt:            now,
		EdgeVersion:           "0.1.0",
		OSArch:                "linux/arm64",
		UptimeSeconds:         42,
		AppliedModbusVersion:  0,
		AppliedModbusDigest:   nil,
		AppliedRulesVersion:   0,
		AppliedRulesDigest:    nil,
		BufferPendingCount:    0,
		BufferPendingBytes:    0,
		BufferCapacityBytes:   268435456,
		OldestPendingAt:       nil,
		DroppedTelemetryCount: 7,
		ClockSkewStatus:       ClockSkewOK,
		BusErrorCount:         0,
	}
	rawStatus, err := status.Encode()
	if err != nil {
		t.Fatalf("EdgeStatusPayload.Encode: %v", err)
	}
	s := string(rawStatus)
	for _, want := range []string{
		`"uptimeSeconds":"42"`,
		`"bufferCapacityBytes":"268435456"`,
		`"droppedTelemetryCount":"7"`,
		`"appliedModbusDigest":null`,
		`"oldestPendingAt":null`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("status JSON missing %s: %s", want, s)
		}
	}
}

func TestReceiptDispositionAndQueryAndManifest(t *testing.T) {
	msgID, _ := NewUUIDv7()
	qRaw, err := (UplinkReceiptQueryPayload{
		MessageID:    msgID,
		ModelVersion: "1.0.0",
		Kind:         ReceiptKindProperty,
	}).Encode()
	if err != nil {
		t.Fatalf("UplinkReceiptQueryPayload.Encode: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(qRaw, &fields); err != nil || len(fields) != 3 {
		t.Fatalf("receipt query must have exact 3 fields, got %s", qRaw)
	}

	cases := []struct {
		json string
		want ReceiptDisposition
	}{
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"PERSISTED"}`, DispositionPersisted},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"PAYG_INSUFFICIENT_BALANCE","retryable":true}`, DispositionRetryable},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"QUOTA_EXCEEDED","retryable":true}`, DispositionRetryable},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"RATE_LIMITED","retryable":true}`, DispositionRetryable},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"TRANSIENT_UNAVAILABLE","retryable":true}`, DispositionRetryable},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"SCHEMA_INVALID","retryable":false}`, DispositionPermanent},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"LOOKBACK_EXPIRED","retryable":false}`, DispositionPermanent},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"DEVICE_UNBOUND","retryable":false}`, DispositionPermanent},
		{`{"messageId":"` + msgID + `","modelVersion":"1.0.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"MODEL_VERSION_REJECTED","retryable":false}`, DispositionPermanent},
	}
	for _, tc := range cases {
		r, err := DecodeUplinkReceipt([]byte(tc.json))
		if err != nil {
			t.Fatalf("DecodeUplinkReceipt(%s): %v", tc.json, err)
		}
		if got := r.Disposition(); got != tc.want {
			t.Fatalf("Disposition(%s) = %v, want %v", tc.json, got, tc.want)
		}
	}

	// P0-2: REJECTED receipts allow omitted, empty, or non-SemVer modelVersion (<= 64 chars, no control chars).
	rejectedFlexible := []struct {
		json string
		want ReceiptDisposition
	}{
		{`{"messageId":"` + msgID + `","kind":"PROPERTY","status":"REJECTED","rejectionCode":"DEVICE_UNBOUND","retryable":false}`, DispositionPermanent},
		{`{"messageId":"` + msgID + `","modelVersion":"","kind":"PROPERTY","status":"REJECTED","rejectionCode":"PAYG_INSUFFICIENT_BALANCE","retryable":true}`, DispositionRetryable},
		{`{"messageId":"` + msgID + `","modelVersion":"legacy-v2-beta","kind":"PROPERTY","status":"REJECTED","rejectionCode":"MODEL_VERSION_REJECTED","retryable":false}`, DispositionPermanent},
		{`{"messageId":"` + msgID + `","modelVersion":"` + strings.Repeat("a", 64) + `","kind":"PROPERTY","status":"REJECTED","rejectionCode":"DEVICE_UNBOUND","retryable":false}`, DispositionPermanent},
	}
	for _, tc := range rejectedFlexible {
		r, err := DecodeUplinkReceipt([]byte(tc.json))
		if err != nil {
			t.Fatalf("DecodeUplinkReceipt flexible REJECTED(%s): %v", tc.json, err)
		}
		if got := r.Disposition(); got != tc.want {
			t.Fatalf("Disposition(%s) = %v, want %v", tc.json, got, tc.want)
		}
	}

	// P0-2: PERSISTED still requires strict SemVer; REJECTED rejects > 64 chars or control chars.
	invalidReceipts := []string{
		`{"messageId":"` + msgID + `","kind":"PROPERTY","status":"PERSISTED"}`,
		`{"messageId":"` + msgID + `","modelVersion":"legacy-v2","kind":"PROPERTY","status":"PERSISTED"}`,
		`{"messageId":"` + msgID + `","modelVersion":"` + strings.Repeat("a", 65) + `","kind":"PROPERTY","status":"REJECTED","rejectionCode":"DEVICE_UNBOUND"}`,
		`{"messageId":"` + msgID + `","modelVersion":"1.0.0\n2.0","kind":"PROPERTY","status":"REJECTED","rejectionCode":"DEVICE_UNBOUND"}`,
		`{"messageId":"` + msgID + `","modelVersion":"1.0.0\u0000","kind":"PROPERTY","status":"REJECTED","rejectionCode":"PAYG_INSUFFICIENT_BALANCE"}`,
	}
	for _, raw := range invalidReceipts {
		if _, err := DecodeUplinkReceipt([]byte(raw)); err == nil {
			t.Fatalf("expected DecodeUplinkReceipt(%s) to fail", raw)
		}
	}

	manifestRaw := `{"serverTime":"2026-12-28T12:00:00Z","serverTimeMs":1798459200000,"edgeProtocolVersion":1,"topologyRevision":"5","modbusConfigVersion":2,"modbusConfigDigest":null,"localRulesVersion":1,"localRulesDigest":null}`
	m, err := DecodeSyncManifest([]byte(manifestRaw))
	if err != nil {
		t.Fatalf("DecodeSyncManifest: %v", err)
	}
	if m.TopologyRevision != "5" || m.ModbusConfigVersion != 2 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
}

func TestClockGuardSkewStatesAndRefusesFutureOccurredAt(t *testing.T) {
	serverTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// 1. OK (<= 30s)
	cur := serverTime.Add(15 * time.Second)
	g := NewClockGuard(func() time.Time { return cur })
	if st := g.ObserveServerTime(serverTime.UnixMilli(), 0); st != ClockSkewOK {
		t.Fatalf("expected OK for +15s skew, got %s", st)
	}
	if _, err := g.SafeOccurredAt(time.Time{}); err != nil {
		t.Fatalf("SafeOccurredAt failed in OK state: %v", err)
	}

	// 2. SKEW_WARN (30s..5m)
	cur = serverTime.Add(2 * time.Minute)
	if st := g.ObserveServerTime(serverTime.UnixMilli(), 0); st != ClockSkewWarn {
		t.Fatalf("expected SKEW_WARN for +2m skew, got %s", st)
	}
	if _, err := g.SafeOccurredAt(time.Time{}); err != nil {
		t.Fatalf("SafeOccurredAt failed in SKEW_WARN state: %v", err)
	}

	// 3. UNSYNCED (> 5m ahead) -> MUST refuse forging future occurredAt
	cur = serverTime.Add(10 * time.Minute)
	if st := g.ObserveServerTime(serverTime.UnixMilli(), 0); st != ClockSkewUnsynced {
		t.Fatalf("expected UNSYNCED for +10m skew, got %s", st)
	}
	if _, err := g.SafeOccurredAt(time.Time{}); !errors.Is(err, ErrFutureOccurredAt) {
		t.Fatalf("expected ErrFutureOccurredAt when local clock is +10m ahead, got %v", err)
	}

	// 4. UNSYNCED (pre-2020 RTC) -> MUST refuse
	cur = time.Date(1970, 1, 1, 0, 10, 0, 0, time.UTC)
	if st := g.ObserveServerTime(serverTime.UnixMilli(), 0); st != ClockSkewUnsynced {
		t.Fatalf("expected UNSYNCED for 1970 RTC, got %s", st)
	}
	if _, err := g.SafeOccurredAt(time.Time{}); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("expected ErrClockUnsynced for 1970 RTC, got %v", err)
	}
	if est, ok := g.EstimatedCloudNow(); !ok || est.Before(serverTime) {
		t.Fatalf("expected valid server-anchored monotonic estimate, got %v %v", est, ok)
	}
	if corrected := g.NowUTC(); corrected.Before(serverTime) {
		t.Fatalf("NowUTC must return cloud-corrected UTC when synced even with 1970 local RTC, got %v", corrected)
	}
	unsynced := NewClockGuard(func() time.Time { return serverTime })
	if got := unsynced.NowUTC(); !got.Equal(serverTime) {
		t.Fatalf("NowUTC before sync expected %v, got %v", serverTime, got)
	}
}

func TestTopicsParseAndBuild(t *testing.T) {
	full := BuildTopic("proj-1", "gw-1", TopicUpBatchBackfill)
	if full != "tc/v1/proj-1/gw-1/up/batch/backfill" {
		t.Fatalf("unexpected topic: %s", full)
	}
	suffix, cmdID, ok := ParseDownlinkTopic("proj-1", "gw-1", "tc/v1/proj-1/gw-1/down/command/cmd-123")
	if !ok || suffix != "down/command/cmd-123" || cmdID != "cmd-123" {
		t.Fatalf("unexpected parse result: %q %q %v", suffix, cmdID, ok)
	}
	if _, _, ok := ParseDownlinkTopic("proj-1", "gw-1", "tc/v1/other/gw-1/down/config"); ok {
		t.Fatal("expected foreign project topic to fail parse")
	}
}

package pacer

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

type stubPub struct {
	mu       sync.Mutex
	ready    bool
	messages []pubMsg
}

type pubMsg struct {
	topic   string
	payload []byte
}

func (s *stubPub) IsReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

func (s *stubPub) Publish(_ context.Context, topicSuffix string, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messages = append(s.messages, pubMsg{topic: topicSuffix, payload: append([]byte(nil), payload...)})
	return nil
}

func (s *stubPub) snapshot() []pubMsg {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]pubMsg, len(s.messages))
	copy(out, s.messages)
	return out
}

func TestPacerPriorityPreemptionReceiptsAndTimeoutQuery(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           filepath.Join(t.TempDir(), "pacer.db"),
		MaxBufferBytes: 1024 * 1024,
		MaxDLQEntries:  100,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	nowMu := sync.Mutex{}
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	pub := &stubPub{ready: true}
	p := New(st, pub, Config{
		MaxBatchesPerSec:    5,
		MaxItemsPerBatch:    50,
		MaxBatchBytes:       65536,
		QuotaBackoffInitial: 30 * time.Second,
		QuotaBackoffMax:     300 * time.Second,
		ReceiptTimeout:      5 * time.Second,
		NowFn:               getNow,
	}, Hooks{}, nil)

	// Enqueue P1 BACKFILL first, then P0 REALTIME, then P0 CONTROL.
	bfID1, _ := envelope.NewUUIDv7At(now)
	bfID2, _ := envelope.NewUUIDv7At(now.Add(time.Millisecond))
	rtID, _ := envelope.NewUUIDv7At(now.Add(2 * time.Millisecond))
	ctrlID, _ := envelope.NewUUIDv7At(now.Add(3 * time.Millisecond))

	_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID: bfID1, SubDeviceKey: "s1", ModelVersion: "1.0.0",
		OccurredAtMs: now.UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"t":1}`),
	})
	_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID: bfID2, SubDeviceKey: "s1", ModelVersion: "1.0.0",
		OccurredAtMs: now.Add(time.Millisecond).UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"t":2}`),
	})
	_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID: rtID, SubDeviceKey: "s1", ModelVersion: "1.0.0",
		OccurredAtMs: now.Add(2 * time.Millisecond).UnixMilli(), DeliveryMode: envelope.DeliveryModeRealtime, PayloadBytes: []byte(`{"t":99}`),
	})
	_, _ = st.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID: ctrlID, TopicSuffix: envelope.TopicUpConfigReply, PayloadBytes: []byte(`{"status":"APPLIED"}`),
	})

	// Step 1 MUST dispatch P0 control first.
	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("step 1: %v", err)
	}
	// Step 2 MUST dispatch P0 REALTIME next.
	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("step 2: %v", err)
	}
	// Step 3 dispatches P1 BACKFILL only after P0 queues are empty.
	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("step 3: %v", err)
	}

	msgs := pub.snapshot()
	if len(msgs) != 3 {
		t.Fatalf("published count = %d, want 3", len(msgs))
	}
	if msgs[0].topic != envelope.TopicUpConfigReply || msgs[1].topic != envelope.TopicUpBatchReport || msgs[2].topic != envelope.TopicUpBatchBackfill {
		t.Fatalf("wrong priority order: got [%s, %s, %s]", msgs[0].topic, msgs[1].topic, msgs[2].topic)
	}

	// Verify PUBACK did NOT dequeue telemetry: all 3 telemetry rows still in SQLite as IN_FLIGHT.
	rowRT, _ := st.GetTelemetryByMessageID(ctx, rtID)
	if rowRT == nil || rowRT.State != sqlite.QueueStateInFlight {
		t.Fatalf("expected rtID IN_FLIGHT after PUBACK, got %+v", rowRT)
	}

	// Advance past ReceiptTimeout -> Step MUST emit up/uplink/receipt/query!
	advance(6 * time.Second)
	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("timeout sweep step: %v", err)
	}
	msgs = pub.snapshot()
	queryCount := 0
	for _, m := range msgs[3:] {
		if m.topic == envelope.TopicUpUplinkReceiptQuery {
			var q map[string]any
			if err := json.Unmarshal(m.payload, &q); err != nil || len(q) != 3 {
				t.Fatalf("invalid receipt query JSON: %s", m.payload)
			}
			queryCount++
		}
	}
	if queryCount != 3 {
		t.Fatalf("expected 3 receipt queries on timeout, got %d", queryCount)
	}

	// Handle PERSISTED for rtID -> physically dequeued!
	if err := p.HandleReceipt(ctx, envelope.UplinkReceiptPayload{
		MessageID: rtID, ModelVersion: "1.0.0", Kind: envelope.ReceiptKindProperty, Status: envelope.ReceiptStatusPersisted,
	}); err != nil {
		t.Fatalf("HandleReceipt PERSISTED: %v", err)
	}
	if row, _ := st.GetTelemetryByMessageID(ctx, rtID); row != nil {
		t.Fatal("expected rtID to be physically deleted on PERSISTED")
	}

	// Handle PAYG_INSUFFICIENT_BALANCE (retryable) for bfID1 -> retained in queue + backfill frozen!
	if err := p.HandleReceipt(ctx, envelope.UplinkReceiptPayload{
		MessageID: bfID1, ModelVersion: "1.0.0", Kind: envelope.ReceiptKindProperty,
		Status: envelope.ReceiptStatusRejected, RejectionCode: envelope.RejectionPaygInsufficientBalance, Retryable: true,
	}); err != nil {
		t.Fatalf("HandleReceipt PAYG: %v", err)
	}
	rowBF1, _ := st.GetTelemetryByMessageID(ctx, bfID1)
	if rowBF1 == nil || rowBF1.State != sqlite.QueueStatePending || rowBF1.RetryCount != 1 {
		t.Fatalf("expected bfID1 retained as PENDING with retry_count=1, got %+v", rowBF1)
	}
	if frozen, reason, _ := p.BackpressureStatus(); !frozen || reason != envelope.RejectionPaygInsufficientBalance {
		t.Fatalf("expected backfill frozen with PAYG_INSUFFICIENT_BALANCE, got frozen=%v reason=%q", frozen, reason)
	}

	// Handle LOOKBACK_EXPIRED (permanent) for bfID2 -> moved to dlq_uplink!
	if err := p.HandleReceipt(ctx, envelope.UplinkReceiptPayload{
		MessageID: bfID2, ModelVersion: "1.0.0", Kind: envelope.ReceiptKindProperty,
		Status: envelope.ReceiptStatusRejected, RejectionCode: envelope.RejectionLookbackExpired, Retryable: false, Message: "expired",
	}); err != nil {
		t.Fatalf("HandleReceipt LOOKBACK_EXPIRED: %v", err)
	}
	if row, _ := st.GetTelemetryByMessageID(ctx, bfID2); row != nil {
		t.Fatal("expected permanently rejected bfID2 removed from telemetry queue")
	}
	dlqList, _ := st.ListDLQ(ctx, 10)
	if len(dlqList) != 1 || dlqList[0].MessageID != bfID2 || dlqList[0].ErrorCode != envelope.RejectionLookbackExpired {
		t.Fatalf("unexpected DLQ entries: %+v", dlqList)
	}
}

func TestPacerHandlesRejectedReceiptsWithoutModelVersion(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           filepath.Join(t.TempDir(), "pacer-no-modelver.db"),
		MaxBufferBytes: 1024 * 1024,
		MaxDLQEntries:  100,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 28, 12, 30, 0, 0, time.UTC)
	pub := &stubPub{ready: true}
	p := New(st, pub, Config{
		MaxBatchesPerSec:    5,
		MaxItemsPerBatch:    50,
		MaxBatchBytes:       65536,
		QuotaBackoffInitial: 30 * time.Second,
		QuotaBackoffMax:     300 * time.Second,
		ReceiptTimeout:      5 * time.Second,
		NowFn:               func() time.Time { return now },
	}, Hooks{}, nil)

	unboundID, _ := envelope.NewUUIDv7At(now)
	paygID, _ := envelope.NewUUIDv7At(now.Add(time.Millisecond))

	_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID: unboundID, SubDeviceKey: "unbound-sub", ModelVersion: "1.0.0",
		OccurredAtMs: now.UnixMilli(), DeliveryMode: envelope.DeliveryModeRealtime, PayloadBytes: []byte(`{"t":10}`),
	})
	_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID: paygID, SubDeviceKey: "sub-1", ModelVersion: "1.0.0",
		OccurredAtMs: now.Add(time.Millisecond).UnixMilli(), DeliveryMode: envelope.DeliveryModeRealtime, PayloadBytes: []byte(`{"t":11}`),
	})

	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("pacer.Step: %v", err)
	}

	// Decode real wire JSON omitting modelVersion for DEVICE_UNBOUND -> permanent DLQ.
	unboundWire := []byte(`{"messageId":"` + unboundID + `","kind":"PROPERTY","status":"REJECTED","rejectionCode":"DEVICE_UNBOUND","retryable":false,"message":"子设备未绑定"}`)
	unboundReceipt, err := envelope.DecodeUplinkReceipt(unboundWire)
	if err != nil {
		t.Fatalf("DecodeUplinkReceipt(DEVICE_UNBOUND without modelVersion): %v", err)
	}
	if err := p.HandleReceipt(ctx, unboundReceipt); err != nil {
		t.Fatalf("HandleReceipt(DEVICE_UNBOUND): %v", err)
	}
	if row, _ := st.GetTelemetryByMessageID(ctx, unboundID); row != nil {
		t.Fatalf("expected unboundID removed from telemetry queue, got %+v", row)
	}
	dlqList, _ := st.ListDLQ(ctx, 10)
	if len(dlqList) != 1 || dlqList[0].MessageID != unboundID || dlqList[0].ErrorCode != envelope.RejectionDeviceUnbound {
		t.Fatalf("expected DEVICE_UNBOUND in dlq_uplink, got %+v", dlqList)
	}

	// Decode real wire JSON omitting modelVersion for PAYG_INSUFFICIENT_BALANCE -> retryable backoff freeze.
	paygWire := []byte(`{"messageId":"` + paygID + `","kind":"PROPERTY","status":"REJECTED","rejectionCode":"PAYG_INSUFFICIENT_BALANCE","retryable":true,"message":"余额不足"}`)
	paygReceipt, err := envelope.DecodeUplinkReceipt(paygWire)
	if err != nil {
		t.Fatalf("DecodeUplinkReceipt(PAYG_INSUFFICIENT_BALANCE without modelVersion): %v", err)
	}
	if err := p.HandleReceipt(ctx, paygReceipt); err != nil {
		t.Fatalf("HandleReceipt(PAYG_INSUFFICIENT_BALANCE): %v", err)
	}
	rowPayg, _ := st.GetTelemetryByMessageID(ctx, paygID)
	if rowPayg == nil || rowPayg.State != sqlite.QueueStatePending || rowPayg.RetryCount != 1 {
		t.Fatalf("expected paygID requeued as PENDING with retry_count=1, got %+v", rowPayg)
	}
	if frozen, reason, _ := p.BackpressureStatus(); !frozen || reason != envelope.RejectionPaygInsufficientBalance {
		t.Fatalf("expected backoff freeze with PAYG_INSUFFICIENT_BALANCE, got frozen=%v reason=%q", frozen, reason)
	}
}

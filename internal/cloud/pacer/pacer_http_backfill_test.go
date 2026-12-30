package pacer

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/cloud/https"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

type stubPublisher struct {
	mu      sync.Mutex
	ready   bool
	topics  []string
	batches []envelope.BatchUplinkPayload
}

func (s *stubPublisher) IsReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

func (s *stubPublisher) Publish(_ context.Context, topicSuffix string, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.topics = append(s.topics, topicSuffix)
	var b envelope.BatchUplinkPayload
	if json.Unmarshal(payload, &b) == nil {
		s.batches = append(s.batches, b)
	}
	return nil
}

type stubHTTPBackfill struct {
	fn func(req envelope.HTTPBackfillBatchRequest) (envelope.HTTPBackfillBatchResponse, error)
}

func (s *stubHTTPBackfill) SendBackfillBatchGzip(_ context.Context, req envelope.HTTPBackfillBatchRequest, _, _ int) (envelope.HTTPBackfillBatchResponse, error) {
	return s.fn(req)
}

func TestPacerHTTPGzipBackfillDispositionsAnd404MQTTFallback(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "edge.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	idPersist, _ := envelope.NewUUIDv7At(now)
	idPerm, _ := envelope.NewUUIDv7At(now.Add(time.Millisecond))
	idRetry, _ := envelope.NewUUIDv7At(now.Add(2 * time.Millisecond))

	for _, id := range []string{idPersist, idPerm, idRetry} {
		if _, _, err := st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
			MessageID:    id,
			SubDeviceKey: "esp32-01",
			ModelVersion: "1.0.0",
			OccurredAtMs: now.UnixMilli(),
			DeliveryMode: envelope.DeliveryModeBackfill,
			PayloadBytes: []byte(`{"temp":24.5}`),
		}); err != nil {
			t.Fatalf("EnqueueTelemetry: %v", err)
		}
	}

	pub := &stubPublisher{ready: true}
	var batchOutcomes []string
	p := New(st, pub, Config{
		MaxBatchesPerSec:    100,
		MaxItemsPerBatch:    50,
		MaxBatchBytes:       65536,
		QuotaBackoffInitial: 5 * time.Second,
		QuotaBackoffMax:     30 * time.Second,
		NowFn:               func() time.Time { return now },
	}, Hooks{
		OnHTTPBackfillBatch: func(result string) {
			batchOutcomes = append(batchOutcomes, result)
		},
	}, nil)

	retryFalse := false
	retryTrue := true
	httpCalls := 0
	p.SetHTTPBackfill(&stubHTTPBackfill{
		fn: func(req envelope.HTTPBackfillBatchRequest) (envelope.HTTPBackfillBatchResponse, error) {
			httpCalls++
			if httpCalls == 1 {
				return envelope.HTTPBackfillBatchResponse{
					BatchID:    req.BatchID,
					ServerTime: envelope.FormatRFC3339UTC(now),
					Results: []envelope.HTTPBackfillItemResult{
						{MessageID: idPersist, Status: "PERSISTED"},
						{MessageID: idPerm, Status: "REJECTED", RejectionCode: "DEVICE_UNBOUND", Retryable: &retryFalse},
						{MessageID: idRetry, Status: "REJECTED", RejectionCode: "TRANSIENT_UNAVAILABLE", Retryable: &retryTrue},
					},
				}, nil
			}
			// Second call simulates legacy cloud returning 404 -> fallback to MQTT!
			return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("legacy: %w", https.ErrNotFound)
		},
	}, HTTPBackfillConfig{Enabled: true, MaxItemsPerBatch: 500})

	// Step 1: First HTTP gzip batch persists idPersist, DLQs idPerm, requeues idRetry!
	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("Step 1 failed: %v", err)
	}
	stats, _ := st.Stats(ctx)
	if stats.BackfillPendingCount != 1 || stats.DLQCount != 1 {
		t.Fatalf("after HTTP gzip dispositions expected pending=1 dlq=1, got pending=%d dlq=%d",
			stats.BackfillPendingCount, stats.DLQCount)
	}
	if rec, _ := st.GetTelemetryByMessageID(ctx, idRetry); rec == nil {
		t.Fatal("retryable message was unexpectedly deleted instead of requeued")
	}

	// Step 2: Advance past retry delay -> HTTP returns 404 -> Pacer automatically falls back to MQTT!
	now = now.Add(20 * time.Second)
	if _, err := p.Step(ctx); err != nil {
		t.Fatalf("Step 2 failed: %v", err)
	}
	pub.mu.Lock()
	mqttTopics := append([]string(nil), pub.topics...)
	pub.mu.Unlock()
	if len(mqttTopics) != 1 || mqttTopics[0] != envelope.TopicUpBatchBackfill {
		t.Fatalf("expected MQTT fallback publish on %s, got %+v", envelope.TopicUpBatchBackfill, mqttTopics)
	}
	if len(batchOutcomes) < 2 || batchOutcomes[0] != "ok" || batchOutcomes[1] != "fallback_mqtt" {
		t.Fatalf("unexpected HTTP backfill batch metric outcomes: %+v", batchOutcomes)
	}
}

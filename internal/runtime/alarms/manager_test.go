package alarms

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestStatefulAlarmLifecycleDedupRestartAndRateLimit(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "edge.db")
	st, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	online := false
	activeGauge := -1
	clock := envelope.NewClockGuard(func() time.Time { return now })

	mgr := New(st, clock, Options{
		OnlineFn:           func() bool { return online },
		NowFn:              func() time.Time { return now },
		MinPublishInterval: 10 * time.Second,
		OnActiveCountChange: func(active int) {
			activeGauge = active
		},
	})

	// 1. Offline Raise creates ACTIVE alarm with normalized severity and sanitized detail (strips password).
	id1, created, err := mgr.Raise(ctx, "rule-1", "esp32-01", "OVER_TEMP", "WARN", "temp too high: 85C", map[string]any{
		"temp":     85.2,
		"password": "must-be-stripped",
	}, now)
	if err != nil || !created || id1 == "" {
		t.Fatalf("first Raise failed: id=%q created=%v err=%v", id1, created, err)
	}
	if activeGauge != 1 || mgr.ActiveCount() != 1 {
		t.Fatalf("expected activeCount=1, got gauge=%d count=%d", activeGauge, mgr.ActiveCount())
	}

	// 2. Repeated Raise while ACTIVE keeps exact same edgeAlarmId and does NOT flood.
	id2, created2, err := mgr.Raise(ctx, "rule-1", "esp32-01", "OVER_TEMP", "WARN", "still high", nil, now.Add(2*time.Second))
	if err != nil || created2 || id2 != id1 {
		t.Fatalf("expected dedup on sustained ACTIVE alarm: id2=%q created2=%v err=%v", id2, created2, err)
	}

	// 3. Offline FlushOnce does nothing (retains PENDING in SQLite).
	if flushed, err := mgr.FlushOnce(ctx); err != nil || flushed != 0 {
		t.Fatalf("expected 0 flushed while offline, got %d err=%v", flushed, err)
	}

	// 4. Simulate power-loss restart: close and reopen SQLite, hydrate ACTIVE alarms!
	if err := st.Close(); err != nil {
		t.Fatalf("close sqlite: %v", err)
	}
	st2, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st2.Close()

	mgr2 := New(st2, clock, Options{
		OnlineFn:           func() bool { return online },
		NowFn:              func() time.Time { return now },
		MinPublishInterval: 10 * time.Second,
		OnActiveCountChange: func(active int) {
			activeGauge = active
		},
	})
	if err := mgr2.LoadFromStore(ctx); err != nil {
		t.Fatalf("LoadFromStore: %v", err)
	}
	if mgr2.ActiveCount() != 1 || activeGauge != 1 {
		t.Fatalf("expected 1 hydrated ACTIVE alarm after restart, got %d", mgr2.ActiveCount())
	}

	// 5. Online reconnect flushes ACTIVE alarm to P0 control queue as valid up/edge/alarms.
	online = true
	now = now.Add(5 * time.Second)
	flushed, err := mgr2.FlushOnce(ctx)
	if err != nil || flushed != 1 {
		t.Fatalf("expected 1 flushed after online, got %d err=%v", flushed, err)
	}
	ctrlMsgs, err := st2.ClaimReadyControl(ctx, 10, now.UnixMilli()+10000)
	if err != nil || len(ctrlMsgs) != 1 || ctrlMsgs[0].TopicSuffix != envelope.TopicUpEdgeAlarms {
		t.Fatalf("expected 1 P0 up/edge/alarms control message, got %+v err=%v", ctrlMsgs, err)
	}
	if err := st2.AckControl(ctx, ctrlMsgs[0].MessageID); err != nil {
		t.Fatalf("AckControl: %v", err)
	}
	var wire envelope.LocalAlarmBatchPayload
	if err := json.Unmarshal(ctrlMsgs[0].PayloadBytes, &wire); err != nil {
		t.Fatalf("unmarshal alarm batch: %v", err)
	}
	if err := wire.Validate(); err != nil {
		t.Fatalf("alarm batch failed wire validation: %v", err)
	}
	if wire.Items[0].EdgeAlarmID != id1 || wire.Items[0].Severity != "WARNING" || wire.Items[0].ConditionState != "ACTIVE" {
		t.Fatalf("unexpected wire item: %+v", wire.Items[0])
	}
	if _, leaked := wire.Items[0].Detail["password"]; leaked {
		t.Fatal("secret key leaked in alarm detail")
	}

	// 6. Clear transitions ACTIVE -> CLEARED with same edgeAlarmId and non-nil clearedAt.
	now = now.Add(3 * time.Second) // only 3s after last publish -> rate-limited!
	clearedID, cleared, err := mgr2.Clear(ctx, "rule-1", "esp32-01", "OVER_TEMP", now)
	if err != nil || !cleared || clearedID != id1 || mgr2.ActiveCount() != 0 {
		t.Fatalf("Clear failed: id=%q cleared=%v active=%d err=%v", clearedID, cleared, mgr2.ActiveCount(), err)
	}

	// Rate limit (< 10s since last publish) defers flush.
	if flushed, err := mgr2.FlushOnce(ctx); err != nil || flushed != 0 {
		t.Fatalf("expected 10s rate limit to defer flush, got %d err=%v", flushed, err)
	}

	// Advance past 10s window -> CLEARED batch flushes cleanly!
	now = now.Add(8 * time.Second)
	flushed, err = mgr2.FlushOnce(ctx)
	if err != nil || flushed != 1 {
		t.Fatalf("expected CLEARED alarm to flush after 10s interval, got %d err=%v", flushed, err)
	}
	ctrlMsgs, err = st2.ClaimReadyControl(ctx, 10, now.UnixMilli()+10000)
	if err != nil || len(ctrlMsgs) != 1 {
		t.Fatalf("expected 1 new CLEARED control message, got %d err=%v", len(ctrlMsgs), err)
	}
	var wireCleared envelope.LocalAlarmBatchPayload
	if err := json.Unmarshal(ctrlMsgs[0].PayloadBytes, &wireCleared); err != nil || wireCleared.Validate() != nil {
		t.Fatalf("invalid CLEARED alarm batch: %v", err)
	}
	if wireCleared.Items[0].EdgeAlarmID != id1 || wireCleared.Items[0].ConditionState != "CLEARED" || wireCleared.Items[0].ClearedAt == nil {
		t.Fatalf("unexpected CLEARED item: %+v", wireCleared.Items[0])
	}
}

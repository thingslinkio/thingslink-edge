package sqlite

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

func TestOpenPragmasAndAllSevenTables(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "edge.db")
	st, err := Open(ctx, Options{
		Path:           dbPath,
		MaxBufferBytes: 64 * 1024,
		MaxDLQEntries:  10,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	var journalMode string
	if err := st.reader.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	var autoVacuum int
	if err := st.reader.QueryRowContext(ctx, `PRAGMA auto_vacuum;`).Scan(&autoVacuum); err != nil {
		t.Fatalf("query auto_vacuum: %v", err)
	}
	if autoVacuum != 2 {
		t.Fatalf("auto_vacuum = %d, want 2 (INCREMENTAL)", autoVacuum)
	}

	var fk int
	if err := st.writer.QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d, want 1", fk)
	}

	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck failed: %v", err)
	}

	// Verify all 7 tables exist.
	expectedTables := []string{
		"edge_config_snapshot",
		"edge_kv_state",
		"queue_control_uplink",
		"queue_telemetry_uplink",
		"dlq_uplink",
		"downlink_dedup_ledger",
		"local_device_shadow",
	}
	for _, tbl := range expectedTables {
		var name string
		err := st.reader.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q missing: %v", tbl, err)
		}
	}
}

func TestQuotaRingEvictionProtectsConfigControlAndDLQ(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "quota.db")
	// Quota holds at most 3 payloads of 100 bytes each (300 bytes).
	st, err := Open(ctx, Options{
		Path:           dbPath,
		MaxBufferBytes: 300,
		MaxDLQEntries:  5,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Seed protected tables: config snapshot + control message.
	digest := "sha256:" + strings.Repeat("b", 64)
	if err := st.UpsertConfigSnapshot(ctx, ConfigSnapshot{
		ConfigType:  canonical.LocalRulesConfigType,
		Version:     4,
		Digest:      digest,
		PayloadJSON: []byte(`{"configType":"EDGE_LOCAL_RULES","version":4}`),
	}); err != nil {
		t.Fatalf("UpsertConfigSnapshot: %v", err)
	}
	ctrlID, _ := envelope.NewUUIDv7()
	if _, err := st.EnqueueControl(ctx, ControlMessage{
		MessageID:    ctrlID,
		TopicSuffix:  envelope.TopicUpConfigReply,
		PayloadBytes: []byte(`{"status":"APPLIED"}`),
	}); err != nil {
		t.Fatalf("EnqueueControl: %v", err)
	}

	// Push 5 telemetry messages of 100 bytes each -> oldest 2 must be evicted.
	payload100 := []byte(`{"v":"` + strings.Repeat("x", 92) + `"}`)
	if len(payload100) != 100 {
		t.Fatalf("test payload len = %d, want 100", len(payload100))
	}
	var ids []string
	var totalEvicted uint64
	for i := 0; i < 5; i++ {
		id, _ := envelope.NewUUIDv7At(time.Now().UTC().Add(time.Duration(i) * time.Millisecond))
		ids = append(ids, id)
		_, evicted, err := st.EnqueueTelemetry(ctx, TelemetryMessage{
			MessageID:    id,
			SubDeviceKey: "sub-1",
			ModelVersion: "1.0.0",
			OccurredAtMs: time.Now().UTC().UnixMilli() + int64(i),
			DeliveryMode: envelope.DeliveryModeBackfill,
			PayloadBytes: payload100,
		})
		if err != nil {
			t.Fatalf("EnqueueTelemetry[%d]: %v", i, err)
		}
		totalEvicted += evicted
	}
	if totalEvicted != 2 {
		t.Fatalf("totalEvicted = %d, want 2", totalEvicted)
	}
	dropped, err := st.DroppedTelemetryCount(ctx)
	if err != nil || dropped != 2 {
		t.Fatalf("DroppedTelemetryCount = %d (%v), want 2", dropped, err)
	}

	// Oldest 2 evicted, newest 3 retained.
	for i, id := range ids {
		row, err := st.GetTelemetryByMessageID(ctx, id)
		if err != nil {
			t.Fatalf("GetTelemetryByMessageID: %v", err)
		}
		if i < 2 && row != nil {
			t.Fatalf("expected oldest telemetry[%d] to be evicted", i)
		}
		if i >= 2 && row == nil {
			t.Fatalf("expected newer telemetry[%d] to be retained", i)
		}
	}

	// Config snapshot and control queue MUST be completely untouched.
	snap, err := st.GetConfigSnapshot(ctx, canonical.LocalRulesConfigType)
	if err != nil || snap == nil || snap.Version != 4 {
		t.Fatalf("config snapshot damaged: %+v %v", snap, err)
	}
	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.ControlPendingCount != 1 || stats.TelemetryPendingCount != 3 || stats.TelemetryPendingBytes != 300 || stats.DroppedTelemetryCount != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestCrashRecoveryResetsInFlightPreservingIdentityAndBytes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "recover.db")
	st, err := Open(ctx, Options{Path: dbPath, MaxBufferBytes: 64 * 1024, MaxDLQEntries: 10})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	raw := []byte(`{"temp":23.45,"hum":60}`)
	msgID, _ := envelope.NewUUIDv7()
	if _, _, err := st.EnqueueTelemetry(ctx, TelemetryMessage{
		MessageID:    msgID,
		SubDeviceKey: "sensor-01",
		ModelVersion: "1.0.0",
		OccurredAtMs: time.Now().UTC().UnixMilli(),
		DeliveryMode: envelope.DeliveryModeBackfill,
		PayloadBytes: raw,
	}); err != nil {
		t.Fatalf("EnqueueTelemetry: %v", err)
	}

	claimed, err := st.ClaimReadyTelemetry(ctx, envelope.DeliveryModeBackfill, 10, 65536, time.Now().UTC().UnixMilli())
	if err != nil || len(claimed) != 1 || claimed[0].State != QueueStateInFlight {
		t.Fatalf("ClaimReadyTelemetry failed: %+v %v", claimed, err)
	}

	// Simulate abrupt restart without acking IN_FLIGHT row.
	if err := st.CloseWithoutCheckpoint(); err != nil {
		t.Fatalf("CloseWithoutCheckpoint: %v", err)
	}

	st2, err := Open(ctx, Options{Path: dbPath, MaxBufferBytes: 64 * 1024, MaxDLQEntries: 10})
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer st2.Close()

	row, err := st2.GetTelemetryByMessageID(ctx, msgID)
	if err != nil || row == nil {
		t.Fatalf("GetTelemetryByMessageID after restart: %+v %v", row, err)
	}
	if row.State != QueueStatePending {
		t.Fatalf("expected state PENDING after recovery, got %q", row.State)
	}
	if row.MessageID != msgID || !bytes.Equal(row.PayloadBytes, raw) {
		t.Fatalf("identity or raw bytes mutated on recovery: id=%s bytes=%q", row.MessageID, row.PayloadBytes)
	}
}

func TestDLQBoundsDedupTTLShadowMonotonicAndReadOnly(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "features.db")
	st, err := Open(ctx, Options{Path: dbPath, MaxBufferBytes: 64 * 1024, MaxDLQEntries: 2})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Bounded DLQ: max 2 entries, insert 3 -> oldest evicted.
	for i := 0; i < 3; i++ {
		id, _ := envelope.NewUUIDv7At(time.Now().UTC().Add(time.Duration(i) * time.Millisecond))
		_, _, err := st.EnqueueTelemetry(ctx, TelemetryMessage{
			MessageID:    id,
			SubDeviceKey: "s1",
			ModelVersion: "1.0.0",
			OccurredAtMs: time.Now().UTC().UnixMilli(),
			DeliveryMode: envelope.DeliveryModeBackfill,
			PayloadBytes: []byte(`{"i":1}`),
		})
		if err != nil {
			t.Fatalf("EnqueueTelemetry: %v", err)
		}
		moved, err := st.MoveTelemetryToDLQ(ctx, id, "", envelope.RejectionLookbackExpired, "too old")
		if err != nil || !moved {
			t.Fatalf("MoveTelemetryToDLQ: moved=%v err=%v", moved, err)
		}
	}
	cnt, err := st.CountDLQ(ctx)
	if err != nil || cnt != 2 {
		t.Fatalf("DLQ count = %d (%v), want 2", cnt, err)
	}

	// Downlink dedup ledger with TTL.
	nowMs := int64(1700000000000)
	dup, _, err := st.RecordDownlinkIfNew(ctx, "cmd:c1", "sub-1", nowMs, 1000)
	if err != nil || dup {
		t.Fatalf("first RecordDownlinkIfNew: dup=%v err=%v", dup, err)
	}
	if err := st.UpdateDownlinkResult(ctx, "cmd:c1", DedupStatusSuccess, []byte(`{"status":"SUCCESS"}`)); err != nil {
		t.Fatalf("UpdateDownlinkResult: %v", err)
	}
	dup, existing, err := st.RecordDownlinkIfNew(ctx, "cmd:c1", "sub-1", nowMs+500, 1000)
	if err != nil || !dup || existing == nil || existing.Status != DedupStatusSuccess {
		t.Fatalf("duplicate check failed: dup=%v existing=%+v err=%v", dup, existing, err)
	}
	purged, err := st.PurgeExpiredDedup(ctx, nowMs+2000)
	if err != nil || purged != 1 {
		t.Fatalf("PurgeExpiredDedup = %d (%v), want 1", purged, err)
	}

	// Local shadow monotonic CAS.
	if err := st.UpsertReportedShadow(ctx, "sub-1", "temp", "25.5", 2000); err != nil {
		t.Fatalf("UpsertReportedShadow new: %v", err)
	}
	if err := st.UpsertReportedShadow(ctx, "sub-1", "temp", "10.0", 1000); err != nil {
		t.Fatalf("UpsertReportedShadow stale: %v", err)
	}
	shadow, err := st.GetDeviceShadow(ctx, "sub-1")
	if err != nil || len(shadow) != 1 || *shadow[0].ReportedJSON != "25.5" {
		t.Fatalf("stale shadow overwrote newer value: %+v %v", shadow, err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// OpenReadOnly must read cleanly and reject writes.
	ro, err := OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()
	roStats, err := ro.Stats(ctx)
	if err != nil || roStats.DLQCount != 2 {
		t.Fatalf("OpenReadOnly Stats: %+v %v", roStats, err)
	}
	if err := ro.SetKV(ctx, "k", "v"); err == nil {
		t.Fatal("expected write on read-only store to fail")
	}
}

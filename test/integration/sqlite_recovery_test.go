package integration

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestSQLiteWALConcurrentReadWrite(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           dbPath,
		MaxBufferBytes: 16 * 1024 * 1024,
		MaxDLQEntries:  500,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	const (
		writers     = 4
		readers     = 4
		opsPerActor = 60
	)

	var wg sync.WaitGroup
	errCh := make(chan error, (writers+readers)*opsPerActor)

	// Concurrent writers inserting telemetry, control, shadows, and dedup records.
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < opsPerActor; i++ {
				now := time.Now().UTC()
				id, err := envelope.NewUUIDv7At(now)
				if err != nil {
					errCh <- err
					return
				}
				payload := []byte(fmt.Sprintf(`{"w":%d,"i":%d,"temp":24.5}`, workerID, i))
				if _, _, err := st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
					MessageID:    id,
					SubDeviceKey: fmt.Sprintf("sub-%d", workerID),
					ModelVersion: "1.0.0",
					OccurredAtMs: now.UnixMilli(),
					DeliveryMode: envelope.DeliveryModeBackfill,
					PayloadBytes: payload,
				}); err != nil {
					errCh <- fmt.Errorf("writer %d telemetry %d: %w", workerID, i, err)
					return
				}
				if i%10 == 0 {
					ctrlID, _ := envelope.NewUUIDv7At(now)
					if _, err := st.EnqueueControl(ctx, sqlite.ControlMessage{
						MessageID:    ctrlID,
						TopicSuffix:  envelope.TopicUpEdgeStatus,
						PayloadBytes: []byte(`{"ok":true}`),
					}); err != nil {
						errCh <- fmt.Errorf("writer %d control %d: %w", workerID, i, err)
						return
					}
					if err := st.UpsertReportedShadow(ctx, fmt.Sprintf("sub-%d", workerID), "temp", "24.5", now.UnixMilli()); err != nil {
						errCh <- fmt.Errorf("writer %d shadow %d: %w", workerID, i, err)
						return
					}
				}
			}
		}(w)
	}

	// Concurrent WAL readers querying Stats, Shadows, and IntegrityCheck.
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			for i := 0; i < opsPerActor; i++ {
				if _, err := st.Stats(ctx); err != nil {
					errCh <- fmt.Errorf("reader %d Stats: %w", readerID, err)
					return
				}
				if _, err := st.GetDeviceShadow(ctx, fmt.Sprintf("sub-%d", readerID%writers)); err != nil {
					errCh <- fmt.Errorf("reader %d GetDeviceShadow: %w", readerID, err)
					return
				}
				if i%15 == 0 {
					if err := st.IntegrityCheck(ctx); err != nil {
						errCh <- fmt.Errorf("reader %d IntegrityCheck: %w", readerID, err)
						return
					}
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WAL R/W error: %v", err)
	}

	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("final Stats: %v", err)
	}
	wantTele := uint64(writers * opsPerActor)
	wantCtrl := uint64(writers * (opsPerActor / 10))
	if stats.TelemetryPendingCount != wantTele {
		t.Fatalf("TelemetryPendingCount = %d, want %d", stats.TelemetryPendingCount, wantTele)
	}
	if stats.ControlPendingCount != wantCtrl {
		t.Fatalf("ControlPendingCount = %d, want %d", stats.ControlPendingCount, wantCtrl)
	}
	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("final IntegrityCheck: %v", err)
	}
}

func TestSQLiteQuotaRingEvictionProtectsConfigAndControl(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "quota_ring.db")
	const quotaBytes = 2000 // holds exactly 20 x 100-byte telemetry frames
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           dbPath,
		MaxBufferBytes: quotaBytes,
		MaxDLQEntries:  50,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	// Seed protected tables: Modbus + LocalRules snapshots, 5 control messages, 2 DLQ entries.
	modbusDigest, _ := canonical.ModbusDigest(3, nil)
	rulesDigest, _ := canonical.LocalRulesDigest(7, nil)
	if err := st.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.ModbusConfigType, Version: 3, Digest: modbusDigest, PayloadJSON: []byte(`{"version":3}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.LocalRulesConfigType, Version: 7, Digest: rulesDigest, PayloadJSON: []byte(`{"version":7}`),
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		id, _ := envelope.NewUUIDv7()
		if _, err := st.EnqueueControl(ctx, sqlite.ControlMessage{
			MessageID: id, TopicSuffix: envelope.TopicUpEdgeRuleExecutions, PayloadBytes: []byte(`{"executions":[]}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		id, _ := envelope.NewUUIDv7()
		_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
			MessageID: id, SubDeviceKey: "s1", ModelVersion: "1.0.0",
			OccurredAtMs: time.Now().UTC().UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"bad":1}`),
		})
		_, _ = st.MoveTelemetryToDLQ(ctx, id, "", envelope.RejectionSchemaInvalid, "bad")
	}

	// Push 50 telemetry payloads of exact 100 bytes each -> 30 oldest evicted, 20 newest kept.
	var ids []string
	var evictedTotal uint64
	baseTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 50; i++ {
		id, _ := envelope.NewUUIDv7At(baseTime.Add(time.Duration(i) * time.Millisecond))
		ids = append(ids, id)
		body := fmt.Sprintf(`{"seq":%03d,"pad":"%s"}`, i, strings.Repeat("a", 80))
		if len(body) != 100 {
			t.Fatalf("body len=%d, want 100", len(body))
		}
		_, ev, err := st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
			MessageID:    id,
			SubDeviceKey: "sub-quota",
			ModelVersion: "1.0.0",
			OccurredAtMs: baseTime.Add(time.Duration(i) * time.Millisecond).UnixMilli(),
			DeliveryMode: envelope.DeliveryModeBackfill,
			PayloadBytes: []byte(body),
		})
		if err != nil {
			t.Fatalf("EnqueueTelemetry[%d]: %v", i, err)
		}
		evictedTotal += ev
	}

	if evictedTotal != 30 {
		t.Fatalf("evictedTotal = %d, want 30", evictedTotal)
	}
	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.DroppedTelemetryCount != 30 {
		t.Fatalf("droppedTelemetryCount = %d, want 30", stats.DroppedTelemetryCount)
	}
	if stats.TelemetryPendingCount != 20 || stats.TelemetryPendingBytes != 2000 {
		t.Fatalf("unexpected telemetry watermarks: count=%d bytes=%d", stats.TelemetryPendingCount, stats.TelemetryPendingBytes)
	}
	if stats.ControlPendingCount != 5 || stats.DLQCount != 2 || stats.AppliedModbusVersion != 3 || stats.AppliedRulesVersion != 7 {
		t.Fatalf("protected tables altered by telemetry eviction: %+v", stats)
	}

	// Verify oldest 30 evicted and newest 20 retained.
	for i, id := range ids {
		row, err := st.GetTelemetryByMessageID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if i < 30 && row != nil {
			t.Fatalf("expected telemetry[%d] to be evicted", i)
		}
		if i >= 30 && row == nil {
			t.Fatalf("expected telemetry[%d] to survive", i)
		}
	}
}

func TestSQLiteSimulatedRestartPreservesInFlightMessageIDAndRawBytes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "restart.db")
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           dbPath,
		MaxBufferBytes: 1024 * 1024,
		MaxDLQEntries:  100,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}

	type origRecord struct {
		id      string
		seqID   int64
		mode    string
		payload []byte
	}
	var originals []origRecord
	now := time.Now().UTC()
	for i := 0; i < 6; i++ {
		id, _ := envelope.NewUUIDv7At(now.Add(time.Duration(i) * time.Millisecond))
		mode := envelope.DeliveryModeBackfill
		if i%2 == 0 {
			mode = envelope.DeliveryModeRealtime
		}
		raw := []byte(fmt.Sprintf(`{"sensor":%d,"value":%.3f,"raw":"preserve-me-%d"}`, i, 21.125+float64(i), i))
		seqID, _, err := st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
			MessageID:    id,
			SubDeviceKey: "sub-restart",
			ModelVersion: "1.0.0",
			OccurredAtMs: now.Add(time.Duration(i) * time.Millisecond).UnixMilli(),
			DeliveryMode: mode,
			PayloadBytes: raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		originals = append(originals, origRecord{id: id, seqID: seqID, mode: mode, payload: raw})
	}

	// Claim both REALTIME and BACKFILL rows so all 6 become IN_FLIGHT.
	rtClaimed, err := st.ClaimReadyTelemetry(ctx, envelope.DeliveryModeRealtime, 50, 65536, now.Add(time.Second).UnixMilli())
	if err != nil || len(rtClaimed) != 3 {
		t.Fatalf("ClaimReadyTelemetry REALTIME: len=%d err=%v", len(rtClaimed), err)
	}
	bfClaimed, err := st.ClaimReadyTelemetry(ctx, envelope.DeliveryModeBackfill, 50, 65536, now.Add(time.Second).UnixMilli())
	if err != nil || len(bfClaimed) != 3 {
		t.Fatalf("ClaimReadyTelemetry BACKFILL: len=%d err=%v", len(bfClaimed), err)
	}

	// Simulate ungraceful stop while rows are IN_FLIGHT.
	if err := st.CloseWithoutCheckpoint(); err != nil {
		t.Fatalf("CloseWithoutCheckpoint: %v", err)
	}

	// Reopen and verify all rows reset to PENDING with exact original message_id, seq_id, mode, and raw bytes.
	reopened, err := sqlite.Open(ctx, sqlite.Options{
		Path:           dbPath,
		MaxBufferBytes: 1024 * 1024,
		MaxDLQEntries:  100,
	})
	if err != nil {
		t.Fatalf("reopen sqlite.Open: %v", err)
	}
	defer reopened.Close()

	if err := reopened.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck after restart: %v", err)
	}

	for _, orig := range originals {
		row, err := reopened.GetTelemetryByMessageID(ctx, orig.id)
		if err != nil || row == nil {
			t.Fatalf("row %s missing after restart: err=%v", orig.id, err)
		}
		if row.State != sqlite.QueueStatePending {
			t.Fatalf("row %s state = %q, want PENDING", orig.id, row.State)
		}
		if row.SeqID != orig.seqID || row.MessageID != orig.id || row.DeliveryMode != orig.mode {
			t.Fatalf("row %s metadata mutated: got seq=%d mode=%s, want seq=%d mode=%s",
				orig.id, row.SeqID, row.DeliveryMode, orig.seqID, orig.mode)
		}
		if !bytes.Equal(row.PayloadBytes, orig.payload) {
			t.Fatalf("row %s raw payload mutated: got %q, want %q", orig.id, row.PayloadBytes, orig.payload)
		}
	}
}

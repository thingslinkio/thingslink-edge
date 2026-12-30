package filter

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

func TestDeadbandMaxSilenceAlarmBypassAndPersistence(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "edge.db")
	store, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	var emitted []EmittedBatch
	eng := New(store, Options{
		NowFn: func() time.Time { return now },
		OnEmit: func(_ context.Context, b EmittedBatch) {
			emitted = append(emitted, b)
		},
	})

	err = eng.ApplyPolicies([]canonical.FilterPolicy{{
		PolicyID:             "01944000-0000-7000-8000-000000000101",
		DefinitionVersion:    1,
		Name:                 "温度死区",
		Enabled:              true,
		SubDeviceKey:         "meter_01",
		PropertyKey:          "temp",
		Mode:                 "DEADBAND",
		DeadbandAbs:          strPtr("1.0"),
		MinReportIntervalMs:  intPtr(1000),
		MaxSilenceIntervalMs: intPtr(60000),
		BypassOnLocalAlarm:   true,
	}})
	if err != nil {
		t.Fatalf("ApplyPolicies: %v", err)
	}

	// 1. First sample always passes.
	out := eng.Process(ctx, "meter_01", "1.0.0", map[string]json.RawMessage{"temp": json.RawMessage(`25.0`)}, now)
	if len(out) != 1 {
		t.Fatalf("expected first sample to pass")
	}

	// 2. Small fluctuations within 1.0 deadband are filtered out.
	for i := 1; i <= 5; i++ {
		now = now.Add(2 * time.Second)
		out = eng.Process(ctx, "meter_01", "1.0.0", map[string]json.RawMessage{"temp": json.RawMessage(`25.4`)}, now)
		if len(out) != 0 {
			t.Fatalf("expected fluctuation within deadband to be filtered out at iter %d", i)
		}
	}
	if eng.FilteredOutCount() != 5 {
		t.Fatalf("expected filteredOutCount=5, got %d", eng.FilteredOutCount())
	}
	persisted, err := store.FilteredOutCount(ctx)
	if err != nil || persisted != 5 {
		t.Fatalf("expected sqlite filtered_out_count=5, got %d (%v)", persisted, err)
	}

	// 3. Large change >= 1.0 passes.
	now = now.Add(2 * time.Second)
	out = eng.Process(ctx, "meter_01", "1.0.0", map[string]json.RawMessage{"temp": json.RawMessage(`26.5`)}, now)
	if string(out["temp"]) != "26.5" {
		t.Fatalf("expected delta >= 1.0 to pass, got %v", out)
	}

	// 4. MaxSilenceIntervalMs forces report even with zero change.
	now = now.Add(61 * time.Second)
	out = eng.Process(ctx, "meter_01", "1.0.0", map[string]json.RawMessage{"temp": json.RawMessage(`26.5`)}, now)
	if string(out["temp"]) != "26.5" {
		t.Fatalf("expected maxSilenceIntervalMs fallback to pass")
	}

	// 5. Local alarm bypass immediately emits raw value even inside deadband & minReportInterval.
	now = now.Add(100 * time.Millisecond)
	bypassed := eng.OnLocalAlarmBypass(ctx, "meter_01", "1.0.0", map[string]json.RawMessage{"temp": json.RawMessage(`26.6`)}, now)
	if string(bypassed["temp"]) != "26.6" || len(emitted) != 1 {
		t.Fatalf("expected immediate alarm bypass emit, bypassed=%v emitted=%d", bypassed, len(emitted))
	}
}

func TestWindowAggregateAvgMinMaxLast(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	var flushed []EmittedBatch
	eng := New(nil, Options{
		NowFn: func() time.Time { return now },
		OnEmit: func(_ context.Context, b EmittedBatch) {
			flushed = append(flushed, b)
		},
	})
	err := eng.ApplyPolicies([]canonical.FilterPolicy{{
		PolicyID:           "01944000-0000-7000-8000-000000000102",
		DefinitionVersion:  1,
		Name:               "电压均值",
		Enabled:            true,
		SubDeviceKey:       "*",
		PropertyKey:        "voltage",
		Mode:               "WINDOW_AGGREGATE",
		WindowSeconds:      intPtr(10),
		AggregateFunc:      strPtr("AVG"),
		BypassOnLocalAlarm: true,
	}})
	if err != nil {
		t.Fatalf("ApplyPolicies: %v", err)
	}

	// Feed 4 samples within 10s window: 220, 222, 224, 226 -> AVG = 223, 3 filtered out.
	for i, val := range []string{"220", "222", "224", "226"} {
		ts := now.Add(time.Duration(i*2) * time.Second)
		out := eng.Process(ctx, "meter_02", "1.0.0", map[string]json.RawMessage{"voltage": json.RawMessage(val)}, ts)
		if len(out) != 0 {
			t.Fatalf("expected window sample %d to buffer, got %v", i, out)
		}
	}

	// Advance clock past window and flush.
	now = now.Add(11 * time.Second)
	res := eng.FlushDue(ctx)
	if len(res) != 1 || string(res[0].Properties["voltage"]) != "223" {
		t.Fatalf("expected AVG=223, got %+v", res)
	}
	if eng.FilteredOutCount() != 3 || len(flushed) != 1 {
		t.Fatalf("expected 3 filtered out & 1 emitted, got filtered=%d emitted=%d", eng.FilteredOutCount(), len(flushed))
	}
}

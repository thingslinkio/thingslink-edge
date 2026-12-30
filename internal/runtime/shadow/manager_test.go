package shadow

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestShadowDeltaDispatchExpiryAndConvergence(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "edge.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	futureMs := now.Add(10 * time.Minute).UnixMilli()
	pastMs := now.Add(-1 * time.Minute).UnixMilli()

	if err := st.ReplaceShadowDesiredCache(ctx, "etag-s1", []sqlite.ShadowDesiredCacheRow{
		{
			SubDeviceKey:   "esp32-01",
			SubDeviceID:    "sd-1",
			DesiredVersion: 3,
			DesiredJSON:    `{"targetTemp":22.5,"mode":"COOL"}`,
			ExpiresAtMs:    &futureMs,
			UpdatedAtMs:    now.UnixMilli(),
		},
		{
			SubDeviceKey:   "esp32-expired",
			SubDeviceID:    "sd-2",
			DesiredVersion: 1,
			DesiredJSON:    `{"targetTemp":18}`,
			ExpiresAtMs:    &pastMs,
			UpdatedAtMs:    now.UnixMilli(),
		},
	}); err != nil {
		t.Fatalf("ReplaceShadowDesiredCache: %v", err)
	}

	var pushedTopicDev string
	var pushedPayload DownlinkPayload
	var convergedVersion int64

	mgr := New(st, Options{
		NowFn: func() time.Time { return now },
		DispatchLANFn: func(subDeviceKey string, payload []byte) error {
			pushedTopicDev = subDeviceKey
			return json.Unmarshal(payload, &pushedPayload)
		},
		OnConverged: func(_ string, ver int64) {
			convergedVersion = ver
		},
	})

	// 1. Expired shadow must be skipped.
	if delta, err := mgr.PendingDelta(ctx, "esp32-expired", now); err != nil || delta != nil {
		t.Fatalf("expected expired desired shadow to be skipped, got delta=%+v err=%v", delta, err)
	}

	// 2. Partial report leaves only unmatched key in delta.
	conv, _, err := mgr.OnReported(ctx, "esp32-01", map[string]json.RawMessage{
		"mode": json.RawMessage(`"COOL"`),
	}, now)
	if err != nil || conv {
		t.Fatalf("expected partial report not to converge yet: conv=%v err=%v", conv, err)
	}

	n, err := mgr.DispatchAllPending(ctx)
	if err != nil || n != 1 {
		t.Fatalf("DispatchAllPending expected 1, got %d err=%v", n, err)
	}
	if pushedTopicDev != "esp32-01" || pushedPayload.DesiredVersion != 3 || len(pushedPayload.Delta) != 1 || string(pushedPayload.Delta["targetTemp"]) != "22.5" {
		t.Fatalf("unexpected dispatched delta payload: dev=%s payload=%+v", pushedTopicDev, pushedPayload)
	}

	// 3. Matching report (numeric equivalence 22.50 == 22.5) marks locally converged!
	conv, ver, err := mgr.OnReported(ctx, "esp32-01", map[string]json.RawMessage{
		"targetTemp": json.RawMessage(`22.50`),
	}, now.Add(time.Second))
	if err != nil || !conv || ver != 3 || convergedVersion != 3 {
		t.Fatalf("expected shadow convergence on matching numeric report: conv=%v ver=%d hook=%d err=%v", conv, ver, convergedVersion, err)
	}

	// 4. Subsequent PendingDelta returns nil even if snapshot is re-synced with same version.
	if err := st.ReplaceShadowDesiredCache(ctx, "etag-s1", []sqlite.ShadowDesiredCacheRow{
		{
			SubDeviceKey:   "esp32-01",
			SubDeviceID:    "sd-1",
			DesiredVersion: 3,
			DesiredJSON:    `{"targetTemp":22.5,"mode":"COOL"}`,
			ExpiresAtMs:    &futureMs,
			UpdatedAtMs:    now.UnixMilli(),
		},
	}); err != nil {
		t.Fatalf("re-sync ReplaceShadowDesiredCache: %v", err)
	}
	if delta, err := mgr.PendingDelta(ctx, "esp32-01", now.Add(2*time.Second)); err != nil || delta != nil {
		t.Fatalf("expected locally converged version 3 to stay converged after re-sync, got %+v err=%v", delta, err)
	}
}

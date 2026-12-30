package syncfsm

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

type stubMQTT struct {
	failConnect atomic.Bool
	ready       atomic.Bool
	serverTime  int64
}

func (s *stubMQTT) ConnectOnce(_ context.Context) error {
	if s.failConnect.Load() {
		return errors.New("broker unreachable")
	}
	s.ready.Store(true)
	return nil
}

func (s *stubMQTT) Disconnect()   { s.ready.Store(false) }
func (s *stubMQTT) IsReady() bool { return s.ready.Load() }

func (s *stubMQTT) RequestTimeSync(_ context.Context) (envelope.TimeReplyPayload, time.Duration, error) {
	id, _ := envelope.NewRequestIDHex()
	return envelope.TimeReplyPayload{RequestID: id, ServerTimeMs: s.serverTime, ResolutionMs: 1}, 5 * time.Millisecond, nil
}

type stubHTTPS struct {
	manifest envelope.SyncManifest
}

func (s *stubHTTPS) FetchSyncManifest(_ context.Context) (envelope.SyncManifest, time.Duration, error) {
	return s.manifest, 5 * time.Millisecond, nil
}

func TestFSMLocalBootTransitionsAndConfigDedup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           filepath.Join(t.TempDir(), "fsm.db"),
		MaxBufferBytes: 1024 * 1024,
		MaxDLQEntries:  50,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	clock := envelope.NewClockGuard(func() time.Time { return now })
	mStub := &stubMQTT{serverTime: now.UnixMilli()}
	mStub.failConnect.Store(true) // Start offline!

	rulesDigest, err := canonical.LocalRulesDigest(1, nil)
	if err != nil {
		t.Fatalf("LocalRulesDigest: %v", err)
	}
	hStub := &stubHTTPS{
		manifest: envelope.SyncManifest{
			ServerTime:          envelope.FormatRFC3339UTC(now),
			ServerTimeMs:        now.UnixMilli(),
			EdgeProtocolVersion: 1,
			TopologyRevision:    "3",
			ModbusConfigVersion: 0,
			LocalRulesVersion:   1,
			LocalRulesDigest:    &rulesDigest,
		},
	}

	var mu sync.Mutex
	var transitions []State
	onlineCh := make(chan struct{}, 1)
	var cmdExecCount int

	fsm := New(st, mStub, hStub, clock, Config{
		EdgeVersion:       "0.1.0-test",
		OSArch:            "linux/amd64",
		HeartbeatInterval: 30 * time.Second,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
		JitterFactor:      0.15,
		NowFn:             func() time.Time { return now },
	}, Hooks{
		OnStateChange: func(_, to State) {
			mu.Lock()
			transitions = append(transitions, to)
			mu.Unlock()
			if to == StateSteadyOnline {
				select {
				case onlineCh <- struct{}{}:
				default:
				}
			}
		},
		OnCommand: func(_ context.Context, _ string, _ envelope.DownlinkCommandPayload) envelope.CommandReplyPayload {
			cmdExecCount++
			id, _ := envelope.NewUUIDv7At(now)
			return envelope.CommandReplyPayload{
				MessageID: id, OccurredAt: envelope.FormatRFC3339UTC(now), Status: envelope.CommandStatusSuccess,
			}
		},
	}, nil)

	// 1. Local-first boot MUST complete in < 200ms even while cloud is unreachable.
	bootSnap, err := fsm.BootLocal(ctx)
	if err != nil {
		t.Fatalf("BootLocal: %v", err)
	}
	if bootSnap.BootDuration >= 200*time.Millisecond {
		t.Fatalf("BootLocal took %v, expected < 200ms", bootSnap.BootDuration)
	}

	go fsm.Run(ctx)

	// Wait until FSM enters OFFLINE_AUTONOMY, then bring broker online.
	deadline := time.Now().Add(2 * time.Second)
	for fsm.State() != StateOfflineAutonomy && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fsm.State() != StateOfflineAutonomy {
		t.Fatalf("expected OFFLINE_AUTONOMY while broker down, got %s", fsm.State())
	}

	mStub.failConnect.Store(false)
	select {
	case <-onlineCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for STEADY_ONLINE (current=%s)", fsm.State())
	}

	if clock.Status() != envelope.ClockSkewOK {
		t.Fatalf("expected ClockSkewOK after TIME_SYNC, got %s", clock.Status())
	}
	diff := fsm.LastManifestDiff()
	if diff == nil || !diff.RulesOutOfSync || diff.ModbusOutOfSync {
		t.Fatalf("unexpected manifest diff: %+v", diff)
	}

	// 2. Apply valid EDGE_LOCAL_RULES down/config and verify APPLIED reply (no errorCode).
	payloadJSON, err := canonical.LocalRulesPayloadJSON(1, rulesDigest, nil)
	if err != nil {
		t.Fatalf("LocalRulesPayloadJSON: %v", err)
	}
	if err := fsm.HandleDownlinkConfig(ctx, []byte(payloadJSON)); err != nil {
		t.Fatalf("HandleDownlinkConfig: %v", err)
	}
	snap, err := st.GetConfigSnapshot(ctx, canonical.LocalRulesConfigType)
	if err != nil || snap == nil || snap.Version != 1 || snap.Digest != rulesDigest {
		t.Fatalf("config snapshot not persisted: %+v %v", snap, err)
	}

	// 2b. Legacy MODBUS_POINT_MAPPING (no digest) MUST enqueue REJECTED with configType="MODBUS_POINT_MAPPING" and omitted digest.
	legacyPush := []byte(`{"configType":"MODBUS_POINT_MAPPING","version":2,"points":[]}`)
	if err := fsm.HandleDownlinkConfig(ctx, legacyPush); err != nil {
		t.Fatalf("HandleDownlinkConfig legacy: %v", err)
	}
	ctrlMsgs, err := st.ClaimReadyControl(ctx, 10, time.Now().UTC().Add(time.Minute).UnixMilli())
	if err != nil {
		t.Fatalf("ClaimReadyControl: %v", err)
	}
	var legacyReplyFound bool
	for _, cm := range ctrlMsgs {
		if cm.TopicSuffix != envelope.TopicUpConfigReply {
			continue
		}
		var rep map[string]any
		if err := json.Unmarshal(cm.PayloadBytes, &rep); err != nil {
			t.Fatalf("unmarshal config reply: %v", err)
		}
		if rep["configType"] == "MODBUS_POINT_MAPPING" {
			legacyReplyFound = true
			if rep["status"] != envelope.ConfigStatusRejected || rep["errorCode"] != "UNSUPPORTED_CONFIG_TYPE" {
				t.Fatalf("unexpected legacy config reply: %v", rep)
			}
			if _, hasDigest := rep["digest"]; hasDigest {
				t.Fatalf("legacy config reply must omit digest, got %s", string(cm.PayloadBytes))
			}
		}
	}
	if !legacyReplyFound {
		t.Fatal("expected MODBUS_POINT_MAPPING REJECTED reply in queue_control_uplink")
	}

	// 3. Duplicate command MUST only execute once due to downlink_dedup_ledger.
	cmd := envelope.DownlinkCommandPayload{
		TargetDeviceKey: "relay-1", CommandKey: "open", Input: json.RawMessage(`{}`), Attempt: 1,
	}
	if err := fsm.HandleDownlinkCommand(ctx, "cmd-dup-1", cmd); err != nil {
		t.Fatalf("first command: %v", err)
	}
	if err := fsm.HandleDownlinkCommand(ctx, "cmd-dup-1", cmd); err != nil {
		t.Fatalf("duplicate command: %v", err)
	}
	if cmdExecCount != 1 {
		t.Fatalf("expected duplicate command to execute once, got %d", cmdExecCount)
	}

	mu.Lock()
	seen := append([]State(nil), transitions...)
	mu.Unlock()
	required := []State{StateConnecting, StateOfflineAutonomy, StateTimeSync, StateManifestDiff, StateSteadyOnline}
	for _, want := range required {
		found := false
		for _, s := range seen {
			if s == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing expected FSM state %s in transitions %v", want, seen)
		}
	}
}

type stubV3SnapshotHTTPS struct {
	mu               sync.Mutex
	manifest         envelope.SyncManifest
	failTopologyOnce bool
	topoCalls        int
}

func (s *stubV3SnapshotHTTPS) FetchSyncManifest(_ context.Context) (envelope.SyncManifest, time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manifest, 5 * time.Millisecond, nil
}

func (s *stubV3SnapshotHTTPS) FetchTopologySnapshot(_ context.Context, _ string) (*envelope.TopologySnapshot, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.topoCalls++
	if s.failTopologyOnce {
		s.failTopologyOnce = false
		return nil, "", false, errors.New("simulated topology snapshot 503")
	}
	return &envelope.TopologySnapshot{
		GatewayID:        "gw-v3",
		TopologyRevision: s.manifest.TopologyRevision,
		SubDevices: []envelope.TopologySubDeviceItem{{
			SubDeviceID:  "sd-1",
			SubDeviceKey: "esp32-01",
			DeviceTypeID: "dt-1",
			ModelVersion: "1.0.0",
			Enabled:      true,
		}},
	}, `"sha256:topo-7"`, false, nil
}

func (s *stubV3SnapshotHTTPS) FetchThingModelsSnapshot(_ context.Context, _ string) (*envelope.ThingModelsSnapshot, string, bool, error) {
	return &envelope.ThingModelsSnapshot{GatewayID: "gw-v3"}, `"sha256:tm-1"`, false, nil
}

func (s *stubV3SnapshotHTTPS) FetchShadowsSnapshot(_ context.Context, _ string) (*envelope.GatewayShadowsSnapshot, string, bool, error) {
	return &envelope.GatewayShadowsSnapshot{GatewayID: "gw-v3"}, `"sha256:sh-1"`, false, nil
}

func TestFSMTopologySnapshotFailureDoesNotAdvanceRevisionAndRetriesOnReconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           filepath.Join(t.TempDir(), "fsm-v3.db"),
		MaxBufferBytes: 1024 * 1024,
		MaxDLQEntries:  50,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	// Seed previous revision "5" in SQLite so we verify failure preserves "5" instead of advancing to "7".
	if err := st.SetKV(ctx, sqlite.KVKeyTopologyRevision, "5"); err != nil {
		t.Fatalf("seed KVKeyTopologyRevision: %v", err)
	}

	now := time.Now().UTC()
	clock := envelope.NewClockGuard(func() time.Time { return now })
	mStub := &stubMQTT{serverTime: now.UnixMilli()}
	hStub := &stubV3SnapshotHTTPS{
		failTopologyOnce: true,
		manifest: envelope.SyncManifest{
			ServerTime:               envelope.FormatRFC3339UTC(now),
			ServerTimeMs:             now.UnixMilli(),
			EdgeProtocolVersion:      3,
			TopologyRevision:         "7",
			LocalCredentialsRevision: "7",
			ThingModelsRevision:      "1",
			DesiredShadowRevision:    "1",
		},
	}

	onlineCh := make(chan struct{}, 4)
	var topoUpdated atomic.Int32
	fsm := New(st, mStub, hStub, clock, Config{
		EdgeVersion:       "0.4.0-dev",
		OSArch:            "linux/amd64",
		HeartbeatInterval: 30 * time.Second,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
		JitterFactor:      0.1,
		NowFn:             func() time.Time { return now },
	}, Hooks{
		OnStateChange: func(_, to State) {
			if to == StateSteadyOnline {
				select {
				case onlineCh <- struct{}{}:
				default:
				}
			}
		},
		OnTopologyUpdated: func(_ context.Context, _ envelope.TopologySnapshot) {
			topoUpdated.Add(1)
		},
	}, nil)

	if _, err := fsm.BootLocal(ctx); err != nil {
		t.Fatalf("BootLocal: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fsm.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Cycle 1: FetchTopologySnapshot fails -> MUST preserve old revision "5" (not "7")!
	select {
	case <-onlineCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for initial STEADY_ONLINE")
	}
	rev1, ok1, err := st.GetKV(ctx, sqlite.KVKeyTopologyRevision)
	if err != nil || !ok1 || rev1 != "5" {
		t.Fatalf("topology_revision MUST remain \"5\" after failed FetchTopologySnapshot, got %q (ok=%v err=%v)", rev1, ok1, err)
	}
	if topoUpdated.Load() != 0 {
		t.Fatalf("expected 0 OnTopologyUpdated calls on failure, got %d", topoUpdated.Load())
	}

	// Cycle 2: Reconnect triggers automatic retry -> succeeds and advances revision to "7"!
	fsm.NotifyDisconnect(errors.New("simulated disconnect"))
	select {
	case <-onlineCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for second STEADY_ONLINE after reconnect")
	}
	rev2, ok2, err := st.GetKV(ctx, sqlite.KVKeyTopologyRevision)
	if err != nil || !ok2 || rev2 != "7" {
		t.Fatalf("topology_revision should advance to \"7\" after retry succeeds, got %q (ok=%v err=%v)", rev2, ok2, err)
	}
	if topoUpdated.Load() != 1 {
		t.Fatalf("expected 1 OnTopologyUpdated call after retry, got %d", topoUpdated.Load())
	}
	hStub.mu.Lock()
	calls := hStub.topoCalls
	hStub.mu.Unlock()
	if calls != 2 {
		t.Fatalf("expected exactly 2 FetchTopologySnapshot calls (fail + retry), got %d", calls)
	}
}

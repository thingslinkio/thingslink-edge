package syncfsm

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/cloud/mqtt"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// State represents the authoritative cloud-edge synchronization FSM state (ARCHITECTURE §5.2).
type State string

const (
	StateBootLocal       State = "BOOT_LOCAL"
	StateConnecting      State = "CONNECTING"
	StateTimeSync        State = "TIME_SYNC"
	StateManifestDiff    State = "MANIFEST_DIFF"
	StateSteadyOnline    State = "STEADY_ONLINE"
	StateOfflineAutonomy State = "OFFLINE_AUTONOMY"
)

// MQTTTransport abstracts the encrypted MQTT session lifecycle for FSM orchestration.
type MQTTTransport interface {
	ConnectOnce(ctx context.Context) error
	Disconnect()
	IsReady() bool
	RequestTimeSync(ctx context.Context) (envelope.TimeReplyPayload, time.Duration, error)
}

// ManifestFetcher abstracts HTTPS GET /device-access/v1/edge/sync-manifest.
type ManifestFetcher interface {
	FetchSyncManifest(ctx context.Context) (envelope.SyncManifest, time.Duration, error)
}

// SnapshotFetcher is an optional extension of ManifestFetcher for Wave L2-C read-only ETag/304 snapshots.
type SnapshotFetcher interface {
	FetchTopologySnapshot(ctx context.Context, ifNoneMatch string) (*envelope.TopologySnapshot, string, bool, error)
	FetchThingModelsSnapshot(ctx context.Context, ifNoneMatch string) (*envelope.ThingModelsSnapshot, string, bool, error)
	FetchShadowsSnapshot(ctx context.Context, ifNoneMatch string) (*envelope.GatewayShadowsSnapshot, string, bool, error)
}

// LocalBootSnapshot contains configs loaded locally from SQLite during local-first boot.
type LocalBootSnapshot struct {
	Modbus       *sqlite.ConfigSnapshot
	LocalRules   *sqlite.ConfigSnapshot
	Connectors   *sqlite.ConfigSnapshot
	FilterPolicy *sqlite.ConfigSnapshot
	BootDuration time.Duration
}

// ManifestDiffResult reports drift detected between cloud sync-manifest and local SQLite snapshots.
type ManifestDiffResult struct {
	Manifest                envelope.SyncManifest
	ModbusOutOfSync         bool
	RulesOutOfSync          bool
	ConnectorsOutOfSync     bool
	FilterPolicyOutOfSync   bool
	TopologyChanged         bool
	LocalCredentialsChanged bool
	ThingModelsChanged      bool
	DesiredShadowChanged    bool
}

// Config configures FSM timings and metadata included in up/edge/status heartbeats.
type Config struct {
	EdgeVersion       string
	OSArch            string
	HeartbeatInterval time.Duration
	CommandDedupTTL   time.Duration
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	JitterFactor      float64
	TimeSyncTimeout   time.Duration
	ManifestTimeout   time.Duration
	NowFn             func() time.Time
}

// Hooks receives lifecycle and observability events from the SyncFSM.
type Hooks struct {
	OnStateChange        func(from, to State)
	OnReconnect          func()
	OnManifestDiff       func(diff ManifestDiffResult)
	OnConfigApplied      func(configType string, version int64, digest string)
	OnTopologyUpdated    func(ctx context.Context, snap envelope.TopologySnapshot)
	OnThingModelsUpdated func(ctx context.Context, snap envelope.ThingModelsSnapshot)
	OnShadowsUpdated     func(ctx context.Context, snap envelope.GatewayShadowsSnapshot)
	OnOffline            func(ctx context.Context)
	OnCommand            func(ctx context.Context, commandID string, cmd envelope.DownlinkCommandPayload) envelope.CommandReplyPayload
	OnPropertySet        func(ctx context.Context, pset envelope.DownlinkPropertySetPayload) envelope.PropertySetReplyPayload
	BusErrorCount        func() uint64
	ActiveConnectorCount func() int
}

// FSM orchestrates local-first boot, MQTTS/WSS connection, clock sync, HTTPS sync-manifest diff,
// steady online heartbeats, and offline autonomy fallback.
type FSM struct {
	store     *sqlite.Store
	mqtt      MQTTTransport
	https     ManifestFetcher
	clock     *envelope.ClockGuard
	cfg       Config
	hooks     Hooks
	logger    *slog.Logger
	backoff   *mqtt.Backoff
	nowFn     func() time.Time
	startedAt time.Time

	stateMu    sync.RWMutex
	state      State
	lastDiff   *ManifestDiffResult
	localReady atomic.Bool

	disconnectCh chan struct{}
}

// New creates a SyncFSM initially in BOOT_LOCAL.
func New(store *sqlite.Store, mqttClient MQTTTransport, httpsClient ManifestFetcher, clock *envelope.ClockGuard, cfg Config, hooks Hooks, logger *slog.Logger) *FSM {
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 60 * time.Second
	}
	if cfg.CommandDedupTTL <= 0 {
		cfg.CommandDedupTTL = 168 * time.Hour
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = time.Second
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = 32 * time.Second
	}
	if cfg.TimeSyncTimeout <= 0 {
		cfg.TimeSyncTimeout = 10 * time.Second
	}
	if cfg.ManifestTimeout <= 0 {
		cfg.ManifestTimeout = 15 * time.Second
	}
	if cfg.EdgeVersion == "" {
		cfg.EdgeVersion = "0.2.0-dev"
	}
	if cfg.OSArch == "" {
		cfg.OSArch = "unknown/unknown"
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &FSM{
		store:        store,
		mqtt:         mqttClient,
		https:        httpsClient,
		clock:        clock,
		cfg:          cfg,
		hooks:        hooks,
		logger:       logger,
		backoff:      mqtt.NewBackoff(cfg.InitialBackoff, cfg.MaxBackoff, cfg.JitterFactor),
		nowFn:        nowFn,
		startedAt:    nowFn().UTC(),
		state:        StateBootLocal,
		disconnectCh: make(chan struct{}, 1),
	}
}

// State returns the current FSM state.
func (f *FSM) State() State {
	f.stateMu.RLock()
	defer f.stateMu.RUnlock()
	return f.state
}

// IsLocalReady returns true once local-first boot from SQLite has completed.
func (f *FSM) IsLocalReady() bool {
	return f.localReady.Load()
}

// IsOnline returns true only in STEADY_ONLINE.
func (f *FSM) IsOnline() bool {
	return f.State() == StateSteadyOnline
}

// LastManifestDiff returns a copy of the most recent sync-manifest diff result if any.
func (f *FSM) LastManifestDiff() *ManifestDiffResult {
	f.stateMu.RLock()
	defer f.stateMu.RUnlock()
	if f.lastDiff == nil {
		return nil
	}
	cp := *f.lastDiff
	return &cp
}

// NotifyDisconnect signals the FSM that the MQTT session dropped.
func (f *FSM) NotifyDisconnect(_ error) {
	select {
	case f.disconnectCh <- struct{}{}:
	default:
	}
}

// BootLocal performs non-blocking local-first startup solely from SQLite WAL (< 200ms).
func (f *FSM) BootLocal(ctx context.Context) (LocalBootSnapshot, error) {
	start := time.Now()
	modbusSnap, err := f.store.GetConfigSnapshot(ctx, canonical.ModbusConfigType)
	if err != nil {
		return LocalBootSnapshot{}, fmt.Errorf("boot load modbus config: %w", err)
	}
	rulesSnap, err := f.store.GetConfigSnapshot(ctx, canonical.LocalRulesConfigType)
	if err != nil {
		return LocalBootSnapshot{}, fmt.Errorf("boot load local rules config: %w", err)
	}
	connectorsSnap, err := f.store.GetConfigSnapshot(ctx, canonical.ConnectorsConfigType)
	if err != nil {
		return LocalBootSnapshot{}, fmt.Errorf("boot load connectors config: %w", err)
	}
	filterSnap, err := f.store.GetConfigSnapshot(ctx, canonical.FilterPolicyConfigType)
	if err != nil {
		return LocalBootSnapshot{}, fmt.Errorf("boot load filter policy config: %w", err)
	}
	elapsed := time.Since(start)
	f.localReady.Store(true)
	f.logger.Info("local-first boot completed from sqlite",
		"durationMs", elapsed.Milliseconds(),
		"modbusConfigLoaded", modbusSnap != nil,
		"localRulesLoaded", rulesSnap != nil,
		"connectorsLoaded", connectorsSnap != nil,
		"filterPolicyLoaded", filterSnap != nil,
	)
	return LocalBootSnapshot{
		Modbus:       modbusSnap,
		LocalRules:   rulesSnap,
		Connectors:   connectorsSnap,
		FilterPolicy: filterSnap,
		BootDuration: elapsed,
	}, nil
}

// Run drives the cloud synchronization state machine until ctx is canceled.
func (f *FSM) Run(ctx context.Context) {
	if !f.localReady.Load() {
		if _, err := f.BootLocal(ctx); err != nil {
			f.logger.Error("local boot failed", "error", err)
			return
		}
	}

	for {
		if ctx.Err() != nil {
			f.mqtt.Disconnect()
			return
		}

		// 1. BOOT_LOCAL / OFFLINE_AUTONOMY -> CONNECTING
		f.transition(StateConnecting)
		// Drain any stale disconnect signal before fresh connect attempt.
		drainSignal(f.disconnectCh)

		if err := f.mqtt.ConnectOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			f.logger.Warn("northbound mqtt connect/suback failed; remaining in offline autonomy", "error", err)
			f.enterOfflineAndBackoff(ctx)
			continue
		}

		// 2. CONNECTING -> TIME_SYNC
		f.transition(StateTimeSync)
		tsCtx, tsCancel := context.WithTimeout(ctx, f.cfg.TimeSyncTimeout)
		reply, tsRTT, err := f.mqtt.RequestTimeSync(tsCtx)
		tsCancel()
		if err != nil {
			if ctx.Err() != nil {
				f.mqtt.Disconnect()
				return
			}
			f.logger.Warn("northbound time sync failed", "error", err)
			f.mqtt.Disconnect()
			f.enterOfflineAndBackoff(ctx)
			continue
		}
		skewStatus := f.clock.ObserveServerTime(reply.ServerTimeMs, tsRTT)
		_ = f.store.SetKV(ctx, sqlite.KVKeyClockSkewStatus, string(skewStatus))

		// 3. TIME_SYNC -> MANIFEST_DIFF
		f.transition(StateManifestDiff)
		mfCtx, mfCancel := context.WithTimeout(ctx, f.cfg.ManifestTimeout)
		manifest, mfRTT, err := f.https.FetchSyncManifest(mfCtx)
		mfCancel()
		if err != nil {
			if ctx.Err() != nil {
				f.mqtt.Disconnect()
				return
			}
			f.logger.Warn("https sync-manifest fetch failed", "error", err)
			f.mqtt.Disconnect()
			f.enterOfflineAndBackoff(ctx)
			continue
		}
		skewStatus = f.clock.ObserveServerTime(manifest.ServerTimeMs, mfRTT)
		_ = f.store.SetKV(ctx, sqlite.KVKeyClockSkewStatus, string(skewStatus))
		_ = f.store.SetKV(ctx, sqlite.KVKeyLastSyncAtMs, fmt.Sprintf("%d", f.nowFn().UTC().UnixMilli()))

		diff, err := f.computeManifestDiff(ctx, manifest)
		if err != nil {
			f.logger.Warn("compute manifest diff failed", "error", err)
		} else {
			f.stateMu.Lock()
			f.lastDiff = &diff
			f.stateMu.Unlock()
			if f.hooks.OnManifestDiff != nil {
				f.hooks.OnManifestDiff(diff)
			}
			f.syncSnapshotsIfNeeded(ctx, diff)
		}
		if manifest.EdgeProtocolVersion < 3 {
			_ = f.store.SetKV(ctx, sqlite.KVKeyTopologyRevision, manifest.TopologyRevision)
		} else if _, hasSnapshots := f.https.(SnapshotFetcher); !hasSnapshots {
			_ = f.store.SetKV(ctx, sqlite.KVKeyTopologyRevision, manifest.TopologyRevision)
		}

		// 4. MANIFEST_DIFF -> STEADY_ONLINE
		f.backoff.Reset()
		f.transition(StateSteadyOnline)
		_ = f.EnqueueHeartbeat(ctx)

		// Stay in STEADY_ONLINE until disconnect or shutdown.
		hbTicker := time.NewTicker(f.cfg.HeartbeatInterval)
		stayOnline := true
		for stayOnline {
			select {
			case <-ctx.Done():
				hbTicker.Stop()
				f.mqtt.Disconnect()
				return
			case <-f.disconnectCh:
				hbTicker.Stop()
				stayOnline = false
			case <-hbTicker.C:
				if !f.mqtt.IsReady() {
					hbTicker.Stop()
					stayOnline = false
					break
				}
				_ = f.EnqueueHeartbeat(ctx)
			}
		}

		// 5. STEADY_ONLINE -> OFFLINE_AUTONOMY
		f.mqtt.Disconnect()
		if f.hooks.OnOffline != nil {
			f.hooks.OnOffline(ctx)
		}
		f.enterOfflineAndBackoff(ctx)
	}
}

// EnqueueHeartbeat builds a validated up/edge/status frame and enqueues it onto P0 queue_control_uplink.
func (f *FSM) EnqueueHeartbeat(ctx context.Context) error {
	stats, err := f.store.Stats(ctx)
	if err != nil {
		return err
	}
	now := f.nowFn().UTC()
	msgID, err := envelope.NewUUIDv7At(now)
	if err != nil {
		return err
	}
	uptime := uint64(0)
	if d := now.Sub(f.startedAt); d > 0 {
		uptime = uint64(d.Seconds())
	}
	var oldestStr *string
	if stats.OldestPendingAtMs != nil {
		formatted := envelope.FormatRFC3339UTC(time.UnixMilli(*stats.OldestPendingAtMs).UTC())
		oldestStr = &formatted
	}
	var busErrors uint64
	if f.hooks.BusErrorCount != nil {
		busErrors = f.hooks.BusErrorCount()
	}
	var activeConnectors int
	if f.hooks.ActiveConnectorCount != nil {
		activeConnectors = f.hooks.ActiveConnectorCount()
	}

	payload := envelope.EdgeStatusPayload{
		MessageID:                  msgID,
		OccurredAt:                 envelope.FormatRFC3339UTC(now),
		EdgeVersion:                f.cfg.EdgeVersion,
		OSArch:                     f.cfg.OSArch,
		UptimeSeconds:              uptime,
		AppliedModbusVersion:       stats.AppliedModbusVersion,
		AppliedModbusDigest:        stats.AppliedModbusDigest,
		AppliedRulesVersion:        stats.AppliedRulesVersion,
		AppliedRulesDigest:         stats.AppliedRulesDigest,
		AppliedConnectorsVersion:   stats.AppliedConnectorsVersion,
		AppliedConnectorsDigest:    stats.AppliedConnectorsDigest,
		AppliedFilterPolicyVersion: stats.AppliedFilterPolicyVersion,
		AppliedFilterPolicyDigest:  stats.AppliedFilterPolicyDigest,
		ActiveConnectorCount:       activeConnectors,
		FilteredOutCount:           stats.FilteredOutCount,
		BufferPendingCount:         stats.TelemetryPendingCount,
		BufferPendingBytes:         stats.TelemetryPendingBytes,
		BufferCapacityBytes:        uint64(f.store.MaxBufferBytes()),
		OldestPendingAt:            oldestStr,
		DroppedTelemetryCount:      stats.DroppedTelemetryCount,
		ClockSkewStatus:            f.clock.Status(),
		BusErrorCount:              busErrors,
	}
	raw, err := payload.Encode()
	if err != nil {
		return err
	}
	_, err = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID:    msgID,
		TopicSuffix:  envelope.TopicUpEdgeStatus,
		PayloadBytes: raw,
		CreatedAtMs:  now.UnixMilli(),
	})
	return err
}

// HandleDownlinkConfig validates an incoming down/config snapshot against frozen canonical digests,
// atomically persists it into edge_config_snapshot, and enqueues up/config/reply onto P0 queue_control_uplink.
func (f *FSM) HandleDownlinkConfig(ctx context.Context, rawPayload []byte) error {
	now := f.nowFn().UTC()
	peek, err := envelope.PeekDownlinkConfigHeader(rawPayload)
	if err != nil {
		return f.enqueueConfigRejected(ctx, now, "UNKNOWN", 1, "", nil, "CONFIG_SCHEMA_INVALID", err.Error())
	}

	if peek.ConfigType != canonical.ModbusConfigType &&
		peek.ConfigType != canonical.LocalRulesConfigType &&
		peek.ConfigType != canonical.ConnectorsConfigType &&
		peek.ConfigType != canonical.FilterPolicyConfigType {
		return f.enqueueConfigRejected(ctx, now, peek.ConfigType, peek.Version, "", nil, "UNSUPPORTED_CONFIG_TYPE", peek.ConfigType)
	}

	existing, err := f.store.GetConfigSnapshot(ctx, peek.ConfigType)
	if err != nil {
		return err
	}

	header, err := envelope.DecodeDownlinkConfigHeader(rawPayload)
	if err != nil {
		return f.enqueueConfigRejected(ctx, now, peek.ConfigType, peek.Version, "", existing, "CONFIG_SCHEMA_INVALID", err.Error())
	}

	// Validate canonical payload and sha256 digest by configType.
	switch header.ConfigType {
	case canonical.ModbusConfigType:
		var body struct {
			Version int64                  `json:"version"`
			Digest  string                 `json:"digest"`
			Tasks   []canonical.ModbusTask `json:"tasks"`
		}
		if err := json.Unmarshal(rawPayload, &body); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_SCHEMA_INVALID", err.Error())
		}
		if err := canonical.RequireValidModbus(body.Version, body.Digest, body.Tasks); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_DIGEST_MISMATCH", err.Error())
		}

	case canonical.LocalRulesConfigType:
		var body struct {
			SchemaVersion int                   `json:"schemaVersion"`
			Version       int64                 `json:"version"`
			Digest        string                `json:"digest"`
			Rules         []canonical.LocalRule `json:"rules"`
		}
		if err := json.Unmarshal(rawPayload, &body); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_SCHEMA_INVALID", err.Error())
		}
		if body.SchemaVersion != canonical.LocalRulesSchemaVersion {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "UNSUPPORTED_SCHEMA_VERSION", fmt.Sprintf("schemaVersion=%d", body.SchemaVersion))
		}
		if err := canonical.RequireValidLocalRules(body.Version, body.Digest, body.Rules); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_DIGEST_MISMATCH", err.Error())
		}

	case canonical.ConnectorsConfigType:
		var body struct {
			SchemaVersion int                   `json:"schemaVersion"`
			Version       int64                 `json:"version"`
			Digest        string                `json:"digest"`
			Connectors    []canonical.Connector `json:"connectors"`
		}
		if err := json.Unmarshal(rawPayload, &body); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_SCHEMA_INVALID", err.Error())
		}
		if body.SchemaVersion != canonical.ConnectorsSchemaVersion {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "UNSUPPORTED_SCHEMA_VERSION", fmt.Sprintf("schemaVersion=%d", body.SchemaVersion))
		}
		if err := canonical.RequireValidConnectors(body.Version, body.Digest, body.Connectors); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_DIGEST_MISMATCH", err.Error())
		}

	case canonical.FilterPolicyConfigType:
		var body struct {
			SchemaVersion int                      `json:"schemaVersion"`
			Version       int64                    `json:"version"`
			Digest        string                   `json:"digest"`
			Policies      []canonical.FilterPolicy `json:"policies"`
		}
		if err := json.Unmarshal(rawPayload, &body); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_SCHEMA_INVALID", err.Error())
		}
		if body.SchemaVersion != canonical.FilterPolicySchemaVersion {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "UNSUPPORTED_SCHEMA_VERSION", fmt.Sprintf("schemaVersion=%d", body.SchemaVersion))
		}
		if err := canonical.RequireValidFilterPolicies(body.Version, body.Digest, body.Policies); err != nil {
			return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_DIGEST_MISMATCH", err.Error())
		}

	default:
		return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "UNSUPPORTED_CONFIG_TYPE", header.ConfigType)
	}

	// Reject stale version downgrade; allow idempotent reapply of exact same version+digest.
	if existing != nil && header.Version < existing.Version {
		return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "STALE_CONFIG_VERSION", "received version older than applied version")
	}
	if existing != nil && header.Version == existing.Version && header.Digest != existing.Digest {
		return f.enqueueConfigRejected(ctx, now, header.ConfigType, header.Version, header.Digest, existing, "CONFIG_DIGEST_CONFLICT", "same version with different digest")
	}

	if err := f.store.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType:  header.ConfigType,
		Version:     header.Version,
		Digest:      header.Digest,
		PayloadJSON: append([]byte(nil), rawPayload...),
		AppliedAtMs: now.UnixMilli(),
	}); err != nil {
		return err
	}

	if f.hooks.OnConfigApplied != nil {
		f.hooks.OnConfigApplied(header.ConfigType, header.Version, header.Digest)
	}

	msgID, err := envelope.NewUUIDv7At(now)
	if err != nil {
		return err
	}
	appliedDigest := header.Digest
	reply := envelope.ConfigReplyPayload{
		MessageID:      msgID,
		ConfigType:     header.ConfigType,
		Version:        header.Version,
		Status:         envelope.ConfigStatusApplied,
		OccurredAt:     envelope.FormatRFC3339UTC(now),
		Digest:         header.Digest,
		AppliedVersion: header.Version,
		AppliedDigest:  &appliedDigest,
	}
	encoded, err := reply.Encode()
	if err != nil {
		return err
	}
	_, err = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID:    msgID,
		TopicSuffix:  envelope.TopicUpConfigReply,
		PayloadBytes: encoded,
		CreatedAtMs:  now.UnixMilli(),
	})
	return err
}

func (f *FSM) enqueueConfigRejected(ctx context.Context, now time.Time, configType string, version int64, digest string, existing *sqlite.ConfigSnapshot, code, msg string) error {
	msgID, err := envelope.NewUUIDv7At(now)
	if err != nil {
		return err
	}
	var appliedVer int64
	var appliedDigest *string
	if existing != nil {
		appliedVer = existing.Version
		d := existing.Digest
		appliedDigest = &d
	}
	reply := envelope.ConfigReplyPayload{
		MessageID:      msgID,
		ConfigType:     configType,
		Version:        version,
		Status:         envelope.ConfigStatusRejected,
		OccurredAt:     envelope.FormatRFC3339UTC(now),
		Digest:         digest,
		AppliedVersion: appliedVer,
		AppliedDigest:  appliedDigest,
		ErrorCode:      code,
		Message:        msg,
	}
	encoded, err := reply.Encode()
	if err != nil {
		return err
	}
	_, err = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID:    msgID,
		TopicSuffix:  envelope.TopicUpConfigReply,
		PayloadBytes: encoded,
		CreatedAtMs:  now.UnixMilli(),
	})
	return err
}

// HandleDownlinkCommand enforces persistent SQLite deduplication ('cmd:<commandId>') before invoking OnCommand.
func (f *FSM) HandleDownlinkCommand(ctx context.Context, commandID string, cmd envelope.DownlinkCommandPayload) error {
	now := f.nowFn().UTC()
	dedupKey := "cmd:" + commandID
	dup, existing, err := f.store.RecordDownlinkIfNew(ctx, dedupKey, cmd.TargetDeviceKey, now.UnixMilli(), f.cfg.CommandDedupTTL.Milliseconds())
	if err != nil {
		return err
	}
	replyTopic := envelope.BuildCommandReplySuffix(commandID)
	if dup {
		if existing != nil && len(existing.ReplyPayload) > 0 {
			msgID, _ := envelope.NewUUIDv7At(now)
			_, _ = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
				MessageID:    msgID,
				TopicSuffix:  replyTopic,
				PayloadBytes: existing.ReplyPayload,
				CreatedAtMs:  now.UnixMilli(),
			})
		}
		return nil
	}

	var reply envelope.CommandReplyPayload
	if f.hooks.OnCommand != nil {
		reply = f.hooks.OnCommand(ctx, commandID, cmd)
	} else {
		msgID, _ := envelope.NewUUIDv7At(now)
		reply = envelope.CommandReplyPayload{
			MessageID:  msgID,
			OccurredAt: envelope.FormatRFC3339UTC(now),
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  "DRIVER_NOT_CONFIGURED",
			Message:    "no southbound driver registered for command execution",
		}
	}
	encoded, err := reply.Encode()
	if err != nil {
		return err
	}
	status := sqlite.DedupStatusSuccess
	if reply.Status == envelope.CommandStatusFailed {
		status = sqlite.DedupStatusFailed
	}
	if err := f.store.UpdateDownlinkResult(ctx, dedupKey, status, encoded); err != nil {
		return err
	}
	_, err = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID:    reply.MessageID,
		TopicSuffix:  replyTopic,
		PayloadBytes: encoded,
		CreatedAtMs:  now.UnixMilli(),
	})
	return err
}

// HandleDownlinkPropertySet enforces persistent SQLite deduplication ('pset:<requestId>') before invoking OnPropertySet.
func (f *FSM) HandleDownlinkPropertySet(ctx context.Context, pset envelope.DownlinkPropertySetPayload) error {
	now := f.nowFn().UTC()
	dedupKey := "pset:" + pset.RequestID
	dup, existing, err := f.store.RecordDownlinkIfNew(ctx, dedupKey, pset.TargetDeviceKey, now.UnixMilli(), f.cfg.CommandDedupTTL.Milliseconds())
	if err != nil {
		return err
	}
	if dup {
		if existing != nil && len(existing.ReplyPayload) > 0 {
			msgID, _ := envelope.NewUUIDv7At(now)
			_, _ = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
				MessageID:    msgID,
				TopicSuffix:  envelope.TopicUpPropertySetReply,
				PayloadBytes: existing.ReplyPayload,
				CreatedAtMs:  now.UnixMilli(),
			})
		}
		return nil
	}

	var reply envelope.PropertySetReplyPayload
	if f.hooks.OnPropertySet != nil {
		reply = f.hooks.OnPropertySet(ctx, pset)
	} else {
		msgID, _ := envelope.NewUUIDv7At(now)
		reply = envelope.PropertySetReplyPayload{
			MessageID:  msgID,
			RequestID:  pset.RequestID,
			OccurredAt: envelope.FormatRFC3339UTC(now),
			Status:     envelope.CommandStatusFailed,
			ErrorCode:  "DRIVER_NOT_CONFIGURED",
			Message:    "no southbound driver registered for property set",
		}
	}
	encoded, err := reply.Encode()
	if err != nil {
		return err
	}
	status := sqlite.DedupStatusSuccess
	if reply.Status == envelope.CommandStatusFailed {
		status = sqlite.DedupStatusFailed
	}
	if err := f.store.UpdateDownlinkResult(ctx, dedupKey, status, encoded); err != nil {
		return err
	}
	_, err = f.store.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID:    reply.MessageID,
		TopicSuffix:  envelope.TopicUpPropertySetReply,
		PayloadBytes: encoded,
		CreatedAtMs:  now.UnixMilli(),
	})
	return err
}

func (f *FSM) computeManifestDiff(ctx context.Context, manifest envelope.SyncManifest) (ManifestDiffResult, error) {
	modbusSnap, err := f.store.GetConfigSnapshot(ctx, canonical.ModbusConfigType)
	if err != nil {
		return ManifestDiffResult{}, err
	}
	rulesSnap, err := f.store.GetConfigSnapshot(ctx, canonical.LocalRulesConfigType)
	if err != nil {
		return ManifestDiffResult{}, err
	}
	connSnap, err := f.store.GetConfigSnapshot(ctx, canonical.ConnectorsConfigType)
	if err != nil {
		return ManifestDiffResult{}, err
	}
	filterSnap, err := f.store.GetConfigSnapshot(ctx, canonical.FilterPolicyConfigType)
	if err != nil {
		return ManifestDiffResult{}, err
	}
	prevTopoRev, _, _ := f.store.GetKV(ctx, sqlite.KVKeyTopologyRevision)
	prevCredRev, _, _ := f.store.GetKV(ctx, sqlite.KVKeyLocalCredentialsRevision)
	prevModelsRev, _, _ := f.store.GetKV(ctx, sqlite.KVKeyThingModelsRevision)
	prevShadowRev, _, _ := f.store.GetKV(ctx, sqlite.KVKeyDesiredShadowRevision)

	diff := ManifestDiffResult{
		Manifest:                manifest,
		ModbusOutOfSync:         isConfigOutOfSync(modbusSnap, manifest.ModbusConfigVersion, manifest.ModbusConfigDigest),
		RulesOutOfSync:          isConfigOutOfSync(rulesSnap, manifest.LocalRulesVersion, manifest.LocalRulesDigest),
		ConnectorsOutOfSync:     isConfigOutOfSync(connSnap, manifest.ConnectorsConfigVersion, manifest.ConnectorsConfigDigest),
		FilterPolicyOutOfSync:   isConfigOutOfSync(filterSnap, manifest.FilterPolicyVersion, manifest.FilterPolicyDigest),
		TopologyChanged:         manifest.TopologyRevision != prevTopoRev,
		LocalCredentialsChanged: manifest.LocalCredentialsRevision != "" && manifest.LocalCredentialsRevision != prevCredRev,
		ThingModelsChanged:      manifest.ThingModelsRevision != "" && manifest.ThingModelsRevision != prevModelsRev,
		DesiredShadowChanged:    manifest.DesiredShadowRevision != "" && manifest.DesiredShadowRevision != prevShadowRev,
	}
	return diff, nil
}

// SyncSnapshotsIfNeeded pulls v3 read-only snapshots with If-None-Match (ETag/304) whenever
// manifest revisions changed or local SQLite ETag cache is empty.
func (f *FSM) syncSnapshotsIfNeeded(ctx context.Context, diff ManifestDiffResult) {
	fetcher, ok := f.https.(SnapshotFetcher)
	if !ok || diff.Manifest.EdgeProtocolVersion < 3 {
		return
	}
	sCtx, cancel := context.WithTimeout(ctx, f.cfg.ManifestTimeout)
	defer cancel()

	// 1. Topology + LAN PBKDF2 local credentials snapshot
	topoETag, hasTopoETag, _ := f.store.GetKV(sCtx, sqlite.KVKeyTopologySnapshotETag)
	if diff.TopologyChanged || diff.LocalCredentialsChanged || !hasTopoETag {
		snap, etag, notMod, err := fetcher.FetchTopologySnapshot(sCtx, topoETag)
		if err != nil {
			f.logger.Warn("fetch topology snapshot failed; preserving previous topology_revision for retry", "error", err)
		} else if !notMod && snap != nil {
			subRows, credRows := convertTopologySnapshot(*snap)
			targetRev := snap.TopologyRevision
			if targetRev == "" {
				targetRev = diff.Manifest.TopologyRevision
			}
			if err := f.store.ReplaceTopologyCache(sCtx, targetRev, etag, subRows, credRows); err != nil {
				f.logger.Warn("persist topology snapshot failed; preserving previous topology_revision for retry", "error", err)
			} else {
				if diff.Manifest.TopologyRevision != "" {
					_ = f.store.SetKV(sCtx, sqlite.KVKeyTopologyRevision, diff.Manifest.TopologyRevision)
				}
				if diff.Manifest.LocalCredentialsRevision != "" {
					_ = f.store.SetKV(sCtx, sqlite.KVKeyLocalCredentialsRevision, diff.Manifest.LocalCredentialsRevision)
				}
				if f.hooks.OnTopologyUpdated != nil {
					f.hooks.OnTopologyUpdated(sCtx, *snap)
				}
			}
		} else if notMod {
			if diff.Manifest.TopologyRevision != "" {
				_ = f.store.SetKV(sCtx, sqlite.KVKeyTopologyRevision, diff.Manifest.TopologyRevision)
			}
			if diff.Manifest.LocalCredentialsRevision != "" {
				_ = f.store.SetKV(sCtx, sqlite.KVKeyLocalCredentialsRevision, diff.Manifest.LocalCredentialsRevision)
			}
		}
	}

	// 2. Published immutable thing-models snapshot
	tmETag, hasTMETag, _ := f.store.GetKV(sCtx, sqlite.KVKeyThingModelsSnapshotETag)
	if diff.ThingModelsChanged || !hasTMETag {
		snap, etag, notMod, err := fetcher.FetchThingModelsSnapshot(sCtx, tmETag)
		if err != nil {
			f.logger.Warn("fetch thing-models snapshot failed", "error", err)
		} else if !notMod && snap != nil {
			rows := convertThingModelsSnapshot(*snap)
			if err := f.store.ReplaceThingModelsCache(sCtx, etag, rows); err != nil {
				f.logger.Warn("persist thing-models snapshot failed", "error", err)
			} else {
				if diff.Manifest.ThingModelsRevision != "" {
					_ = f.store.SetKV(sCtx, sqlite.KVKeyThingModelsRevision, diff.Manifest.ThingModelsRevision)
				}
				if f.hooks.OnThingModelsUpdated != nil {
					f.hooks.OnThingModelsUpdated(sCtx, *snap)
				}
			}
		} else if notMod && diff.Manifest.ThingModelsRevision != "" {
			_ = f.store.SetKV(sCtx, sqlite.KVKeyThingModelsRevision, diff.Manifest.ThingModelsRevision)
		}
	}

	// 3. Pending desired shadows snapshot
	shETag, hasShETag, _ := f.store.GetKV(sCtx, sqlite.KVKeyShadowsSnapshotETag)
	if diff.DesiredShadowChanged || !hasShETag {
		snap, etag, notMod, err := fetcher.FetchShadowsSnapshot(sCtx, shETag)
		if err != nil {
			f.logger.Warn("fetch shadows snapshot failed", "error", err)
		} else if !notMod && snap != nil {
			rows := convertShadowsSnapshot(*snap)
			if err := f.store.ReplaceShadowDesiredCache(sCtx, etag, rows); err != nil {
				f.logger.Warn("persist shadows snapshot failed", "error", err)
			} else {
				if diff.Manifest.DesiredShadowRevision != "" {
					_ = f.store.SetKV(sCtx, sqlite.KVKeyDesiredShadowRevision, diff.Manifest.DesiredShadowRevision)
				}
				if f.hooks.OnShadowsUpdated != nil {
					f.hooks.OnShadowsUpdated(sCtx, *snap)
				}
			}
		} else if notMod && diff.Manifest.DesiredShadowRevision != "" {
			_ = f.store.SetKV(sCtx, sqlite.KVKeyDesiredShadowRevision, diff.Manifest.DesiredShadowRevision)
		}
	}
}

func convertTopologySnapshot(snap envelope.TopologySnapshot) ([]sqlite.TopologySubDeviceRow, []sqlite.LocalCredentialHashRow) {
	nowMs := time.Now().UTC().UnixMilli()
	subRows := make([]sqlite.TopologySubDeviceRow, 0, len(snap.SubDevices))
	credRows := make([]sqlite.LocalCredentialHashRow, 0)
	for _, sd := range snap.SubDevices {
		subRows = append(subRows, sqlite.TopologySubDeviceRow{
			SubDeviceKey: sd.SubDeviceKey,
			SubDeviceID:  sd.SubDeviceID,
			DeviceTypeID: sd.DeviceTypeID,
			ModelVersion: sd.ModelVersion,
			Enabled:      sd.Enabled,
			UpdatedAtMs:  nowMs,
		})
		for _, c := range sd.LocalCredentials {
			var expMs *int64
			if c.ExpiresAt != nil && *c.ExpiresAt != "" {
				if t, err := envelope.ParseRFC3339UTC(*c.ExpiresAt); err == nil {
					v := t.UnixMilli()
					expMs = &v
				}
			}
			credRows = append(credRows, sqlite.LocalCredentialHashRow{
				CredentialID:     c.CredentialID,
				SubDeviceKey:     sd.SubDeviceKey,
				CredentialPrefix: c.CredentialPrefix,
				HashAlgorithm:    c.HashAlgorithm,
				HashIterations:   c.HashIterations,
				SaltB64:          c.SaltB64,
				SecretHashB64:    c.SecretHashB64,
				ExpiresAtMs:      expMs,
				UpdatedAtMs:      nowMs,
			})
		}
	}
	return subRows, credRows
}

func convertThingModelsSnapshot(snap envelope.ThingModelsSnapshot) []sqlite.ThingModelCacheRow {
	nowMs := time.Now().UTC().UnixMilli()
	rows := make([]sqlite.ThingModelCacheRow, 0, len(snap.Models))
	for _, m := range snap.Models {
		raw, err := json.Marshal(m)
		if err != nil {
			continue
		}
		rows = append(rows, sqlite.ThingModelCacheRow{
			DeviceTypeID: m.DeviceTypeID,
			TypeKey:      m.TypeKey,
			ModelVersion: m.ModelVersion,
			SchemaDigest: m.SchemaDigest,
			SchemaJSON:   string(raw),
			UpdatedAtMs:  nowMs,
		})
	}
	return rows
}

func convertShadowsSnapshot(snap envelope.GatewayShadowsSnapshot) []sqlite.ShadowDesiredCacheRow {
	nowMs := time.Now().UTC().UnixMilli()
	rows := make([]sqlite.ShadowDesiredCacheRow, 0, len(snap.Shadows))
	for _, s := range snap.Shadows {
		var expMs *int64
		if s.ExpiresAt != nil && *s.ExpiresAt != "" {
			if t, err := envelope.ParseRFC3339UTC(*s.ExpiresAt); err == nil {
				v := t.UnixMilli()
				expMs = &v
			}
		}
		updMs := nowMs
		if s.UpdatedAt != nil && *s.UpdatedAt != "" {
			if t, err := envelope.ParseRFC3339UTC(*s.UpdatedAt); err == nil {
				updMs = t.UnixMilli()
			}
		}
		rows = append(rows, sqlite.ShadowDesiredCacheRow{
			SubDeviceKey:   s.SubDeviceKey,
			SubDeviceID:    s.SubDeviceID,
			DesiredVersion: s.DesiredVersion,
			DesiredJSON:    string(s.Desired),
			ExpiresAtMs:    expMs,
			UpdatedAtMs:    updMs,
		})
	}
	return rows
}

func isConfigOutOfSync(local *sqlite.ConfigSnapshot, cloudVersion int64, cloudDigest *string) bool {
	if cloudVersion == 0 && cloudDigest == nil {
		return false
	}
	if local == nil {
		return true
	}
	if local.Version != cloudVersion {
		return true
	}
	if cloudDigest != nil && local.Digest != *cloudDigest {
		return true
	}
	return false
}

func (f *FSM) enterOfflineAndBackoff(ctx context.Context) {
	f.transition(StateOfflineAutonomy)
	if f.hooks.OnReconnect != nil {
		f.hooks.OnReconnect()
	}
	delay := f.backoff.Next()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (f *FSM) transition(next State) {
	f.stateMu.Lock()
	prev := f.state
	f.state = next
	f.stateMu.Unlock()
	if prev != next {
		f.logger.Info("syncfsm state transition", "from", prev, "to", next)
		if f.hooks.OnStateChange != nil {
			f.hooks.OnStateChange(prev, next)
		}
	}
}

func drainSignal(ch chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

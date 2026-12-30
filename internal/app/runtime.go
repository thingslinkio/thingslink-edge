package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/cloud/https"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/mqtt"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/pacer"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/syncfsm"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/bacnet"
	"github.com/thingslinkio/thingslink-edge/internal/driver/dlt645"
	"github.com/thingslinkio/thingslink-edge/internal/driver/hj212"
	"github.com/thingslinkio/thingslink-edge/internal/driver/httprest"
	"github.com/thingslinkio/thingslink-edge/internal/driver/modbus"
	"github.com/thingslinkio/thingslink-edge/internal/driver/mqttbridge"
	"github.com/thingslinkio/thingslink-edge/internal/driver/opcua"
	"github.com/thingslinkio/thingslink-edge/internal/driver/s7"
	"github.com/thingslinkio/thingslink-edge/internal/driver/socket"
	"github.com/thingslinkio/thingslink-edge/internal/lan/broker"
	"github.com/thingslinkio/thingslink-edge/internal/lan/httpproxy"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/alarms"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/command"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/discovery"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/filter"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/rules"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/sandbox"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/scheduler"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/shadow"
	"github.com/thingslinkio/thingslink-edge/internal/runtime/tsl"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// Runtime wires together storage, credentials, clock guard, southbound Modbus drivers,
// ADR 0648 polling scheduler, declarative local rule engine, downlink command executor,
// Northbound MQTTS/WSS + HTTPS clients, dual-priority pacer, SyncFSM, and loopback observability.
type Runtime struct {
	cfg       config.Config
	creds     *secrets.Credentials
	logger    *slog.Logger
	startedAt time.Time

	Store        *sqlite.Store
	Clock        *envelope.ClockGuard
	Metrics      *observability.Metrics
	ObsSrv       *observability.Server
	Drivers      *api.DriverManager
	Connectors   *api.ConnectorHub
	Discovery    *discovery.Scanner
	Filter       *filter.Engine
	Scheduler    *scheduler.Scheduler
	Rules        *rules.Engine
	Commands     *command.Executor
	LANAuth      *broker.Authenticator
	LANBroker    *broker.Broker
	LANHTTPProxy *httpproxy.Proxy
	TSL          *tsl.Validator
	Shadow       *shadow.Manager
	Alarms       *alarms.Manager
	Sandbox      *sandbox.Manager
	MQTT         *mqtt.Client
	HTTPS        *https.Client
	Pacer        *pacer.Pacer
	FSM          *syncfsm.FSM

	obsAddr          string
	lanBrokerAddr    string
	lanHTTPProxyAddr string
	southCancel      context.CancelFunc
	northCancel      context.CancelFunc
	wg               sync.WaitGroup

	modelVerMu             sync.RWMutex
	subDeviceModelVersions map[string]string
}

type syncBypassCtxKey struct{}

type syncBypassTracker struct {
	mu       sync.Mutex
	bypassed map[string]map[string]struct{}
}

func withSyncBypassTracker(ctx context.Context) context.Context {
	return context.WithValue(ctx, syncBypassCtxKey{}, &syncBypassTracker{})
}

func syncBypassTrackerFromContext(ctx context.Context) *syncBypassTracker {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(syncBypassCtxKey{}).(*syncBypassTracker)
	return t
}

func (t *syncBypassTracker) mark(subDeviceKey string, props map[string]json.RawMessage) {
	if t == nil || subDeviceKey == "" || len(props) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.bypassed == nil {
		t.bypassed = make(map[string]map[string]struct{})
	}
	devSet, ok := t.bypassed[subDeviceKey]
	if !ok {
		devSet = make(map[string]struct{}, len(props))
		t.bypassed[subDeviceKey] = devSet
	}
	for k := range props {
		devSet[k] = struct{}{}
	}
}

func (t *syncBypassTracker) hasAny(subDeviceKey string) bool {
	if t == nil || subDeviceKey == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.bypassed[subDeviceKey]) > 0
}

func (t *syncBypassTracker) filterOut(subDeviceKey string, props map[string]json.RawMessage) map[string]json.RawMessage {
	if t == nil || subDeviceKey == "" || len(props) == 0 {
		return props
	}
	t.mu.Lock()
	devSet := t.bypassed[subDeviceKey]
	if len(devSet) == 0 {
		t.mu.Unlock()
		return props
	}
	remaining := make(map[string]json.RawMessage, len(props))
	for k, v := range props {
		if _, already := devSet[k]; !already {
			remaining[k] = v
		}
	}
	t.mu.Unlock()
	return remaining
}

// RuntimeOptions allows optional overrides (e.g., injected DriverManager or shorter timeouts in tests).
type RuntimeOptions struct {
	ReceiptTimeout          time.Duration
	PollInterval            time.Duration
	DriverManager           *api.DriverManager
	ConnectorFactory        api.ConnectorFactory
	SecretsBaseDir          string
	ConfigBaseDir           string
	RealtimeMinInterval     time.Duration
	RuleNowFn               func() time.Time
	RuleRecheckInterval     time.Duration
	FilterNowFn             func() time.Time
	FilterFlushInterval     time.Duration
	DiscoveryInterval       time.Duration
	AlarmMinPublishInterval time.Duration
	AlarmPollInterval       time.Duration
	ShadowNowFn             func() time.Time
}

// NewRuntime initializes all edge runtime subsystems without starting background loops yet.
func NewRuntime(ctx context.Context, cfg config.Config, creds *secrets.Credentials, logger *slog.Logger, opts ...RuntimeOptions) (*Runtime, error) {
	if logger == nil {
		logger = observability.NewLogger(cfg.Edge.LogLevel, cfg.Edge.LogFormat, nil)
	}
	var opt RuntimeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	store, err := sqlite.Open(ctx, sqlite.Options{
		Path:           cfg.Storage.SQLitePath,
		MaxBufferBytes: cfg.Storage.MaxBufferBytes,
		MaxDLQEntries:  cfg.Storage.MaxDLQEntries,
	})
	if err != nil {
		return nil, fmt.Errorf("open sqlite store: %w", err)
	}

	httpsClient, err := https.NewClient(cfg.Cloud, creds)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("init https sync client: %w", err)
	}

	metrics := observability.NewMetrics()
	clock := envelope.NewClockGuard(time.Now)
	buildInfo := BuildInfo()

	drivers, err := buildDriverManager(cfg.Drivers, opt.DriverManager, metrics)
	if err != nil {
		httpsClient.CloseIdleConnections()
		_ = store.Close()
		return nil, fmt.Errorf("init southbound drivers: %w", err)
	}

	rt := &Runtime{
		cfg:                    cfg,
		creds:                  creds,
		logger:                 logger,
		startedAt:              time.Now().UTC(),
		Store:                  store,
		Clock:                  clock,
		Metrics:                metrics,
		Drivers:                drivers,
		HTTPS:                  httpsClient,
		subDeviceModelVersions: make(map[string]string),
	}

	if reloader := creds.CertReloader(); reloader != nil {
		reloader.SetOnReload(func(result string) {
			metrics.MTLSCertReloadsTotal.WithLabelValues(result).Inc()
		})
	}

	// Declare handlers delegating to Pacer and FSM once wired.
	handlers := mqtt.DownlinkHandlers{
		OnUplinkReceipt: func(receipt envelope.UplinkReceiptPayload) {
			if rt.Pacer != nil {
				if err := rt.Pacer.HandleReceipt(context.Background(), receipt); err != nil {
					rt.logger.Warn("handle uplink receipt failed", "messageId", receipt.MessageID, "error", err)
				}
			}
		},
		OnConfig: func(raw []byte) {
			if rt.FSM != nil {
				if err := rt.FSM.HandleDownlinkConfig(context.Background(), raw); err != nil {
					rt.logger.Warn("handle downlink config failed", "error", err)
				}
			}
		},
		OnCommand: func(commandID string, cmd envelope.DownlinkCommandPayload) {
			if rt.FSM != nil {
				if err := rt.FSM.HandleDownlinkCommand(context.Background(), commandID, cmd); err != nil {
					rt.logger.Warn("handle downlink command failed", "commandId", commandID, "error", err)
				}
			}
		},
		OnPropertySet: func(pset envelope.DownlinkPropertySetPayload) {
			if rt.FSM != nil {
				if err := rt.FSM.HandleDownlinkPropertySet(context.Background(), pset); err != nil {
					rt.logger.Warn("handle downlink property set failed", "requestId", pset.RequestID, "error", err)
				}
			}
		},
		OnDisconnect: func(err error) {
			rt.logger.Warn("northbound mqtt connection lost", "error", err)
			if rt.FSM != nil {
				rt.FSM.NotifyDisconnect(err)
			}
		},
	}

	mqttClient, err := mqtt.NewClient(cfg.Cloud, creds, handlers, logger)
	if err != nil {
		_ = drivers.Close()
		httpsClient.CloseIdleConnections()
		_ = store.Close()
		return nil, fmt.Errorf("init mqtt client: %w", err)
	}
	rt.MQTT = mqttClient

	rt.Pacer = pacer.New(store, mqttClient, pacer.Config{
		MaxBatchesPerSec:    cfg.Backfill.MaxBatchesPerSec,
		MaxItemsPerBatch:    cfg.Backfill.MaxItemsPerBatch,
		MaxBatchBytes:       cfg.Backfill.MaxBatchBytes,
		QuotaBackoffInitial: time.Duration(cfg.Backfill.QuotaBackoffInitialSec) * time.Second,
		QuotaBackoffMax:     time.Duration(cfg.Backfill.QuotaBackoffMaxSec) * time.Second,
		ReceiptTimeout:      opt.ReceiptTimeout,
		PollInterval:        opt.PollInterval,
	}, pacer.Hooks{
		OnReceiptDisposition: func(disposition string) {
			metrics.UplinkReceiptsTotal.WithLabelValues(disposition).Inc()
		},
		OnReceiptQuerySent: func() {
			metrics.ReceiptQueriesTotal.Inc()
		},
		OnQuotaBackoff: func(reason string, duration time.Duration) {
			logger.Warn("backfill channel entered quota backoff freeze", "reason", reason, "durationSec", duration.Seconds())
		},
		OnHTTPBackfillBatch: func(result string) {
			metrics.BackfillHTTPBatchesTotal.WithLabelValues(result).Inc()
		},
	}, logger)
	if cfg.Backfill.HTTPGzipActive() {
		rt.Pacer.SetHTTPBackfill(httpsClient, pacer.HTTPBackfillConfig{
			Enabled:            true,
			MaxItemsPerBatch:   cfg.Backfill.HTTPMaxItemsPerBatch,
			MaxRawBytes:        cfg.Backfill.HTTPMaxRawBytes,
			MaxCompressedBytes: cfg.Backfill.HTTPMaxCompressedBytes,
		})
	}

	rt.Commands = command.New(store, drivers, clock, logger)

	rt.Sandbox = sandbox.NewManager(cfg.Sandbox, func(engine, result string) {
		metrics.SandboxExecutionsTotal.WithLabelValues(engine, result).Inc()
	})

	rt.TSL = tsl.New(store, tsl.Options{
		Enabled: cfg.TSL.Enabled,
		Mode:    cfg.TSL.Mode,
		Logger:  logger,
		OnViolation: func(v tsl.Violation) {
			logger.Warn("local TSL validation rejected property",
				"subDeviceKey", v.SubDeviceKey, "propertyKey", v.PropertyKey, "reason", v.Reason)
		},
	})

	rt.Alarms = alarms.New(store, clock, alarms.Options{
		OnlineFn: func() bool {
			return rt.FSM != nil && rt.FSM.IsOnline()
		},
		MinPublishInterval: opt.AlarmMinPublishInterval,
		PollInterval:       opt.AlarmPollInterval,
		OnActiveCountChange: func(active int) {
			metrics.LocalAlarmsActive.Set(float64(active))
		},
		Logger: logger,
	})

	rt.Filter = filter.New(store, filter.Options{
		NowFn:         opt.FilterNowFn,
		FlushInterval: opt.FilterFlushInterval,
		OnFilteredOut: func(delta uint64) {
			metrics.TelemetryFilteredOutTotal.Add(float64(delta))
		},
		OnEmit: func(emitCtx context.Context, batch filter.EmittedBatch) {
			rt.enqueueFilteredBatch(emitCtx, batch.SubDeviceKey, batch.ModelVersion, batch.Properties, batch.ObservedAt)
		},
		Logger: logger,
	})

	rt.Rules = rules.New(store, drivers, clock, rules.Options{
		OnlineFn: func() bool {
			return rt.FSM != nil && rt.FSM.IsOnline()
		},
		NowFn:           opt.RuleNowFn,
		RecheckInterval: opt.RuleRecheckInterval,
		Metrics:         metrics,
		Logger:          logger,
		OnTriggerBypass: func(trigCtx context.Context, subDeviceKey string, matchedProps map[string]json.RawMessage) {
			if rt.Filter == nil || rt.Filter.PolicyCount() == 0 || len(matchedProps) == 0 {
				return
			}
			tracker := syncBypassTrackerFromContext(trigCtx)
			toBypass := tracker.filterOut(subDeviceKey, matchedProps)
			if len(toBypass) == 0 {
				return
			}
			mv := rt.modelVersionFor(subDeviceKey)
			bypassed := rt.Filter.OnLocalAlarmBypass(trigCtx, subDeviceKey, mv, toBypass, rt.Clock.NowUTC())
			if len(bypassed) > 0 {
				tracker.mark(subDeviceKey, bypassed)
			}
		},
		OnAlarmRaised: func(aCtx context.Context, ruleID, subDeviceKey, alarmCode, severity, message string, detail map[string]any, now time.Time) {
			if rt.Alarms != nil {
				if _, _, err := rt.Alarms.Raise(aCtx, ruleID, subDeviceKey, alarmCode, severity, message, detail, now); err != nil {
					logger.Warn("persist stateful local alarm raise failed", "ruleId", ruleID, "alarmCode", alarmCode, "error", err)
				}
			}
		},
		OnAlarmCleared: func(aCtx context.Context, ruleID, subDeviceKey, alarmCode string, now time.Time) {
			if rt.Alarms != nil {
				if _, _, err := rt.Alarms.Clear(aCtx, ruleID, subDeviceKey, alarmCode, now); err != nil {
					logger.Warn("persist stateful local alarm clear failed", "ruleId", ruleID, "alarmCode", alarmCode, "error", err)
				}
			}
		},
	})

	factory := opt.ConnectorFactory
	if factory == nil {
		factory = defaultConnectorFactory(opt.SecretsBaseDir, opt.ConfigBaseDir, logger)
	}
	rt.Connectors = api.NewConnectorHub(
		factory,
		func(sCtx context.Context, sample api.PointSample) {
			rt.handleConnectorSample(sCtx, sample)
		},
		api.ConnectorHubMetrics{
			OnActiveChange: func(active int) {
				metrics.ConnectorsActive.Set(float64(active))
			},
			OnPollResult: func(connType, status string) {
				metrics.ConnectorPollsTotal.WithLabelValues(connType, status).Inc()
			},
			OnError: func(connType, errCode string) {
				metrics.ConnectorErrorsTotal.WithLabelValues(connType, errCode).Inc()
				metrics.BusErrorsTotal.Inc()
			},
		},
		logger,
	)
	rt.Commands.SetConnectorHub(rt.Connectors)

	rt.LANAuth = broker.NewAuthenticator(cfg.Cloud.ProjectKey, nil)
	rt.LANBroker = broker.New(cfg.LAN.MQTTBroker, cfg.Cloud.ProjectKey, rt.LANAuth, broker.Callbacks{
		OnAuthResult: func(result string) {
			metrics.LANBrokerAuthTotal.WithLabelValues(result).Inc()
		},
		OnClientCountChange: func(count int) {
			metrics.LANBrokerClients.Set(float64(count))
		},
		OnClientConnected: func(subDeviceKey string) {
			if rt.Shadow != nil {
				_, _ = rt.Shadow.DispatchPendingForDevice(context.Background(), subDeviceKey)
			}
		},
		OnPropertyReport: func(repCtx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, occurredAt time.Time) {
			rt.handleSubDeviceReport(repCtx, subDeviceKey, modelVersion, props, occurredAt)
		},
	}, logger)
	if cfg.LAN.MQTTBroker.Enabled {
		rt.Commands.SetLANBridge(rt.LANBroker)
	}

	rt.Shadow = shadow.New(store, shadow.Options{
		NowFn:        opt.ShadowNowFn,
		ConnectorHub: rt.Connectors,
		HasLANClientFn: func(subDeviceKey string) bool {
			return rt.LANBroker != nil && rt.LANBroker.HasActiveSubDevice(subDeviceKey)
		},
		DispatchLANFn: func(subDeviceKey string, payload []byte) error {
			if rt.LANBroker == nil {
				return fmt.Errorf("lan broker unavailable")
			}
			return rt.LANBroker.PublishDownlinkShadowDesiredRaw(subDeviceKey, payload)
		},
		Logger: logger,
	})

	rt.LANHTTPProxy = httpproxy.New(cfg.LAN.HTTPProxy, rt.LANAuth, httpproxy.Handlers{
		OnAuthResult: func(result string) {
			metrics.LANBrokerAuthTotal.WithLabelValues(result).Inc()
		},
		OnPropertyReport: func(repCtx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, occurredAt time.Time) {
			rt.handleSubDeviceReport(repCtx, subDeviceKey, modelVersion, props, occurredAt)
		},
		GetDesiredShadow: func(shCtx context.Context, subDeviceKey string) (*httpproxy.DesiredShadowView, error) {
			if rt.Shadow == nil {
				return nil, nil
			}
			pending, err := rt.Shadow.PendingDelta(shCtx, subDeviceKey, rt.Clock.NowUTC())
			if err != nil || pending == nil {
				return nil, err
			}
			desMap := make(map[string]any, len(pending.Desired))
			for k, raw := range pending.Desired {
				var v any
				if json.Unmarshal(raw, &v) == nil {
					desMap[k] = v
				}
			}
			deltaMap := make(map[string]any, len(pending.Delta))
			for k, raw := range pending.Delta {
				var v any
				if json.Unmarshal(raw, &v) == nil {
					deltaMap[k] = v
				}
			}
			return &httpproxy.DesiredShadowView{
				SubDeviceKey:   pending.SubDeviceKey,
				DesiredVersion: pending.DesiredVersion,
				Desired:        desMap,
				Delta:          deltaMap,
			}, nil
		},
	}, logger)

	rt.Discovery = discovery.New(cfg.Discovery, store, clock, discovery.Options{
		Metrics:              metrics,
		Logger:               logger,
		TestIntervalOverride: opt.DiscoveryInterval,
	})

	rt.Scheduler = scheduler.New(store, drivers, clock, scheduler.Options{
		RealtimeInterval: opt.RealtimeMinInterval,
		OnlineFn: func() bool {
			return rt.FSM != nil && rt.FSM.IsOnline()
		},
		BeginFrameFn: withSyncBypassTracker,
		OnSnapshot:   rt.Rules.OnDeviceSnapshot,
		FilterFn: func(fCtx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, observedAt time.Time) map[string]json.RawMessage {
			rt.setModelVersion(subDeviceKey, modelVersion)
			remaining := syncBypassTrackerFromContext(fCtx).filterOut(subDeviceKey, props)
			if len(remaining) == 0 {
				return nil
			}
			if rt.Filter == nil || rt.Filter.PolicyCount() == 0 {
				return remaining
			}
			return rt.Filter.Process(fCtx, subDeviceKey, modelVersion, remaining, observedAt)
		},
		WasBypassedFn: func(fCtx context.Context, subDeviceKey string) bool {
			return syncBypassTrackerFromContext(fCtx).hasAny(subDeviceKey)
		},
		Metrics: metrics,
		Logger:  logger,
	})

	rt.FSM = syncfsm.New(store, mqttClient, httpsClient, clock, syncfsm.Config{
		EdgeVersion:       buildInfo.Version,
		OSArch:            buildInfo.OSArch,
		HeartbeatInterval: time.Duration(cfg.Cloud.HeartbeatIntervalSec) * time.Second,
		CommandDedupTTL:   time.Duration(cfg.Storage.CommandDedupTTLHours) * time.Hour,
		InitialBackoff:    time.Duration(cfg.Cloud.Reconnect.InitialBackoffMs) * time.Millisecond,
		MaxBackoff:        time.Duration(cfg.Cloud.Reconnect.MaxBackoffMs) * time.Millisecond,
		JitterFactor:      cfg.Cloud.Reconnect.JitterFactor,
	}, syncfsm.Hooks{
		OnStateChange: func(_, to syncfsm.State) {
			if to == syncfsm.StateSteadyOnline {
				metrics.Online.Set(1)
			} else {
				metrics.Online.Set(0)
			}
			metrics.ClockSkewSeconds.Set(clock.SkewSeconds())
		},
		OnReconnect: func() {
			metrics.MQTTReconnectsTotal.Inc()
		},
		OnManifestDiff: func(diff syncfsm.ManifestDiffResult) {
			if rt.Pacer != nil {
				rt.Pacer.SetCloudSupportsHTTPBackfill(diff.Manifest.EdgeProtocolVersion >= 3)
			}
			if diff.ModbusOutOfSync {
				metrics.ConfigDrift.WithLabelValues("modbus").Set(1)
				logger.Warn("cloud modbus config drift detected; awaiting cloud repush",
					"desiredVersion", diff.Manifest.ModbusConfigVersion)
			} else {
				metrics.ConfigDrift.WithLabelValues("modbus").Set(0)
			}
			if diff.RulesOutOfSync {
				metrics.ConfigDrift.WithLabelValues("rules").Set(1)
				logger.Warn("cloud local rules config drift detected; awaiting cloud repush",
					"desiredVersion", diff.Manifest.LocalRulesVersion)
			} else {
				metrics.ConfigDrift.WithLabelValues("rules").Set(0)
			}
			if diff.ConnectorsOutOfSync {
				metrics.ConfigDrift.WithLabelValues("connectors").Set(1)
				logger.Warn("cloud connectors config drift detected; awaiting cloud repush",
					"desiredVersion", diff.Manifest.ConnectorsConfigVersion)
			} else {
				metrics.ConfigDrift.WithLabelValues("connectors").Set(0)
			}
			if diff.FilterPolicyOutOfSync {
				metrics.ConfigDrift.WithLabelValues("filter").Set(1)
				logger.Warn("cloud filter policy config drift detected; awaiting cloud repush",
					"desiredVersion", diff.Manifest.FilterPolicyVersion)
			} else {
				metrics.ConfigDrift.WithLabelValues("filter").Set(0)
			}
		},
		OnOffline: func(offCtx context.Context) {
			rt.Pacer.OnDisconnected(offCtx)
		},
		OnConfigApplied: func(configType string, version int64, digest string) {
			rt.reloadAppliedConfig(configType, version, digest)
		},
		OnTopologyUpdated: func(upCtx context.Context, snap envelope.TopologySnapshot) {
			for _, sd := range snap.SubDevices {
				if sd.SubDeviceKey != "" && sd.ModelVersion != "" {
					rt.setModelVersion(sd.SubDeviceKey, sd.ModelVersion)
				}
			}
			if rt.TSL != nil {
				rt.TSL.ApplyTopologySnapshot(snap)
			}
			if rt.LANAuth != nil {
				if err := rt.LANAuth.ReloadFromStore(upCtx, store); err != nil {
					logger.Warn("reload LAN broker credentials after topology snapshot failed", "error", err)
				}
			}
			if rt.LANBroker != nil {
				rt.LANBroker.KickRevokedSessions(rt.Clock.NowUTC())
			}
		},
		OnThingModelsUpdated: func(_ context.Context, snap envelope.ThingModelsSnapshot) {
			if rt.TSL != nil {
				rt.TSL.ApplyThingModelsSnapshot(snap)
			}
		},
		OnShadowsUpdated: func(upCtx context.Context, _ envelope.GatewayShadowsSnapshot) {
			if rt.Shadow != nil {
				_, _ = rt.Shadow.DispatchAllPending(upCtx)
			}
		},
		OnCommand:     rt.Commands.HandleCommand,
		OnPropertySet: rt.Commands.HandlePropertySet,
		BusErrorCount: func() uint64 {
			total := rt.Drivers.BusErrorCount()
			if rt.Connectors != nil {
				total += rt.Connectors.ErrorCount()
			}
			return total
		},
		ActiveConnectorCount: func() int {
			if rt.Connectors == nil {
				return 0
			}
			return rt.Connectors.ActiveCount()
		},
	}, logger)

	rt.ObsSrv = observability.NewServer(
		cfg.Observability.ListenAddr,
		cfg.Observability.MetricsEnabled,
		metrics,
		func(probeCtx context.Context) observability.RuntimeProbe {
			dbOK := store.IntegrityCheck(probeCtx) == nil
			uptime := uint64(0)
			if d := time.Since(rt.startedAt); d > 0 {
				uptime = uint64(d.Seconds())
			}
			return observability.RuntimeProbe{
				Version:         buildInfo.Version,
				OSArch:          buildInfo.OSArch,
				LocalReady:      rt.FSM.IsLocalReady(),
				Online:          rt.FSM.IsOnline(),
				FSMState:        string(rt.FSM.State()),
				ClockSkewStatus: string(rt.Clock.Status()),
				UptimeSeconds:   uptime,
				DBHealthy:       dbOK,
			}
		},
	)

	return rt, nil
}

func buildDriverManager(cfg config.DriversConfig, injected *api.DriverManager, metrics *observability.Metrics) (*api.DriverManager, error) {
	onBusErr := func(_, _ string) {
		if metrics != nil && metrics.BusErrorsTotal != nil {
			metrics.BusErrorsTotal.Inc()
		}
	}
	if injected != nil {
		injected.AddBusErrorObserver(onBusErr)
		return injected, nil
	}

	dm := api.NewDriverManager(onBusErr)
	if cfg.ModbusRTU.Enabled {
		for _, bus := range cfg.ModbusRTU.Buses {
			if err := dm.Register(bus.ID, api.KindModbusRTU, bus.Device, modbus.NewRTUClient(bus)); err != nil {
				_ = dm.Close()
				return nil, err
			}
		}
	}
	if cfg.ModbusTCP.Enabled {
		for _, ep := range cfg.ModbusTCP.Endpoints {
			if err := dm.Register(ep.ID, api.KindModbusTCP, ep.Address, modbus.NewTCPClient(ep)); err != nil {
				_ = dm.Close()
				return nil, err
			}
		}
	}
	return dm, nil
}

// Start performs local-first SQLite boot (< 200ms), immediately starts local rules and
// Modbus polling scheduler (no cloud dependency), then launches observability, SyncFSM,
// Pacer, and periodic maintenance goroutines.
func (r *Runtime) Start(ctx context.Context) (syncfsm.LocalBootSnapshot, error) {
	bootSnap, err := r.FSM.BootLocal(ctx)
	if err != nil {
		return syncfsm.LocalBootSnapshot{}, err
	}

	southCtx, southCancel := context.WithCancel(ctx)
	r.southCancel = southCancel
	northCtx, northCancel := context.WithCancel(ctx)
	r.northCancel = northCancel

	// Hydrate Wave L2-C offline caches (LAN credentials, immutable TSL schemas, active local alarms) before southbound starts.
	if r.LANAuth != nil {
		if err := r.LANAuth.ReloadFromStore(ctx, r.Store); err != nil {
			r.logger.Warn("failed to hydrate LAN local credentials from sqlite during boot", "error", err)
		}
	}
	if r.TSL != nil {
		if err := r.TSL.ReloadFromStore(ctx); err != nil {
			r.logger.Warn("failed to hydrate immutable thing models from sqlite during boot", "error", err)
		}
	}
	if r.Alarms != nil {
		if err := r.Alarms.LoadFromStore(ctx); err != nil {
			r.logger.Warn("failed to hydrate active local alarms from sqlite during boot", "error", err)
		}
		r.Alarms.Start(northCtx)
	}
	if reloader := r.creds.CertReloader(); reloader != nil {
		reloader.Start(northCtx)
	}

	// Arm local rule engine FIRST from persisted SQLite snapshot so the very first
	// southbound sample can trigger deterministic offline protection immediately.
	if err := r.Rules.ApplySnapshot(bootSnap.LocalRules); err != nil {
		r.logger.Warn("failed to load persisted local rules snapshot during boot", "error", err)
	}
	r.Rules.Start(southCtx)

	// Load selective cloud telemetry filter policies before starting southbound connectors.
	if r.Filter != nil {
		if err := r.Filter.ApplySnapshot(bootSnap.FilterPolicy); err != nil {
			r.logger.Warn("failed to load persisted filter policy snapshot during boot", "error", err)
		}
		r.Filter.Start(southCtx)
	}

	// Start L2 multi-protocol ConnectorHub from persisted SQLite snapshot (offline-first).
	r.recordModelVersionsFromConnectorsSnapshot(bootSnap.Connectors)
	if r.Connectors != nil {
		if err := r.Connectors.ApplySnapshot(southCtx, bootSnap.Connectors); err != nil {
			r.logger.Warn("failed to load persisted connectors snapshot during boot", "error", err)
		}
		if err := r.Connectors.Start(southCtx); err != nil {
			r.logger.Warn("start connector hub returned errors", "error", err)
		}
	}

	// Start Modbus polling scheduler immediately from persisted SQLite snapshot (offline-first).
	r.recordModelVersionsFromModbusSnapshot(bootSnap.Modbus)
	if err := r.Scheduler.ApplySnapshot(bootSnap.Modbus); err != nil {
		r.logger.Warn("failed to load persisted modbus snapshot during boot", "error", err)
	}
	r.Scheduler.Start(southCtx)

	// Start controlled low-frequency sub-device discovery scanner if explicitly enabled in edge.yaml.
	if r.Discovery != nil {
		r.Discovery.Start(southCtx)
	}

	// Start D10 embedded LAN MQTT broker and optional LAN HTTP proxy if explicitly enabled.
	if r.LANBroker != nil && r.cfg.LAN.MQTTBroker.Enabled {
		lanAddr, err := r.LANBroker.Start(southCtx)
		if err != nil {
			r.Shutdown(ctx)
			return syncfsm.LocalBootSnapshot{}, fmt.Errorf("start embedded LAN MQTT broker: %w", err)
		}
		r.lanBrokerAddr = lanAddr
	}
	if r.LANHTTPProxy != nil && r.cfg.LAN.HTTPProxy.Enabled {
		httpAddr, err := r.LANHTTPProxy.Start()
		if err != nil {
			r.Shutdown(ctx)
			return syncfsm.LocalBootSnapshot{}, fmt.Errorf("start LAN HTTP proxy: %w", err)
		}
		r.lanHTTPProxyAddr = httpAddr
	}
	if r.Shadow != nil {
		_, _ = r.Shadow.DispatchAllPending(southCtx)
	}

	r.refreshMetrics(ctx)

	addr, err := r.ObsSrv.Start()
	if err != nil {
		r.Scheduler.Stop(ctx)
		r.Rules.Stop(ctx)
		southCancel()
		northCancel()
		return syncfsm.LocalBootSnapshot{}, fmt.Errorf("start observability server: %w", err)
	}
	r.obsAddr = addr

	r.wg.Add(3)
	go func() {
		defer r.wg.Done()
		r.FSM.Run(northCtx)
	}()
	go func() {
		defer r.wg.Done()
		r.Pacer.Run(northCtx)
	}()
	go func() {
		defer r.wg.Done()
		r.runMaintenance(northCtx)
	}()

	r.logger.Info("thingslink-edge runtime started",
		"nodeName", r.cfg.Edge.NodeName,
		"observabilityAddr", addr,
		"localBootMs", bootSnap.BootDuration.Milliseconds(),
		"modbusTasks", r.Scheduler.ActiveTaskCount(),
		"localRules", r.Rules.RuleCount(),
	)
	return bootSnap, nil
}

// ObservabilityAddr returns the bound loopback address of /healthz, /readyz, and /metrics.
func (r *Runtime) ObservabilityAddr() string {
	return r.obsAddr
}

// LANBrokerAddr returns the bound address of the embedded LAN MQTT broker (empty if disabled).
func (r *Runtime) LANBrokerAddr() string {
	return r.lanBrokerAddr
}

// LANHTTPProxyAddr returns the bound address of the optional LAN HTTP proxy (empty if disabled).
func (r *Runtime) LANHTTPProxyAddr() string {
	return r.lanHTTPProxyAddr
}

// ReloadCertificates triggers an immediate fail-safe ADR 0821 X.509 mTLS certificate hot-reload (e.g., on SIGHUP).
func (r *Runtime) ReloadCertificates() (bool, error) {
	if r == nil || r.creds == nil {
		return false, nil
	}
	reloader := r.creds.CertReloader()
	if reloader == nil {
		return false, nil
	}
	return reloader.Reload()
}

// Shutdown gracefully stops Scheduler and RuleEngine (waiting for in-flight bus transactions),
// closes southbound serial/TCP drivers, stops Northbound FSM/Pacer and diagnostics HTTP,
// and flushes/closes SQLite WAL cleanly.
func (r *Runtime) Shutdown(ctx context.Context) error {
	// 1. Stop LAN ingress, southbound polling scheduler, L2 connector hub, filter engine & local rule engine first.
	if r.southCancel != nil {
		r.southCancel()
	}
	if r.LANHTTPProxy != nil {
		_ = r.LANHTTPProxy.Shutdown(ctx)
	}
	if r.LANBroker != nil {
		_ = r.LANBroker.Stop()
	}
	if r.Discovery != nil {
		r.Discovery.Stop(ctx)
	}
	if r.Scheduler != nil {
		r.Scheduler.Stop(ctx)
	}
	if r.Connectors != nil {
		_ = r.Connectors.Stop(ctx)
	}
	if r.Filter != nil {
		r.Filter.Stop(ctx)
	}
	if r.Rules != nil {
		r.Rules.Stop(ctx)
	}
	if r.Alarms != nil {
		r.Alarms.Stop(ctx)
	}
	if r.creds != nil {
		if reloader := r.creds.CertReloader(); reloader != nil {
			reloader.Stop()
		}
	}

	// 2. Close southbound serial ports / TCP connections.
	var drvErr error
	if r.Drivers != nil {
		drvErr = r.Drivers.Close()
	}

	// 3. Stop northbound FSM, Pacer, and maintenance goroutines.
	if r.northCancel != nil {
		r.northCancel()
	}
	r.MQTT.Disconnect()

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}

	// 4. Close HTTP pools, observability server, and flush/close SQLite WAL.
	r.HTTPS.CloseIdleConnections()
	obsErr := r.ObsSrv.Shutdown(ctx)
	dbErr := r.Store.Close()
	if drvErr != nil {
		return drvErr
	}
	if obsErr != nil {
		return obsErr
	}
	return dbErr
}

func (r *Runtime) reloadAppliedConfig(configType string, version int64, digest string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	snap, err := r.Store.GetConfigSnapshot(ctx, configType)
	if err != nil {
		r.logger.Error("reload applied config from sqlite failed",
			"configType", configType, "version", version, "digest", digest, "error", err)
		return
	}

	switch configType {
	case canonical.ModbusConfigType:
		r.recordModelVersionsFromModbusSnapshot(snap)
		if r.Scheduler != nil {
			if err := r.Scheduler.ApplySnapshot(snap); err != nil {
				r.logger.Error("apply modbus config to scheduler failed",
					"version", version, "digest", digest, "error", err)
			} else {
				r.Metrics.ConfigDrift.WithLabelValues("modbus").Set(0)
			}
		}
	case canonical.LocalRulesConfigType:
		if r.Rules != nil {
			if err := r.Rules.ApplySnapshot(snap); err != nil {
				r.logger.Error("apply local rules config to rule engine failed",
					"version", version, "digest", digest, "error", err)
			} else {
				r.Metrics.ConfigDrift.WithLabelValues("rules").Set(0)
			}
		}
	case canonical.ConnectorsConfigType:
		r.recordModelVersionsFromConnectorsSnapshot(snap)
		if r.Connectors != nil {
			if err := r.Connectors.ApplySnapshot(ctx, snap); err != nil {
				r.logger.Error("apply connectors config to connector hub failed",
					"version", version, "digest", digest, "error", err)
			} else {
				r.Metrics.ConfigDrift.WithLabelValues("connectors").Set(0)
			}
		}
	case canonical.FilterPolicyConfigType:
		if r.Filter != nil {
			if err := r.Filter.ApplySnapshot(snap); err != nil {
				r.logger.Error("apply filter policy config to filter engine failed",
					"version", version, "digest", digest, "error", err)
			} else {
				r.Metrics.ConfigDrift.WithLabelValues("filter").Set(0)
			}
		}
	}
}

func (r *Runtime) setModelVersion(subDeviceKey, modelVersion string) {
	if subDeviceKey == "" || modelVersion == "" {
		return
	}
	r.modelVerMu.Lock()
	if r.subDeviceModelVersions == nil {
		r.subDeviceModelVersions = make(map[string]string)
	}
	r.subDeviceModelVersions[subDeviceKey] = modelVersion
	r.modelVerMu.Unlock()
}

func (r *Runtime) modelVersionFor(subDeviceKey string) string {
	if subDeviceKey == "" {
		return "1.0.0"
	}
	r.modelVerMu.RLock()
	mv := r.subDeviceModelVersions[subDeviceKey]
	r.modelVerMu.RUnlock()
	if mv == "" {
		return "1.0.0"
	}
	return mv
}

func (r *Runtime) recordModelVersionsFromConnectorsSnapshot(snap *sqlite.ConfigSnapshot) {
	if snap == nil || len(snap.PayloadJSON) == 0 {
		return
	}
	var body struct {
		Connectors []canonical.Connector `json:"connectors"`
	}
	if err := json.Unmarshal(snap.PayloadJSON, &body); err != nil {
		return
	}
	for _, conn := range body.Connectors {
		for _, m := range conn.Mappings {
			if m.SubDeviceKey != "" && m.ModelVersion != nil && *m.ModelVersion != "" {
				r.setModelVersion(m.SubDeviceKey, *m.ModelVersion)
			}
		}
	}
}

func (r *Runtime) recordModelVersionsFromModbusSnapshot(snap *sqlite.ConfigSnapshot) {
	if snap == nil || len(snap.PayloadJSON) == 0 {
		return
	}
	var body struct {
		Tasks []canonical.ModbusTask `json:"tasks"`
	}
	if err := json.Unmarshal(snap.PayloadJSON, &body); err != nil {
		return
	}
	for _, task := range body.Tasks {
		if task.TargetSubDeviceKey != "" && task.ModelVersion != "" {
			r.setModelVersion(task.TargetSubDeviceKey, task.ModelVersion)
		}
	}
}

func (r *Runtime) handleConnectorSample(ctx context.Context, sample api.PointSample) {
	if len(sample.Properties) == 0 {
		return
	}
	r.handleSubDeviceReport(ctx, sample.SubDeviceKey, sample.ModelVersion, sample.Properties, r.Clock.NowUTC())
}

func (r *Runtime) handleSubDeviceReport(ctx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, observedAt time.Time) {
	if subDeviceKey == "" || len(props) == 0 {
		return
	}
	if observedAt.IsZero() {
		observedAt = r.Clock.NowUTC()
	}
	nowMs := observedAt.UnixMilli()
	mv := modelVersion
	if mv != "" {
		r.setModelVersion(subDeviceKey, mv)
	} else {
		mv = r.modelVersionFor(subDeviceKey)
	}

	// 0. Local immutable TSL validation (before shadow/rules/backfill so invalid telemetry never pollutes pipeline).
	cleanProps := props
	if r.TSL != nil && r.TSL.Enabled() {
		cleanProps, _ = r.TSL.Validate(subDeviceKey, props)
		if len(cleanProps) == 0 {
			return
		}
	}

	// 1. Always update local_device_shadow and D9 three-state reported/convergence cache with validated values.
	for propKey, rawVal := range cleanProps {
		_ = r.Store.UpsertReportedShadow(ctx, subDeviceKey, propKey, string(rawVal), nowMs)
	}
	if r.Shadow != nil {
		_, _, _ = r.Shadow.OnReported(ctx, subDeviceKey, cleanProps, observedAt)
	}

	// 2. Local rule engine ALWAYS consumes full-frequency unfiltered validated values FIRST!
	// Track properties bypassed synchronously so step 3 neither double-enqueues nor miscounts filteredOutCount.
	frameCtx := withSyncBypassTracker(ctx)
	if r.Rules != nil {
		r.Rules.OnDeviceSnapshot(frameCtx, subDeviceKey, cleanProps)
	}

	// 3. Apply selective cloud filter policy ONLY to properties not already bypassed synchronously.
	remaining := syncBypassTrackerFromContext(frameCtx).filterOut(subDeviceKey, cleanProps)
	if len(remaining) == 0 {
		return
	}
	toUpload := remaining
	if r.Filter != nil && r.Filter.PolicyCount() > 0 {
		toUpload = r.Filter.Process(frameCtx, subDeviceKey, mv, remaining, observedAt)
	}
	if len(toUpload) == 0 {
		return
	}
	r.enqueueFilteredBatch(ctx, subDeviceKey, mv, toUpload, observedAt)
}

func (r *Runtime) enqueueFilteredBatch(ctx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, observedAt time.Time) {
	if len(props) == 0 {
		return
	}
	if observedAt.IsZero() {
		observedAt = r.Clock.NowUTC()
	}
	if modelVersion == "" {
		modelVersion = "1.0.0"
	}
	payloadBytes, err := json.Marshal(props)
	if err != nil {
		r.logger.Warn("marshal filtered telemetry failed", "subDeviceKey", subDeviceKey, "error", err)
		return
	}
	mode := envelope.DeliveryModeBackfill
	if r.FSM != nil && r.FSM.IsOnline() {
		mode = envelope.DeliveryModeRealtime
	}
	msgID, err := envelope.NewUUIDv7At(observedAt)
	if err != nil {
		r.logger.Error("generate uuidv7 for filtered telemetry failed", "error", err)
		return
	}
	if _, evicted, err := r.Store.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID:    msgID,
		SubDeviceKey: subDeviceKey,
		ModelVersion: modelVersion,
		OccurredAtMs: observedAt.UnixMilli(),
		DeliveryMode: mode,
		PayloadBytes: payloadBytes,
	}); err != nil {
		r.logger.Warn("enqueue connector telemetry failed", "subDeviceKey", subDeviceKey, "error", err)
	} else if evicted > 0 {
		r.logger.Warn("telemetry ring buffer evicted oldest items", "evicted", evicted)
	}
}

func defaultConnectorFactory(secretsBaseDir, configBaseDir string, logger *slog.Logger) api.ConnectorFactory {
	return func(cfg canonical.Connector, onError func(errCode string)) (api.Connector, error) {
		switch cfg.ConnectorType {
		case "MODBUS_RTU", "MODBUS_TCP":
			return modbus.NewConnector(cfg, onError, logger)
		case "DLT645_2007":
			return dlt645.NewConnector(cfg, onError, logger)
		case "HJ212_2017":
			return hj212.NewConnectorWithSecretsDir(cfg, secretsBaseDir, onError, logger)
		case "MQTT_BRIDGE":
			return mqttbridge.NewConnectorWithBaseDirs(cfg, secretsBaseDir, configBaseDir, onError, logger)
		case "HTTP_REST":
			return httprest.NewConnectorWithBaseDirs(cfg, secretsBaseDir, configBaseDir, onError, logger)
		case "OPC_UA":
			return opcua.NewConnectorWithBaseDirs(cfg, secretsBaseDir, configBaseDir, onError, logger)
		case "SIEMENS_S7":
			return s7.NewConnector(cfg, onError, logger)
		case "BACNET_IP":
			return bacnet.NewConnector(cfg, onError, logger)
		case "RAW_SOCKET":
			return socket.NewConnector(cfg, onError, logger)
		default:
			return nil, fmt.Errorf("unsupported connectorType %q", cfg.ConnectorType)
		}
	}
}

func (r *Runtime) runMaintenance(ctx context.Context) {
	metricsTicker := time.NewTicker(5 * time.Second)
	dedupTicker := time.NewTicker(10 * time.Minute)
	defer metricsTicker.Stop()
	defer dedupTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-metricsTicker.C:
			r.refreshMetrics(ctx)
			if r.LANBroker != nil {
				r.LANBroker.KickRevokedSessions(r.Clock.NowUTC())
			}
		case <-dedupTicker.C:
			_, _ = r.Store.PurgeExpiredDedup(ctx, time.Now().UTC().UnixMilli())
		}
	}
}

func (r *Runtime) refreshMetrics(ctx context.Context) {
	if st, err := r.Store.Stats(ctx); err == nil {
		r.Metrics.UpdateQueueStats(st, r.cfg.Storage.MaxBufferBytes)
	}
	if r.Alarms != nil {
		r.Metrics.LocalAlarmsActive.Set(float64(r.Alarms.ActiveCount()))
	}
	r.Metrics.ClockSkewSeconds.Set(r.Clock.SkewSeconds())
}

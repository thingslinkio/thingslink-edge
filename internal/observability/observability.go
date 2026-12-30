package observability

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

var sensitiveLogKeys = map[string]struct{}{
	"accesstoken":        {},
	"access_token":       {},
	"password":           {},
	"secret":             {},
	"privatekey":         {},
	"private_key":        {},
	"authorization":      {},
	"x-tc-device-secret": {},
	"token":              {},
}

// NewLogger constructs a structured slog.Logger with automatic redaction of sensitive attribute keys.
func NewLogger(levelStr, format string, w io.Writer) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	var lvl slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if _, sensitive := sensitiveLogKeys[strings.ToLower(a.Key)]; sensitive {
				return slog.String(a.Key, "[REDACTED]")
			}
			return a
		},
	}
	if strings.EqualFold(format, "text") {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// Metrics holds a dedicated Prometheus registry and all ThingsLink Edge L1 gauges/counters.
type Metrics struct {
	Registry *prometheus.Registry

	Online                         prometheus.Gauge
	ControlPendingCount            prometheus.Gauge
	ControlPendingBytes            prometheus.Gauge
	TelemetryPendingCount          *prometheus.GaugeVec
	BufferPendingCount             prometheus.Gauge
	BufferPendingBytes             prometheus.Gauge
	BufferCapacityBytes            prometheus.Gauge
	DroppedTelemetryCount          prometheus.Gauge
	DLQEntries                     prometheus.Gauge
	MQTTReconnectsTotal            prometheus.Counter
	UplinkReceiptsTotal            *prometheus.CounterVec
	ReceiptQueriesTotal            prometheus.Counter
	ClockSkewSeconds               prometheus.Gauge
	BusErrorsTotal                 prometheus.Counter
	ModbusPollsTotal               *prometheus.CounterVec
	LocalRulesTriggeredTotal       prometheus.Counter
	ConfigDrift                    *prometheus.GaugeVec
	ConnectorsActive               prometheus.Gauge
	ConnectorPollsTotal            *prometheus.CounterVec
	ConnectorErrorsTotal           *prometheus.CounterVec
	TelemetryFilteredOutTotal      prometheus.Counter
	DiscoveryScansTotal            *prometheus.CounterVec
	DiscoveredDevicesReportedTotal *prometheus.CounterVec

	// Wave L2-C metrics (ADR 0830)
	LANBrokerClients         prometheus.Gauge
	LANBrokerAuthTotal       *prometheus.CounterVec
	BackfillHTTPBatchesTotal *prometheus.CounterVec
	LocalAlarmsActive        prometheus.Gauge
	SandboxExecutionsTotal   *prometheus.CounterVec
	MTLSCertReloadsTotal     *prometheus.CounterVec
}

// NewMetrics allocates an isolated Prometheus registry and registers all edge metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
		Online: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_online",
			Help: "1 when edge node is in STEADY_ONLINE state, 0 otherwise.",
		}),
		ControlPendingCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_queue_control_pending_count",
			Help: "Pending P0 control/audit messages in queue_control_uplink.",
		}),
		ControlPendingBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_queue_control_pending_bytes",
			Help: "Pending P0 control/audit bytes in queue_control_uplink.",
		}),
		TelemetryPendingCount: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "thingslink_edge_queue_telemetry_pending_count",
			Help: "Pending telemetry items by delivery_mode (REALTIME|BACKFILL).",
		}, []string{"mode"}),
		BufferPendingCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_buffer_pending_count",
			Help: "Total pending telemetry items in queue_telemetry_uplink.",
		}),
		BufferPendingBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_buffer_pending_bytes",
			Help: "Total pending telemetry bytes in queue_telemetry_uplink.",
		}),
		BufferCapacityBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_buffer_capacity_bytes",
			Help: "Configured bounded telemetry buffer capacity in bytes.",
		}),
		DroppedTelemetryCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_dropped_telemetry_count",
			Help: "Cumulative telemetry frames evicted due to bounded buffer quota.",
		}),
		DLQEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_dlq_entries",
			Help: "Current number of entries in local dlq_uplink.",
		}),
		MQTTReconnectsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "thingslink_edge_mqtt_reconnects_total",
			Help: "Total northbound MQTT reconnect attempts.",
		}),
		UplinkReceiptsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_uplink_receipts_total",
			Help: "Count of down/uplink/receipt dispositions (persisted|retryable|permanent).",
		}, []string{"disposition"}),
		ReceiptQueriesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "thingslink_edge_receipt_queries_total",
			Help: "Count of up/uplink/receipt/query probes sent on receipt timeout.",
		}),
		ClockSkewSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_clock_skew_seconds",
			Help: "Signed local UTC minus cloud serverTime skew in seconds.",
		}),
		BusErrorsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "thingslink_edge_bus_errors_total",
			Help: "Cumulative southbound industrial bus errors (timeout, CRC, exception, I/O).",
		}),
		ModbusPollsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_modbus_polls_total",
			Help: "Total southbound Modbus polling outcomes (ok|error|stale_dropped).",
		}, []string{"status"}),
		LocalRulesTriggeredTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "thingslink_edge_local_rules_triggered_total",
			Help: "Total deterministic local rule triggers executed on the edge node.",
		}),
		ConfigDrift: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "thingslink_edge_config_drift",
			Help: "1 when cloud sync-manifest reports a newer config version/digest than local SQLite, 0 when synchronized.",
		}, []string{"config_type"}),
		ConnectorsActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_connectors_active",
			Help: "Number of active L2 southbound connectors currently running in ConnectorHub.",
		}),
		ConnectorPollsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_connector_polls_total",
			Help: "Total L2 connector acquisition outcomes by connector type and status (ok|error|stale_dropped).",
		}, []string{"type", "status"}),
		ConnectorErrorsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_connector_errors_total",
			Help: "Total L2 connector errors by connector type and low-cardinality error code.",
		}, []string{"type", "code"}),
		TelemetryFilteredOutTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "thingslink_edge_telemetry_filtered_out_total",
			Help: "Cumulative telemetry samples suppressed by EDGE_FILTER_POLICY before cloud upload.",
		}),
		DiscoveryScansTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_discovery_scans_total",
			Help: "Total controlled low-frequency southbound discovery scan cycles by protocol and status.",
		}, []string{"protocol", "status"}),
		DiscoveredDevicesReportedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_discovered_devices_reported_total",
			Help: "Total discovered candidate devices enqueued to up/edge/discovery by protocol.",
		}, []string{"protocol"}),
		LANBrokerClients: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_lan_broker_clients",
			Help: "Number of currently authenticated LAN sub-device sessions connected to the embedded MQTT broker.",
		}),
		LANBrokerAuthTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_lan_broker_auth_total",
			Help: "Total LAN broker/HTTP proxy PBKDF2 authentication attempts by result (ok|denied|rate_limited).",
		}, []string{"result"}),
		BackfillHTTPBatchesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_backfill_http_batches_total",
			Help: "Total HTTPS gzip backfill batch attempts by result (ok|fallback_mqtt|error).",
		}, []string{"result"}),
		LocalAlarmsActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "thingslink_edge_local_alarms_active",
			Help: "Current number of ACTIVE stateful edge local alarms persisted in SQLite.",
		}),
		SandboxExecutionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_sandbox_executions_total",
			Help: "Total offline codec sandbox invocations by engine (wasm|js) and result (ok|timeout|error|rejected).",
		}, []string{"engine", "result"}),
		MTLSCertReloadsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "thingslink_edge_mtls_cert_reloads_total",
			Help: "Total ADR 0821 X.509 mTLS certificate hot-reload attempts by result (ok|unchanged|error).",
		}, []string{"result"}),
	}

	reg.MustRegister(
		m.Online,
		m.ControlPendingCount,
		m.ControlPendingBytes,
		m.TelemetryPendingCount,
		m.BufferPendingCount,
		m.BufferPendingBytes,
		m.BufferCapacityBytes,
		m.DroppedTelemetryCount,
		m.DLQEntries,
		m.MQTTReconnectsTotal,
		m.UplinkReceiptsTotal,
		m.ReceiptQueriesTotal,
		m.ClockSkewSeconds,
		m.BusErrorsTotal,
		m.ModbusPollsTotal,
		m.LocalRulesTriggeredTotal,
		m.ConfigDrift,
		m.ConnectorsActive,
		m.ConnectorPollsTotal,
		m.ConnectorErrorsTotal,
		m.TelemetryFilteredOutTotal,
		m.DiscoveryScansTotal,
		m.DiscoveredDevicesReportedTotal,
		m.LANBrokerClients,
		m.LANBrokerAuthTotal,
		m.BackfillHTTPBatchesTotal,
		m.LocalAlarmsActive,
		m.SandboxExecutionsTotal,
		m.MTLSCertReloadsTotal,
	)
	// Initialize labeled series to 0 so /metrics always exports them predictably.
	m.TelemetryPendingCount.WithLabelValues("REALTIME").Set(0)
	m.TelemetryPendingCount.WithLabelValues("BACKFILL").Set(0)
	m.UplinkReceiptsTotal.WithLabelValues("persisted").Add(0)
	m.UplinkReceiptsTotal.WithLabelValues("retryable").Add(0)
	m.UplinkReceiptsTotal.WithLabelValues("permanent").Add(0)
	m.ModbusPollsTotal.WithLabelValues("ok").Add(0)
	m.ModbusPollsTotal.WithLabelValues("error").Add(0)
	m.ModbusPollsTotal.WithLabelValues("stale_dropped").Add(0)
	m.ConfigDrift.WithLabelValues("modbus").Set(0)
	m.ConfigDrift.WithLabelValues("rules").Set(0)
	m.ConfigDrift.WithLabelValues("connectors").Set(0)
	m.ConfigDrift.WithLabelValues("filter").Set(0)
	m.ConnectorsActive.Set(0)
	for _, ct := range []string{
		"MODBUS_RTU", "MODBUS_TCP", "DLT645_2007", "HJ212_2017", "MQTT_BRIDGE", "HTTP_REST",
		"OPC_UA", "SIEMENS_S7", "BACNET_IP", "RAW_SOCKET",
	} {
		m.ConnectorPollsTotal.WithLabelValues(ct, "ok").Add(0)
		m.ConnectorPollsTotal.WithLabelValues(ct, "error").Add(0)
		m.ConnectorPollsTotal.WithLabelValues(ct, "stale_dropped").Add(0)
		m.ConnectorErrorsTotal.WithLabelValues(ct, "none").Add(0)
	}
	for _, proto := range []string{"BACNET_IP", "OPC_UA", "MODBUS_TCP", "SIEMENS_S7"} {
		m.DiscoveryScansTotal.WithLabelValues(proto, "ok").Add(0)
		m.DiscoveryScansTotal.WithLabelValues(proto, "error").Add(0)
		m.DiscoveredDevicesReportedTotal.WithLabelValues(proto).Add(0)
	}
	m.TelemetryFilteredOutTotal.Add(0)
	m.LANBrokerClients.Set(0)
	for _, r := range []string{"ok", "denied", "rate_limited"} {
		m.LANBrokerAuthTotal.WithLabelValues(r).Add(0)
	}
	for _, r := range []string{"ok", "fallback_mqtt", "error"} {
		m.BackfillHTTPBatchesTotal.WithLabelValues(r).Add(0)
	}
	m.LocalAlarmsActive.Set(0)
	for _, eng := range []string{"wasm", "js"} {
		for _, r := range []string{"ok", "timeout", "error", "rejected"} {
			m.SandboxExecutionsTotal.WithLabelValues(eng, r).Add(0)
		}
	}
	for _, r := range []string{"ok", "unchanged", "error"} {
		m.MTLSCertReloadsTotal.WithLabelValues(r).Add(0)
	}
	return m
}

// UpdateQueueStats refreshes all queue watermark gauges from a SQLite QueueStats snapshot.
func (m *Metrics) UpdateQueueStats(st sqlite.QueueStats, capacityBytes int64) {
	m.ControlPendingCount.Set(float64(st.ControlPendingCount))
	m.ControlPendingBytes.Set(float64(st.ControlPendingBytes))
	m.TelemetryPendingCount.WithLabelValues("REALTIME").Set(float64(st.RealtimePendingCount))
	m.TelemetryPendingCount.WithLabelValues("BACKFILL").Set(float64(st.BackfillPendingCount))
	m.BufferPendingCount.Set(float64(st.TelemetryPendingCount))
	m.BufferPendingBytes.Set(float64(st.TelemetryPendingBytes))
	m.BufferCapacityBytes.Set(float64(capacityBytes))
	m.DroppedTelemetryCount.Set(float64(st.DroppedTelemetryCount))
	m.DLQEntries.Set(float64(st.DLQCount))
}

// StatusProvider supplies live runtime status to /healthz and /readyz without exposing secrets.
type StatusProvider func(ctx context.Context) RuntimeProbe

// RuntimeProbe represents safe read-only diagnostic state.
type RuntimeProbe struct {
	Version         string `json:"version"`
	OSArch          string `json:"osArch"`
	LocalReady      bool   `json:"localReady"`
	Online          bool   `json:"online"`
	FSMState        string `json:"fsmState"`
	ClockSkewStatus string `json:"clockSkewStatus"`
	UptimeSeconds   uint64 `json:"uptimeSeconds"`
	DBHealthy       bool   `json:"dbHealthy"`
}

// Server serves loopback-only read-only /healthz, /readyz, and /metrics HTTP endpoints.
type Server struct {
	addr           string
	metricsEnabled bool
	metrics        *Metrics
	probe          StatusProvider

	mu       sync.Mutex
	listener net.Listener
	httpSrv  *http.Server
}

// NewServer constructs a loopback diagnostics server.
func NewServer(listenAddr string, metricsEnabled bool, metrics *Metrics, probe StatusProvider) *Server {
	return &Server{
		addr:           listenAddr,
		metricsEnabled: metricsEnabled,
		metrics:        metrics,
		probe:          probe,
	}
}

// Start binds the loopback TCP listener and starts serving asynchronously.
func (s *Server) Start() (string, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.readOnly(s.handleHealthz))
	mux.HandleFunc("/readyz", s.readOnly(s.handleReadyz))
	if s.metricsEnabled && s.metrics != nil {
		promHandler := promhttp.HandlerFor(s.metrics.Registry, promhttp.HandlerOpts{})
		mux.Handle("/metrics", s.readOnly(promHandler.ServeHTTP))
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", err
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpSrv = srv
	s.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Listener closed or fatal bind issue; logged by caller if needed.
		}
	}()
	return ln.Addr().String(), nil
}

// Shutdown gracefully stops the diagnostics server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpSrv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (s *Server) readOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	p := s.probe(r.Context())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":        "ok",
		"version":       p.Version,
		"osArch":        p.OSArch,
		"uptimeSeconds": p.UptimeSeconds,
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	p := s.probe(r.Context())
	w.Header().Set("Content-Type", "application/json")
	if !p.LocalReady || !p.DBHealthy {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(p)
}

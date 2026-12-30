package observability

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestLoggerRedactsSensitiveKeys(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger("info", "json", &buf)
	logger.Info("auth check",
		"accessToken", "super-secret-value",
		"X-TC-Device-Secret", "another-secret",
		"gatewayKey", "gw-01",
	)
	out := buf.String()
	if strings.Contains(out, "super-secret-value") || strings.Contains(out, "another-secret") {
		t.Fatalf("logger leaked secret value: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "gw-01") {
		t.Fatalf("unexpected log output: %s", out)
	}
}

func TestLoopbackDiagnosticsEndpointsReadOnlyAndMetrics(t *testing.T) {
	m := NewMetrics()
	m.Online.Set(1)
	m.MQTTReconnectsTotal.Inc()
	m.UplinkReceiptsTotal.WithLabelValues("persisted").Add(3)
	m.BusErrorsTotal.Add(2)
	m.ModbusPollsTotal.WithLabelValues("ok").Add(4)
	m.LocalRulesTriggeredTotal.Inc()
	m.UpdateQueueStats(sqlite.QueueStats{
		ControlPendingCount:   2,
		TelemetryPendingCount: 5,
		RealtimePendingCount:  1,
		BackfillPendingCount:  4,
		TelemetryPendingBytes: 1024,
		DroppedTelemetryCount: 7,
		DLQCount:              1,
	}, 268435456)

	srv := NewServer("127.0.0.1:0", true, m, func(_ context.Context) RuntimeProbe {
		return RuntimeProbe{
			Version:         "0.1.0-test",
			OSArch:          "linux/arm64",
			LocalReady:      true,
			Online:          true,
			FSMState:        "STEADY_ONLINE",
			ClockSkewStatus: "OK",
			UptimeSeconds:   12,
			DBHealthy:       true,
		}
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	// GET /healthz
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// POST /healthz MUST return 405 Method Not Allowed (read-only).
	postResp, err := http.Post("http://"+addr+"/healthz", "application/json", strings.NewReader("{}"))
	if err != nil || postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz expected 405, got %v err=%v", postResp, err)
	}
	_ = postResp.Body.Close()

	// GET /readyz
	readyResp, err := http.Get("http://" + addr + "/readyz")
	if err != nil || readyResp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz failed: resp=%v err=%v", readyResp, err)
	}
	_ = readyResp.Body.Close()

	// GET /metrics
	metResp, err := http.Get("http://" + addr + "/metrics")
	if err != nil || metResp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics failed: resp=%v err=%v", metResp, err)
	}
	body, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	text := string(body)
	for _, want := range []string{
		"thingslink_edge_online 1",
		"thingslink_edge_buffer_pending_count 5",
		"thingslink_edge_dropped_telemetry_count 7",
		"thingslink_edge_dlq_entries 1",
		"thingslink_edge_mqtt_reconnects_total 1",
		`thingslink_edge_uplink_receipts_total{disposition="persisted"} 3`,
		"thingslink_edge_bus_errors_total 2",
		`thingslink_edge_modbus_polls_total{status="ok"} 4`,
		"thingslink_edge_local_rules_triggered_total 1",
		"thingslink_edge_connectors_active 0",
		`thingslink_edge_connector_polls_total{status="ok",type="DLT645_2007"} 0`,
		`thingslink_edge_connector_polls_total{status="ok",type="OPC_UA"} 0`,
		`thingslink_edge_connector_polls_total{status="ok",type="SIEMENS_S7"} 0`,
		`thingslink_edge_connector_polls_total{status="ok",type="BACNET_IP"} 0`,
		`thingslink_edge_connector_polls_total{status="ok",type="RAW_SOCKET"} 0`,
		`thingslink_edge_connector_errors_total{code="none",type="DLT645_2007"} 0`,
		`thingslink_edge_discovery_scans_total{protocol="BACNET_IP",status="ok"} 0`,
		`thingslink_edge_discovered_devices_reported_total{protocol="OPC_UA"} 0`,
		"thingslink_edge_telemetry_filtered_out_total 0",
		`thingslink_edge_config_drift{config_type="connectors"} 0`,
		`thingslink_edge_config_drift{config_type="filter"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, text)
		}
	}
}

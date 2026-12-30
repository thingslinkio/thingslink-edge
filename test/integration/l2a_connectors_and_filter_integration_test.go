package integration

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/app"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/syncfsm"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/dlt645"
	"github.com/thingslinkio/thingslink-edge/internal/driver/hj212"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

func boolPtr(b bool) *bool { return &b }

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

// TestL2AConnectorsDeadbandLocalAlarmBypassAndOfflineBackfill exercises the full Wave L2-A pipeline:
//   - Remote EDGE_CONNECTORS (DLT645_2007 TCP + HJ212_2017 TCP_SERVER w/ CN=9014 + HTTP_REST POLL + MQTT_BRIDGE)
//   - Remote EDGE_FILTER_POLICY (DEADBAND with bypassOnLocalAlarm=true) + EDGE_LOCAL_RULES (raw unfiltered eval)
//   - Deadband suppression (filteredOutCount persisted in SQLite & exported to Prometheus /metrics & heartbeat)
//   - Local alarm immediate raw bypass even when delta is smaller than deadband threshold
//   - Offline autonomy buffering & reconnect up/batch/backfill delivery.
func TestL2AConnectorsDeadbandLocalAlarmBypassAndOfflineBackfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	secretsDir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "hj212.pw"), []byte("EdgeHjPw2026\n"), 0o600); err != nil {
		t.Fatalf("write hj212.pw: %v", err)
	}

	const (
		projectKey  = "proj-l2a"
		gatewayKey  = "gw-l2a"
		accessToken = "l2a-secret-token-001"
	)

	// 1. Northbound TLS MQTT broker + HTTPS sync-manifest server.
	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte(accessToken), 0o600)

	var (
		receivedMu     sync.Mutex
		configReplies  []envelope.ConfigReplyPayload
		batchItems     []envelope.BatchDeviceItem
		backfillItems  []envelope.BatchDeviceItem
		lastHeartbeat  *envelope.EdgeStatusPayload
		ruleAuditCount atomic.Int32
	)

	broker, brokerURI, err := newTestTLSBroker(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	}, func(b *testMQTTBroker, topic string, payload []byte) {
		switch {
		case strings.HasSuffix(topic, "/up/time/request"):
			var req envelope.TimeRequestPayload
			if json.Unmarshal(payload, &req) == nil {
				rep, _ := json.Marshal(envelope.TimeReplyPayload{
					RequestID:    req.RequestID,
					ServerTimeMs: time.Now().UTC().UnixMilli(),
					ResolutionMs: 1,
				})
				_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownTimeReply), rep)
			}
		case strings.HasSuffix(topic, "/up/config/reply"):
			var rep envelope.ConfigReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				receivedMu.Lock()
				configReplies = append(configReplies, rep)
				receivedMu.Unlock()
			}
		case strings.HasSuffix(topic, "/up/edge/status"):
			var st envelope.EdgeStatusPayload
			if json.Unmarshal(payload, &st) == nil {
				receivedMu.Lock()
				lastHeartbeat = &st
				receivedMu.Unlock()
			}
		case strings.HasSuffix(topic, "/up/edge/rule-executions"):
			ruleAuditCount.Add(1)
		case strings.HasSuffix(topic, "/up/batch/report"), strings.HasSuffix(topic, "/up/batch/backfill"):
			var batch envelope.BatchUplinkPayload
			if json.Unmarshal(payload, &batch) == nil {
				isBackfill := strings.HasSuffix(topic, "/up/batch/backfill")
				receivedMu.Lock()
				for _, item := range batch.Devices {
					if isBackfill {
						backfillItems = append(backfillItems, item)
					} else {
						batchItems = append(batchItems, item)
					}
					rcpt, _ := json.Marshal(envelope.UplinkReceiptPayload{
						MessageID:    item.MessageID,
						ModelVersion: item.ModelVersion,
						Kind:         envelope.ReceiptKindProperty,
						Status:       envelope.ReceiptStatusPersisted,
					})
					go func(r []byte) {
						_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownUplinkReceipt), r)
					}(rcpt)
				}
				receivedMu.Unlock()
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestTLSBroker: %v", err)
	}
	defer broker.Close()

	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(envelope.SyncManifest{
			ServerTime:          envelope.FormatRFC3339UTC(now),
			ServerTimeMs:        now.UnixMilli(),
			EdgeProtocolVersion: 2,
			TopologyRevision:    "4",
		})
	}))
	httpsSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	// 2. Start 4 simulated southbound devices:
	// (a) Simulated DLT645 TCP meter.
	dltLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dlt645 tcp: %v", err)
	}
	defer dltLn.Close()
	go func() {
		for {
			c, err := dltLn.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				buf := make([]byte, 256)
				var acc []byte
				for {
					n, err := nc.Read(buf)
					if n > 0 {
						acc = append(acc, buf[:n]...)
						frames, rem := dlt645.SplitFrames(acc)
						acc = rem
						for _, f := range frames {
							req, decErr := dlt645.Decode(f)
							if decErr != nil || req.ControlCode != dlt645.CtrlReadRequest {
								continue
							}
							reply, _ := dlt645.EncodeReadReplyFrame(req.MeterAddress, req.DIHex, []byte{0x56, 0x34, 0x12, 0x00}, 4)
							_, _ = nc.Write(reply)
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	dltTCPAddr := dltLn.Addr().(*net.TCPAddr)

	// (b) Reserve a loopback port for HJ212 TCP_SERVER.
	hjProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve hj212 port: %v", err)
	}
	hjListenAddr := hjProbe.Addr().String()
	_ = hjProbe.Close()

	// (c) Simulated HTTP/REST LAN controller returning programmable temp sequence:
	//     79.0 (passes first) -> 79.2, 79.4, 79.5 (within 5.0 deadband -> SUPPRESSED!) -> 81.0 (delta=2.0 < 5.0 deadband,
	//     BUT local rule temp > 80 fires & triggers bypassOnLocalAlarm -> IMMEDIATELY UPLOADED!)
	var httpTempVal atomic.Value
	httpTempVal.Store("79.0")
	var httpPollCount atomic.Int32
	httpCtrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := httpPollCount.Add(1)
		val := httpTempVal.Load().(string)
		if n >= 2 && n <= 4 && val == "79.0" {
			val = fmt.Sprintf("79.%d", n)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"temp":%s}`, val)
	}))
	defer httpCtrlSrv.Close()

	// (d) Simulated isolated external LAN MQTT Broker.
	extBroker := startPlainLoopbackMQTTBroker(t)

	// 3. Boot ThingsLink Edge Runtime.
	cfg := config.DefaultConfig()
	cfg.Edge.NodeName = "edge-l2a-it"
	cfg.Edge.DataDir = dir
	cfg.Cloud.MQTTBrokerURI = brokerURI
	cfg.Cloud.HTTPSBaseURL = httpsSrv.URL
	cfg.Cloud.ProjectKey = projectKey
	cfg.Cloud.GatewayKey = gatewayKey
	cfg.Cloud.Auth.Mode = config.AuthModeToken
	cfg.Cloud.Auth.AccessTokenFile = tokPath
	cfg.Cloud.TLS.CACertFile = caPath
	cfg.Cloud.HeartbeatIntervalSec = 1
	cfg.Cloud.Reconnect.InitialBackoffMs = 100
	cfg.Cloud.Reconnect.MaxBackoffMs = 200
	cfg.Storage.SQLitePath = filepath.Join(dir, "edge.db")
	cfg.Observability.ListenAddr = "127.0.0.1:0"

	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	rt, err := app.NewRuntime(ctx, cfg, creds, observability.NewLogger("warn", "json", io.Discard), app.RuntimeOptions{
		PollInterval:        30 * time.Millisecond,
		SecretsBaseDir:      secretsDir,
		RuleRecheckInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Shutdown(shCtx)
	}()

	waitUntil(t, 5*time.Second, func() bool {
		return rt.FSM.State() == syncfsm.StateSteadyOnline
	}, "edge online")

	// 4. Push EDGE_FILTER_POLICY + EDGE_LOCAL_RULES + EDGE_CONNECTORS via northbound down/config.
	filterPolicies := []canonical.FilterPolicy{{
		PolicyID:             "01944000-0000-7000-8000-000000000501",
		DefinitionVersion:    1,
		Name:                 "控制器温度死区过滤",
		Enabled:              true,
		SubDeviceKey:         "http_ctrl",
		PropertyKey:          "temp",
		Mode:                 "DEADBAND",
		DeadbandAbs:          strPtr("5.0"),
		MaxSilenceIntervalMs: intPtr(600000),
		BypassOnLocalAlarm:   true,
	}}
	fpDigest, err := canonical.FilterPolicyDigest(1, filterPolicies)
	if err != nil {
		t.Fatalf("FilterPolicyDigest: %v", err)
	}
	fpPayload, _ := canonical.FilterPolicyPayloadJSON(1, fpDigest, filterPolicies)

	localRules := []canonical.LocalRule{{
		RuleID:            "01944000-0000-7000-8000-000000000601",
		DefinitionVersion: 1,
		Name:              "高温本地紧急告警",
		Enabled:           true,
		ConditionLogic:    "ALL",
		Conditions: []canonical.LocalRuleCondition{{
			SourceSubDeviceKey: "http_ctrl",
			PropertyKey:        "temp",
			Operator:           "GT",
			ValueType:          "NUMBER",
			Threshold:          "80",
		}},
		DurationSeconds: 0,
		CooldownSeconds: 60,
		Actions: []canonical.LocalRuleAction{{
			ActionType:      "EMIT_LOCAL_ALARM",
			Severity:        strPtr("CRITICAL"),
			AlarmCode:       strPtr("OVER_TEMP"),
			MessageTemplate: strPtr("Temp {{temp}} exceeded 80"),
		}},
	}}
	ruleDigest, err := canonical.LocalRulesDigest(1, localRules)
	if err != nil {
		t.Fatalf("LocalRulesDigest: %v", err)
	}
	rulePayload, _ := canonical.LocalRulesPayloadJSON(1, ruleDigest, localRules)

	connectors := []canonical.Connector{
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000701",
			ConnectorType:     "DLT645_2007",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "电表TCP透传",
			PollIntervalMs:    250,
			Endpoint: canonical.ConnectorEndpoint{
				Transport:     strPtr("TCP"),
				Host:          strPtr("127.0.0.1"),
				Port:          intPtr(dltTCPAddr.Port),
				PreambleBytes: intPtr(4),
				TimeoutMs:     intPtr(1000),
			},
			Mappings: []canonical.ConnectorMapping{{
				SubDeviceKey: "dlt_meter",
				PropertyKey:  "energy_kwh",
				ModelVersion: strPtr("1.0.0"),
				MeterAddress: strPtr("000000000123"),
				DIHex:        strPtr("00010000"),
			}},
		},
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000702",
			ConnectorType:     "HJ212_2017",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "环保数采仪",
			PollIntervalMs:    0,
			Endpoint: canonical.ConnectorEndpoint{
				Mode:       strPtr("TCP_SERVER"),
				ListenAddr: strPtr(hjListenAddr),
				MN:         strPtr("SITE_L2A_01"),
				SecretRef:  strPtr("file:/etc/thingslink-edge/secrets/hj212.pw"),
				AutoAck:    boolPtr(true),
			},
			Mappings: []canonical.ConnectorMapping{{
				SubDeviceKey: "hj_station",
				PropertyKey:  "water_ph",
				ModelVersion: strPtr("1.0.0"),
				FactorCode:   strPtr("w01001"),
				MetricSuffix: strPtr("Rtd"),
			}},
		},
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000703",
			ConnectorType:     "HTTP_REST",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "HTTP内网控制器",
			PollIntervalMs:    200,
			Endpoint: canonical.ConnectorEndpoint{
				Mode:      strPtr("POLL"),
				URL:       strPtr(httpCtrlSrv.URL),
				Method:    strPtr("GET"),
				TimeoutMs: intPtr(1500),
			},
			Mappings: []canonical.ConnectorMapping{{
				SubDeviceKey: "http_ctrl",
				PropertyKey:  "temp",
				ModelVersion: strPtr("1.0.0"),
				Converters: []canonical.ConverterStep{
					{ConverterType: "JSON_PATH", Expression: strPtr("$.temp")},
				},
			}},
		},
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000704",
			ConnectorType:     "MQTT_BRIDGE",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "外部LAN-MQTT桥接",
			PollIntervalMs:    0,
			Endpoint: canonical.ConnectorEndpoint{
				BrokerURI:         strPtr("tcp://" + extBroker.Addr()),
				AllowLanPlaintext: boolPtr(true),
				QoS:               intPtr(1),
			},
			Mappings: []canonical.ConnectorMapping{{
				SubDeviceKey: "ext_mqtt_dev",
				PropertyKey:  "vibration",
				ModelVersion: strPtr("1.0.0"),
				SourceTopic:  strPtr("plant/+/vib"),
				Converters: []canonical.ConverterStep{
					{ConverterType: "JSON_PATH", Expression: strPtr("$.v")},
				},
			}},
		},
	}
	connDigest, err := canonical.ConnectorsDigest(1, connectors)
	if err != nil {
		t.Fatalf("ConnectorsDigest: %v", err)
	}
	connPayload, _ := canonical.ConnectorsPayloadJSON(1, connDigest, connectors)

	downConfigTopic := envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownConfig)
	for _, raw := range []string{fpPayload, rulePayload, connPayload} {
		if err := broker.PublishDownlink(downConfigTopic, []byte(raw)); err != nil {
			t.Fatalf("PublishDownlink config: %v", err)
		}
	}

	// Wait for all 3 configs to be APPLIED & all 4 connectors running.
	waitUntil(t, 5*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		applied := map[string]bool{}
		for _, r := range configReplies {
			if r.Status == envelope.ConfigStatusApplied {
				applied[r.ConfigType] = true
			}
		}
		return applied[canonical.FilterPolicyConfigType] &&
			applied[canonical.LocalRulesConfigType] &&
			applied[canonical.ConnectorsConfigType] &&
			rt.Connectors.ActiveCount() == 4
	}, "all 3 L2/L1 configs APPLIED and 4 connectors active")

	// 5. Send HJ 212 frame to edge TCP_SERVER and assert CN=9014 ack is received!
	hjConn, err := net.DialTimeout("tcp", hjListenAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial hj212 server: %v", err)
	}
	defer hjConn.Close()
	hjFrame, _ := hj212.WrapFrame("QN=20261230110000123;ST=32;CN=2011;PW=EdgeHjPw2026;MN=SITE_L2A_01;Flag=5;CP=&&w01001-Rtd=7.25&&")
	if _, err := hjConn.Write([]byte(hjFrame)); err != nil {
		t.Fatalf("write hj212 frame: %v", err)
	}
	_ = hjConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	ackLine, err := bufio.NewReader(hjConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read HJ212 CN=9014 ack: %v", err)
	}
	ackDec, err := hj212.Decode([]byte(ackLine))
	if err != nil || ackDec.CN != "9014" || ackDec.CPScalars["QN"] != "20261230110000123" {
		t.Fatalf("expected valid CN=9014 ack, got %q (%v)", ackLine, err)
	}

	// Publish telemetry on external MQTT bridge while online.
	extBroker.Publish("plant/line1/vib", []byte(`{"v":14.2}`))

	// Wait until DLT645, HJ212, MQTT_BRIDGE, and initial HTTP 79.0 are uploaded AND deadband has filtered >= 2 samples.
	waitUntil(t, 6*time.Second, func() bool {
		receivedMu.Lock()
		seen := map[string]bool{}
		for _, item := range batchItems {
			seen[item.DeviceKey] = true
		}
		receivedMu.Unlock()
		return seen["dlt_meter"] && seen["hj_station"] && seen["http_ctrl"] && seen["ext_mqtt_dev"] &&
			rt.Filter.FilteredOutCount() >= 2
	}, "all 4 connectors reported and deadband filtered noise")

	// 6. Trigger local alarm bypass: move HTTP temp from 79.0 -> 81.0 (delta=2.0 < deadbandAbs=5.0!).
	// Deadband alone would suppress 81.0, but local rule (temp > 80) consumes unfiltered 81.0,
	// triggers EMIT_LOCAL_ALARM, and OnLocalAlarmBypass immediately forces 81.0 upload!
	httpTempVal.Store("81.0")
	waitUntil(t, 5*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		for _, item := range batchItems {
			if item.DeviceKey == "http_ctrl" && strings.Contains(string(item.Payload), "81") {
				return ruleAuditCount.Load() >= 1
			}
		}
		return false
	}, "local alarm rule triggered on raw 81.0 and bypassed deadband filter immediately")

	// 7. Offline autonomy & reconnect backfill via external MQTT bridge:
	// Temporarily drop northbound connections and emit a distinct value on extBroker while offline.
	broker.DropConnections()
	waitUntil(t, 3*time.Second, func() bool {
		return !rt.FSM.IsOnline()
	}, "edge transitioned offline")

	extBroker.Publish("plant/line1/vib", []byte(`{"v":99.9}`))

	// Wait for reconnect + up/batch/backfill delivery containing 99.9 (or realtime if reconnected fast, verify persisted in cloud).
	waitUntil(t, 8*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		for _, item := range backfillItems {
			if item.DeviceKey == "ext_mqtt_dev" && strings.Contains(string(item.Payload), "99.9") {
				return true
			}
		}
		for _, item := range batchItems {
			if item.DeviceKey == "ext_mqtt_dev" && strings.Contains(string(item.Payload), "99.9") {
				return true
			}
		}
		return false
	}, "offline mqtt bridge sample delivered after reconnect")

	// 8. Verify heartbeat carries L2 fields & /metrics exports L2 Prometheus metrics.
	waitUntil(t, 5*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		return lastHeartbeat != nil &&
			lastHeartbeat.AppliedConnectorsVersion == 1 &&
			lastHeartbeat.AppliedFilterPolicyVersion == 1 &&
			lastHeartbeat.ActiveConnectorCount == 4 &&
			lastHeartbeat.FilteredOutCount >= 2
	}, "heartbeat reports L2 applied versions, activeConnectorCount=4, and filteredOutCount>=2")

	resp, err := http.Get("http://" + rt.ObservabilityAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	mText := string(metricsBody)
	for _, want := range []string{
		"thingslink_edge_connectors_active 4",
		"thingslink_edge_connector_polls_total",
		"thingslink_edge_telemetry_filtered_out_total",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, mText)
		}
	}
}

// TestL2ASyncAlarmBypassModelVersionNoDoubleReportAndNoSpuriousFilterCount verifies:
//   - Sub-device configured with modelVersion="2.3.0" carries "2.3.0" on local-alarm bypass (not hardcoded "1.0.0")
//   - Both DEADBAND and PASSTHROUGH policies enqueue EXACTLY 1 telemetry record on synchronous trigger (no double report)
//   - DEADBAND filteredOutCount is NOT spuriously incremented by the synchronously bypassed sample.
func TestL2ASyncAlarmBypassModelVersionNoDoubleReportAndNoSpuriousFilterCount(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte("bypass-test-token"), 0o600)

	const (
		projectKey = "proj-bypass"
		gatewayKey = "gw-bypass"
	)

	var (
		mu            sync.Mutex
		configReplies []envelope.ConfigReplyPayload
		items         []envelope.BatchDeviceItem
	)
	broker, brokerURI, err := newTestTLSBroker(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	}, func(b *testMQTTBroker, topic string, payload []byte) {
		switch {
		case strings.HasSuffix(topic, "/up/time/request"):
			var req envelope.TimeRequestPayload
			if json.Unmarshal(payload, &req) == nil {
				rep, _ := json.Marshal(envelope.TimeReplyPayload{
					RequestID: req.RequestID, ServerTimeMs: time.Now().UTC().UnixMilli(), ResolutionMs: 1,
				})
				_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownTimeReply), rep)
			}
		case strings.HasSuffix(topic, "/up/config/reply"):
			var rep envelope.ConfigReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				mu.Lock()
				configReplies = append(configReplies, rep)
				mu.Unlock()
			}
		case strings.HasSuffix(topic, "/up/batch/report"), strings.HasSuffix(topic, "/up/batch/backfill"):
			var batch envelope.BatchUplinkPayload
			if json.Unmarshal(payload, &batch) == nil {
				mu.Lock()
				for _, item := range batch.Devices {
					items = append(items, item)
					rcpt, _ := json.Marshal(envelope.UplinkReceiptPayload{
						MessageID: item.MessageID, ModelVersion: item.ModelVersion,
						Kind: envelope.ReceiptKindProperty, Status: envelope.ReceiptStatusPersisted,
					})
					go func(r []byte) {
						_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownUplinkReceipt), r)
					}(rcpt)
				}
				mu.Unlock()
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestTLSBroker: %v", err)
	}
	defer broker.Close()

	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(envelope.SyncManifest{
			ServerTime:          envelope.FormatRFC3339UTC(now),
			ServerTimeMs:        now.UnixMilli(),
			EdgeProtocolVersion: 2,
			TopologyRevision:    "1",
		})
	}))
	httpsSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	extBroker := startPlainLoopbackMQTTBroker(t)

	cfg := config.DefaultConfig()
	cfg.Edge.NodeName = "edge-l2a-bypass"
	cfg.Edge.DataDir = dir
	cfg.Cloud.MQTTBrokerURI = brokerURI
	cfg.Cloud.HTTPSBaseURL = httpsSrv.URL
	cfg.Cloud.ProjectKey = projectKey
	cfg.Cloud.GatewayKey = gatewayKey
	cfg.Cloud.Auth.Mode = config.AuthModeToken
	cfg.Cloud.Auth.AccessTokenFile = tokPath
	cfg.Cloud.TLS.CACertFile = caPath
	cfg.Cloud.HeartbeatIntervalSec = 10
	cfg.Storage.SQLitePath = filepath.Join(dir, "edge.db")
	cfg.Observability.ListenAddr = "127.0.0.1:0"

	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	rt, err := app.NewRuntime(ctx, cfg, creds, observability.NewLogger("warn", "json", io.Discard), app.RuntimeOptions{
		PollInterval:        25 * time.Millisecond,
		RuleRecheckInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Shutdown(shCtx)
	}()

	waitUntil(t, 5*time.Second, func() bool {
		return rt.FSM.State() == syncfsm.StateSteadyOnline
	}, "edge online")

	// Configure 2 sub-devices both bound to modelVersion="2.3.0":
	//   - dev_deadband: DEADBAND(deadbandAbs=5.0, bypassOnLocalAlarm=true)
	//   - dev_pass:     PASSTHROUGH(bypassOnLocalAlarm=true)
	filterPolicies := []canonical.FilterPolicy{
		{
			PolicyID:             "01944000-0000-7000-8000-000000000801",
			DefinitionVersion:    1,
			Name:                 "死区旁路验证",
			Enabled:              true,
			SubDeviceKey:         "dev_deadband",
			PropertyKey:          "temp",
			Mode:                 "DEADBAND",
			DeadbandAbs:          strPtr("5.0"),
			MaxSilenceIntervalMs: intPtr(600000),
			BypassOnLocalAlarm:   true,
		},
		{
			PolicyID:           "01944000-0000-7000-8000-000000000802",
			DefinitionVersion:  1,
			Name:               "透传旁路去重验证",
			Enabled:            true,
			SubDeviceKey:       "dev_pass",
			PropertyKey:        "temp",
			Mode:               "PASSTHROUGH",
			BypassOnLocalAlarm: true,
		},
	}
	fpDigest, _ := canonical.FilterPolicyDigest(1, filterPolicies)
	fpPayload, _ := canonical.FilterPolicyPayloadJSON(1, fpDigest, filterPolicies)

	localRules := []canonical.LocalRule{
		{
			RuleID:            "01944000-0000-7000-8000-000000000811",
			DefinitionVersion: 1,
			Name:              "死区设备高温触发",
			Enabled:           true,
			ConditionLogic:    "ALL",
			Conditions: []canonical.LocalRuleCondition{{
				SourceSubDeviceKey: "dev_deadband", PropertyKey: "temp",
				Operator: "GT", ValueType: "NUMBER", Threshold: "80",
			}},
			DurationSeconds: 0,
			CooldownSeconds: 60,
			Actions: []canonical.LocalRuleAction{{
				ActionType: "EMIT_LOCAL_ALARM", Severity: strPtr("CRITICAL"),
				AlarmCode: strPtr("DB_ALARM"), MessageTemplate: strPtr("temp={{temp}}"),
			}},
		},
		{
			RuleID:            "01944000-0000-7000-8000-000000000812",
			DefinitionVersion: 1,
			Name:              "透传设备高温触发",
			Enabled:           true,
			ConditionLogic:    "ALL",
			Conditions: []canonical.LocalRuleCondition{{
				SourceSubDeviceKey: "dev_pass", PropertyKey: "temp",
				Operator: "GT", ValueType: "NUMBER", Threshold: "80",
			}},
			DurationSeconds: 0,
			CooldownSeconds: 60,
			Actions: []canonical.LocalRuleAction{{
				ActionType: "EMIT_LOCAL_ALARM", Severity: strPtr("CRITICAL"),
				AlarmCode: strPtr("PASS_ALARM"), MessageTemplate: strPtr("temp={{temp}}"),
			}},
		},
	}
	ruleDigest, _ := canonical.LocalRulesDigest(1, localRules)
	rulePayload, _ := canonical.LocalRulesPayloadJSON(1, ruleDigest, localRules)

	connectors := []canonical.Connector{{
		ConnectorID:       "01944000-0000-7000-8000-000000000821",
		ConnectorType:     "MQTT_BRIDGE",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "双策略模型版本桥接",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			BrokerURI:         strPtr("tcp://" + extBroker.Addr()),
			AllowLanPlaintext: boolPtr(true),
			QoS:               intPtr(1),
		},
		Mappings: []canonical.ConnectorMapping{
			{
				SubDeviceKey: "dev_deadband",
				PropertyKey:  "temp",
				ModelVersion: strPtr("2.3.0"),
				SourceTopic:  strPtr("test/deadband/temp"),
				Converters:   []canonical.ConverterStep{{ConverterType: "JSON_PATH", Expression: strPtr("$.temp")}},
			},
			{
				SubDeviceKey: "dev_pass",
				PropertyKey:  "temp",
				ModelVersion: strPtr("2.3.0"),
				SourceTopic:  strPtr("test/pass/temp"),
				Converters:   []canonical.ConverterStep{{ConverterType: "JSON_PATH", Expression: strPtr("$.temp")}},
			},
		},
	}}
	connDigest, _ := canonical.ConnectorsDigest(1, connectors)
	connPayload, _ := canonical.ConnectorsPayloadJSON(1, connDigest, connectors)

	downTopic := envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownConfig)
	for _, raw := range []string{fpPayload, rulePayload, connPayload} {
		if err := broker.PublishDownlink(downTopic, []byte(raw)); err != nil {
			t.Fatalf("PublishDownlink: %v", err)
		}
	}

	waitUntil(t, 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		applied := map[string]bool{}
		for _, r := range configReplies {
			if r.Status == envelope.ConfigStatusApplied {
				applied[r.ConfigType] = true
			}
		}
		return applied[canonical.FilterPolicyConfigType] &&
			applied[canonical.LocalRulesConfigType] &&
			applied[canonical.ConnectorsConfigType] &&
			rt.Connectors.ActiveCount() == 1
	}, "configs applied and bridge active")

	// Give external MQTT client a brief moment to complete SUBSCRIBE on mini broker.
	time.Sleep(150 * time.Millisecond)

	// 1. DEADBAND baseline 79.0 (passes) -> 79.5 (filtered, filteredOutCount=1) -> 81.0 (delta=2.0 < 5.0,
	//    local rule fires synchronously -> bypassed ONCE with modelVersion="2.3.0", filteredOutCount MUST stay 1!).
	extBroker.Publish("test/deadband/temp", []byte(`{"temp":79.0}`))
	waitUntil(t, 3*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, it := range items {
			if it.DeviceKey == "dev_deadband" && strings.Contains(string(it.Payload), "79") {
				return true
			}
		}
		return false
	}, "dev_deadband baseline 79.0")

	extBroker.Publish("test/deadband/temp", []byte(`{"temp":79.5}`))
	waitUntil(t, 3*time.Second, func() bool {
		return rt.Filter.FilteredOutCount() == 1
	}, "dev_deadband noise 79.5 filteredOutCount==1")

	extBroker.Publish("test/deadband/temp", []byte(`{"temp":81.0}`))
	waitUntil(t, 3*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, it := range items {
			if it.DeviceKey == "dev_deadband" && strings.Contains(string(it.Payload), "81") {
				return true
			}
		}
		return false
	}, "dev_deadband 81.0 bypassed")

	// 2. PASSTHROUGH trigger 82.0 -> local rule fires synchronously -> MUST enqueue EXACTLY ONCE with modelVersion="2.3.0"!
	extBroker.Publish("test/pass/temp", []byte(`{"temp":82.0}`))
	waitUntil(t, 3*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, it := range items {
			if it.DeviceKey == "dev_pass" && strings.Contains(string(it.Payload), "82") {
				return true
			}
		}
		return false
	}, "dev_pass 82.0 bypassed")

	// Allow any spurious duplicate enqueue time to drain if the bug existed.
	time.Sleep(250 * time.Millisecond)

	mu.Lock()
	var deadband81, pass82 []envelope.BatchDeviceItem
	for _, it := range items {
		if it.DeviceKey == "dev_deadband" && strings.Contains(string(it.Payload), "81") {
			deadband81 = append(deadband81, it)
		}
		if it.DeviceKey == "dev_pass" && strings.Contains(string(it.Payload), "82") {
			pass82 = append(pass82, it)
		}
	}
	mu.Unlock()

	if len(deadband81) != 1 {
		t.Fatalf("expected exactly 1 telemetry item for dev_deadband 81.0 (no double-report), got %d: %+v", len(deadband81), deadband81)
	}
	if deadband81[0].ModelVersion != "2.3.0" {
		t.Fatalf("expected dev_deadband bypassed modelVersion=2.3.0, got %q", deadband81[0].ModelVersion)
	}
	if len(pass82) != 1 {
		t.Fatalf("expected exactly 1 telemetry item for dev_pass 82.0 (no double-report), got %d: %+v", len(pass82), pass82)
	}
	if pass82[0].ModelVersion != "2.3.0" {
		t.Fatalf("expected dev_pass bypassed modelVersion=2.3.0, got %q", pass82[0].ModelVersion)
	}
	if got := rt.Filter.FilteredOutCount(); got != 1 {
		t.Fatalf("expected filteredOutCount to remain 1 (bypassed sample must not be counted as filtered), got %d", got)
	}
}

type plainMQTTBroker struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func startPlainLoopbackMQTTBroker(t *testing.T) *plainMQTTBroker {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen plain mqtt: %v", err)
	}
	b := &plainMQTTBroker{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.conns = append(b.conns, c)
			b.mu.Unlock()
			go func(nc net.Conn) {
				defer nc.Close()
				r := bufio.NewReader(nc)
				for {
					hdr, err := r.ReadByte()
					if err != nil {
						return
					}
					rem, err := readVarInt(r)
					if err != nil {
						return
					}
					body := make([]byte, rem)
					if _, err := io.ReadFull(r, body); err != nil {
						return
					}
					switch hdr >> 4 {
					case 1:
						_, _ = nc.Write([]byte{0x20, 0x02, 0x00, 0x00})
					case 8:
						if len(body) >= 2 {
							topicCount := 0
							for pos := 2; pos+2 <= len(body); {
								tLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
								pos += 2 + tLen + 1 // length + topic + QoS byte
								topicCount++
							}
							if topicCount == 0 {
								topicCount = 1
							}
							ack := make([]byte, 0, 4+topicCount)
							ack = append(ack, 0x90, byte(2+topicCount), body[0], body[1])
							for i := 0; i < topicCount; i++ {
								ack = append(ack, 0x00)
							}
							_, _ = nc.Write(ack)
						}
					case 12:
						_, _ = nc.Write([]byte{0xD0, 0x00})
					case 14:
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		b.mu.Lock()
		for _, c := range b.conns {
			_ = c.Close()
		}
		b.mu.Unlock()
	})
	return b
}

func (b *plainMQTTBroker) Addr() string { return b.ln.Addr().String() }

func (b *plainMQTTBroker) Publish(topic string, payload []byte) {
	var body []byte
	tl := make([]byte, 2)
	binary.BigEndian.PutUint16(tl, uint16(len(topic)))
	body = append(body, tl...)
	body = append(body, []byte(topic)...)
	body = append(body, payload...)
	pkt := appendVarInt([]byte{0x30}, len(body))
	pkt = append(pkt, body...)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_, _ = c.Write(pkt)
	}
}

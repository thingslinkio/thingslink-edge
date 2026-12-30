package integration

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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

	pahomqtt "github.com/eclipse/paho.mqtt.golang"
	"golang.org/x/crypto/pbkdf2"

	"github.com/thingslinkio/thingslink-edge/internal/app"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func makePBKDF2CredView(credID, plainSecret string, expiresAt *string) envelope.LocalCredentialHashView {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	derived := pbkdf2.Key([]byte(plainSecret), salt, 100000, 32, sha256.New)
	prefix := plainSecret
	if len(prefix) > 15 {
		prefix = prefix[:15]
	}
	return envelope.LocalCredentialHashView{
		CredentialID:     credID,
		CredentialPrefix: prefix,
		HashAlgorithm:    "PBKDF2_HMAC_SHA256",
		HashIterations:   100000,
		SaltB64:          base64.StdEncoding.EncodeToString(salt),
		SecretHashB64:    base64.StdEncoding.EncodeToString(derived),
		ExpiresAt:        expiresAt,
	}
}

func TestL2CFullChainSnapshotsLANBrokerTSLShadowAlarmsAndGzipBackfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "edge-l2c.db")

	const (
		projectKey   = "proj-l2c"
		gatewayKey   = "gw-l2c"
		accessToken  = "l2c-gw-secret-token-001"
		subDeviceKey = "esp32-01"
		lanSecret    = "tlelc1.esp32LanSecretValue000001"
	)

	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte(accessToken), 0o600)

	// Pre-seed SQLite with 1 local alarm rule (temp > 80 -> EMIT_LOCAL_ALARM OVER_TEMP) and 2 offline BACKFILL items.
	seedStore, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath, MaxBufferBytes: 2 * 1024 * 1024, MaxDLQEntries: 100})
	if err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}
	sevWarn := "WARN"
	alarmCode := "OVER_TEMP"
	msgTmpl := "temp high {{temp}}"
	localRules := []canonical.LocalRule{{
		RuleID:            "01944000-0000-7000-8000-000000000701",
		DefinitionVersion: 1,
		Name:              "high-temp-guard",
		Enabled:           true,
		ConditionLogic:    "ALL",
		DurationSeconds:   0,
		CooldownSeconds:   0,
		Conditions: []canonical.LocalRuleCondition{{
			SourceSubDeviceKey: subDeviceKey,
			PropertyKey:        "temp",
			Operator:           "GT",
			ValueType:          "NUMBER",
			Threshold:          "80",
		}},
		Actions: []canonical.LocalRuleAction{{
			ActionType:      "EMIT_LOCAL_ALARM",
			Severity:        &sevWarn,
			AlarmCode:       &alarmCode,
			MessageTemplate: &msgTmpl,
		}},
	}}
	rulesDigest, err := canonical.LocalRulesDigest(1, localRules)
	if err != nil {
		t.Fatalf("LocalRulesDigest: %v", err)
	}
	rulesPayload, _ := json.Marshal(map[string]any{
		"configType": canonical.LocalRulesConfigType,
		"version":    1,
		"rules":      localRules,
	})
	_ = seedStore.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.LocalRulesConfigType, Version: 1, Digest: rulesDigest, PayloadJSON: rulesPayload,
	})

	now := time.Now().UTC()
	bfID1, _ := envelope.NewUUIDv7At(now.Add(-5 * time.Second))
	bfID2, _ := envelope.NewUUIDv7At(now.Add(-4 * time.Second))
	for _, id := range []string{bfID1, bfID2} {
		if _, _, err := seedStore.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
			MessageID: id, SubDeviceKey: subDeviceKey, ModelVersion: "1.0.0",
			OccurredAtMs: now.Add(-4 * time.Second).UnixMilli(),
			DeliveryMode: envelope.DeliveryModeBackfill,
			PayloadBytes: []byte(`{"temp":21.5}`),
		}); err != nil {
			t.Fatalf("seed backfill: %v", err)
		}
	}
	_ = seedStore.Close()

	// Cloud state behind :8081 HTTPS mock
	var cloudMu sync.Mutex
	credActive := true
	topoRev := "1"
	credRev := "1"
	topoETag := `"sha256:topo-v1"`
	var topo304Count atomic.Int32
	var gzipBackfillItems []string
	credView := makePBKDF2CredView("cred-esp32-1", lanSecret, nil)

	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case envelope.SyncManifestPath():
			cloudMu.Lock()
			curTopoRev := topoRev
			curCredRev := credRev
			cloudMu.Unlock()
			now := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(envelope.SyncManifest{
				EdgeProtocolVersion:      3,
				ServerTime:               envelope.FormatRFC3339UTC(now),
				ServerTimeMs:             now.UnixMilli(),
				TopologyRevision:         curTopoRev,
				LocalRulesVersion:        1,
				LocalRulesDigest:         &rulesDigest,
				LocalCredentialsRevision: curCredRev,
				ThingModelsRevision:      "1",
				DesiredShadowRevision:    "1",
			})

		case envelope.TopologySnapshotPath():
			cloudMu.Lock()
			curETag := topoETag
			curTopoRev := topoRev
			isActive := credActive
			cloudMu.Unlock()
			if r.Header.Get("If-None-Match") == curETag {
				topo304Count.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", curETag)
			var creds []envelope.LocalCredentialHashView
			if isActive {
				creds = []envelope.LocalCredentialHashView{credView}
			}
			_ = json.NewEncoder(w).Encode(envelope.TopologySnapshot{
				GatewayID:        "gw-id-l2c",
				TopologyRevision: curTopoRev,
				SubDevices: []envelope.TopologySubDeviceItem{{
					SubDeviceID:      "sd-esp32-01",
					SubDeviceKey:     subDeviceKey,
					DeviceTypeID:     "dt-esp32",
					ModelVersion:     "1.0.0",
					Enabled:          true,
					LocalCredentials: creds,
				}},
			})

		case envelope.ThingModelsSnapshotPath():
			if r.Header.Get("If-None-Match") == `"sha256:tm-v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"sha256:tm-v1"`)
			_ = json.NewEncoder(w).Encode(envelope.ThingModelsSnapshot{
				GatewayID: "gw-id-l2c",
				Models: []envelope.ThingModelSchemaItem{{
					DeviceTypeID: "dt-esp32",
					TypeKey:      "esp32-hvac",
					ModelVersion: "1.0.0",
					SchemaDigest: "sha256:tm-v1",
					Properties: []envelope.ThingModelPropertyItem{
						{Identifier: "temp", DataType: "DOUBLE", AccessMode: "R", Specs: map[string]any{"minimum": -40.0, "maximum": 120.0}},
						{Identifier: "targetTemp", DataType: "DOUBLE", AccessMode: "RW", Specs: map[string]any{"minimum": 10.0, "maximum": 40.0}},
					},
				}},
			})

		case envelope.ShadowsSnapshotPath():
			if r.Header.Get("If-None-Match") == `"sha256:sh-v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"sha256:sh-v1"`)
			exp := envelope.FormatRFC3339UTC(time.Now().UTC().Add(1 * time.Hour))
			_ = json.NewEncoder(w).Encode(envelope.GatewayShadowsSnapshot{
				GatewayID: "gw-id-l2c",
				Shadows: []envelope.SubDeviceDesiredShadowItem{{
					SubDeviceID:    "sd-esp32-01",
					SubDeviceKey:   subDeviceKey,
					DesiredVersion: 5,
					Desired:        json.RawMessage(`{"targetTemp":22.5}`),
					ExpiresAt:      &exp,
				}},
			})

		case envelope.BackfillBatchPath():
			if r.Header.Get("Content-Encoding") != "gzip" {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			gr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer gr.Close()
			raw, _ := io.ReadAll(gr)
			var req envelope.HTTPBackfillBatchRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]envelope.HTTPBackfillItemResult, 0, len(req.Items))
			cloudMu.Lock()
			for _, it := range req.Items {
				gzipBackfillItems = append(gzipBackfillItems, it.MessageID)
				results = append(results, envelope.HTTPBackfillItemResult{
					MessageID: it.MessageID,
					Status:    "PERSISTED",
				})
			}
			cloudMu.Unlock()
			_ = json.NewEncoder(w).Encode(envelope.HTTPBackfillBatchResponse{
				BatchID:    req.BatchID,
				ServerTime: envelope.FormatRFC3339UTC(time.Now().UTC()),
				Results:    results,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	// Cloud TLS MQTTS broker capturing up/edge/alarms & up/batch/realtime
	var mqttMu sync.Mutex
	var alarmItems []envelope.LocalAlarmItem
	var realtimeProps []map[string]any

	brokerTLS := &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	cloudBroker, brokerURI, err := newTestTLSBroker(brokerTLS, func(b *testMQTTBroker, topic string, payload []byte) {
		switch {
		case strings.HasSuffix(topic, "/"+envelope.TopicUpTimeRequest):
			var req envelope.TimeRequestPayload
			_ = json.Unmarshal(payload, &req)
			reply, _ := json.Marshal(envelope.TimeReplyPayload{
				RequestID:    req.RequestID,
				ServerTimeMs: time.Now().UTC().UnixMilli(),
				ResolutionMs: 1,
			})
			_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownTimeReply), reply)

		case strings.HasSuffix(topic, "/"+envelope.TopicUpEdgeAlarms):
			var batch envelope.LocalAlarmBatchPayload
			if err := json.Unmarshal(payload, &batch); err == nil && batch.Validate() == nil {
				mqttMu.Lock()
				alarmItems = append(alarmItems, batch.Items...)
				mqttMu.Unlock()
			}

		case strings.HasSuffix(topic, "/"+envelope.TopicUpBatchReport):
			var batch envelope.BatchUplinkPayload
			if json.Unmarshal(payload, &batch) == nil {
				for _, it := range batch.Devices {
					var p map[string]any
					_ = json.Unmarshal(it.Payload, &p)
					mqttMu.Lock()
					realtimeProps = append(realtimeProps, p)
					mqttMu.Unlock()
					rcpt, _ := json.Marshal(envelope.UplinkReceiptPayload{
						MessageID:    it.MessageID,
						ModelVersion: it.ModelVersion,
						Kind:         "PROPERTY",
						Status:       "PERSISTED",
					})
					_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownUplinkReceipt), rcpt)
				}
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestTLSBroker: %v", err)
	}
	defer cloudBroker.Close()

	cfg := config.DefaultConfig()
	cfg.Edge.NodeName = "edge-l2c-int"
	cfg.Edge.DataDir = dir
	cfg.Cloud.MQTTBrokerURI = brokerURI
	cfg.Cloud.HTTPSBaseURL = httpsSrv.URL
	cfg.Cloud.ProjectKey = projectKey
	cfg.Cloud.GatewayKey = gatewayKey
	cfg.Cloud.Auth.Mode = config.AuthModeToken
	cfg.Cloud.Auth.AccessTokenFile = tokPath
	cfg.Cloud.TLS.CACertFile = caPath
	cfg.Cloud.Reconnect.InitialBackoffMs = 50
	cfg.Cloud.Reconnect.MaxBackoffMs = 150
	cfg.Cloud.HeartbeatIntervalSec = 5
	cfg.Storage.SQLitePath = dbPath
	httpGzipOn := true
	cfg.Backfill.HTTPGzipEnabled = &httpGzipOn
	cfg.LAN.MQTTBroker.Enabled = true
	cfg.LAN.MQTTBroker.ListenAddr = "127.0.0.1:0"
	cfg.LAN.HTTPProxy.Enabled = true
	cfg.LAN.HTTPProxy.ListenAddr = "127.0.0.1:0"
	cfg.TSL.Enabled = true
	cfg.TSL.Mode = config.TSLModeDropInvalidFields
	cfg.Observability.ListenAddr = "127.0.0.1:0"

	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	logger := observability.NewLogger("warn", "json", io.Discard)
	rt, err := app.NewRuntime(ctx, cfg, creds, logger, app.RuntimeOptions{
		PollInterval:            25 * time.Millisecond,
		AlarmMinPublishInterval: 50 * time.Millisecond,
		AlarmPollInterval:       25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = rt.Shutdown(shutCtx)
		cancel()
	}()

	// 1. Wait for STEADY_ONLINE, snapshots synced, and HTTPS gzip backfill drained!
	waitUntilL2C(t, 5*time.Second, func() bool {
		cloudMu.Lock()
		bfCount := len(gzipBackfillItems)
		cloudMu.Unlock()
		return rt.FSM.IsOnline() && bfCount == 2 && rt.LANAuth.CredentialCount() == 1
	}, "expected STEADY_ONLINE, 2 gzip backfill items persisted, and 1 LAN credential loaded")

	// 2. Connect a real Paho LAN sub-device to the embedded Mochi-MQTT Broker.
	// 2a. Wrong password MUST be refused.
	badOpts := pahomqtt.NewClientOptions().
		AddBroker("tcp://" + rt.LANBrokerAddr()).
		SetClientID("lan-bad").
		SetUsername(projectKey + "/" + subDeviceKey).
		SetPassword("tlelc1.wrongpassword0000").
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second)
	badClient := pahomqtt.NewClient(badOpts)
	if tok := badClient.Connect(); tok.Wait() && tok.Error() == nil {
		badClient.Disconnect(50)
		t.Fatal("expected bad LAN credential to be rejected")
	}

	// 2b. Valid tlelc1.* credential succeeds and receives D9 desired shadow on down/shadow/desired!
	shadowCh := make(chan string, 4)
	disconnectedCh := make(chan struct{}, 2)
	lanOpts := pahomqtt.NewClientOptions().
		AddBroker("tcp://" + rt.LANBrokerAddr()).
		SetClientID("lan-esp32-01").
		SetUsername(projectKey + "/" + subDeviceKey).
		SetPassword(lanSecret).
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second).
		SetConnectionLostHandler(func(_ pahomqtt.Client, _ error) {
			select {
			case disconnectedCh <- struct{}{}:
			default:
			}
		})
	lanClient := pahomqtt.NewClient(lanOpts)
	if tok := lanClient.Connect(); !tok.WaitTimeout(3*time.Second) || tok.Error() != nil {
		t.Fatalf("LAN sub-device connect failed: %v", tok.Error())
	}
	defer lanClient.Disconnect(50)

	downShadowTopic := envelope.BuildTopic(projectKey, subDeviceKey, "down/shadow/desired")
	if tok := lanClient.Subscribe(downShadowTopic, 1, func(_ pahomqtt.Client, m pahomqtt.Message) {
		shadowCh <- string(m.Payload())
	}); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("subscribe down/shadow/desired failed: %v", tok.Error())
	}
	// Trigger dispatch explicitly to ensure delivery after subscribe completed.
	_, _ = rt.Shadow.DispatchPendingForDevice(ctx, subDeviceKey)
	select {
	case msg := <-shadowCh:
		if !strings.Contains(msg, `"desiredVersion":5`) || !strings.Contains(msg, `22.5`) {
			t.Fatalf("unexpected desired shadow payload: %s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not receive D9 desired shadow on down/shadow/desired")
	}

	// 3. Local TSL validation drops out-of-range temp=999 while valid targetTemp=22.5 converges shadow!
	upTopic := envelope.BuildTopic(projectKey, subDeviceKey, "up/property/report")
	if tok := lanClient.Publish(upTopic, 1, false, `{"temp":999.0,"targetTemp":22.5}`); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("publish mixed TSL frame failed: %v", tok.Error())
	}
	waitUntilL2C(t, 3*time.Second, func() bool {
		delta, _ := rt.Shadow.PendingDelta(ctx, subDeviceKey, time.Now().UTC())
		return delta == nil
	}, "expected targetTemp=22.5 to locally converge desired shadow")
	if rt.Alarms.ActiveCount() != 0 {
		t.Fatalf("out-of-range temp=999 should have been dropped by TSL and MUST NOT raise alarm")
	}

	// 4. Valid high temp=88.5 triggers stateful ACTIVE alarm -> published on up/edge/alarms!
	if tok := lanClient.Publish(upTopic, 1, false, `{"temp":88.5}`); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("publish high temp failed: %v", tok.Error())
	}
	waitUntilL2C(t, 3*time.Second, func() bool {
		mqttMu.Lock()
		defer mqttMu.Unlock()
		return len(alarmItems) >= 1 && alarmItems[0].ConditionState == "ACTIVE"
	}, "expected ACTIVE stateful local alarm on up/edge/alarms")

	// 5. Recovery temp=24.0 transitions same edgeAlarmId to CLEARED -> published on up/edge/alarms!
	if tok := lanClient.Publish(upTopic, 1, false, `{"temp":24.0}`); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("publish normal temp failed: %v", tok.Error())
	}
	waitUntilL2C(t, 3*time.Second, func() bool {
		mqttMu.Lock()
		defer mqttMu.Unlock()
		return len(alarmItems) >= 2 && alarmItems[1].ConditionState == "CLEARED"
	}, "expected CLEARED stateful local alarm on up/edge/alarms")
	mqttMu.Lock()
	if alarmItems[0].EdgeAlarmID != alarmItems[1].EdgeAlarmID || alarmItems[1].ClearedAt == nil {
		t.Fatalf("expected matching edgeAlarmId and non-nil clearedAt across ACTIVE->CLEARED: %+v", alarmItems)
	}
	mqttMu.Unlock()

	// 6. Verify optional LAN HTTP Proxy accepts valid tlelc1.* auth and rejects bad secret / spoofing.
	proxyURL := "http://" + rt.LANHTTPProxyAddr() + "/lan/v1/sub-devices/" + subDeviceKey + "/properties"
	reqOK, _ := http.NewRequest(http.MethodPost, proxyURL, bytes.NewBufferString(`{"temp":23.1}`))
	reqOK.Header.Set("X-TC-Device-Key", subDeviceKey)
	reqOK.Header.Set("X-TC-Device-Secret", lanSecret)
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil || respOK.StatusCode != http.StatusAccepted {
		t.Fatalf("LAN HTTP proxy valid POST failed: resp=%v err=%v", respOK, err)
	}
	_ = respOK.Body.Close()

	reqBad, _ := http.NewRequest(http.MethodPost, proxyURL, bytes.NewBufferString(`{"temp":23.1}`))
	reqBad.Header.Set("X-TC-Device-Key", subDeviceKey)
	reqBad.Header.Set("X-TC-Device-Secret", "tlelc1.wrongsecret0000")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil || respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("LAN HTTP proxy bad secret expected 401, got %v err=%v", respBad, err)
	}
	_ = respBad.Body.Close()

	spoofURL := "http://" + rt.LANHTTPProxyAddr() + "/lan/v1/sub-devices/other-sub-device/properties"
	reqSpoof, _ := http.NewRequest(http.MethodPost, spoofURL, bytes.NewBufferString(`{"temp":23.1}`))
	reqSpoof.Header.Set("X-TC-Device-Key", subDeviceKey)
	reqSpoof.Header.Set("X-TC-Device-Secret", lanSecret)
	respSpoof, err := http.DefaultClient.Do(reqSpoof)
	if err != nil || respSpoof.StatusCode != http.StatusForbidden {
		t.Fatalf("LAN HTTP proxy path spoofing expected 403, got %v err=%v", respSpoof, err)
	}
	_ = respSpoof.Body.Close()

	// 7. Cloud revokes LAN credential -> next topology sync kicks connected LAN client immediately!
	cloudMu.Lock()
	credActive = false
	topoRev = "2"
	credRev = "2"
	topoETag = `"sha256:topo-v2"`
	cloudMu.Unlock()

	// Drop cloud MQTT briefly to force a clean ManifestDiff cycle without waiting full heartbeat.
	cloudBroker.DropConnections()
	select {
	case <-disconnectedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("expected revoked LAN MQTT sub-device to be kicked immediately after topology refresh")
	}
	waitUntilL2C(t, 2*time.Second, func() bool {
		return rt.LANBroker.ActiveClientCount() == 0
	}, "expected ActiveClientCount to return to 0 after kick")

	// 8. Scrape /metrics and assert all 6 Wave L2-C Prometheus metrics are exported!
	metricsResp, err := http.Get("http://" + rt.ObservabilityAddr() + "/metrics")
	if err != nil || metricsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics failed: %v %v", metricsResp, err)
	}
	metricsBody, _ := io.ReadAll(metricsResp.Body)
	_ = metricsResp.Body.Close()
	text := string(metricsBody)
	for _, metricName := range []string{
		"thingslink_edge_lan_broker_clients",
		"thingslink_edge_lan_broker_auth_total",
		"thingslink_edge_backfill_http_batches_total",
		"thingslink_edge_local_alarms_active",
		"thingslink_edge_sandbox_executions_total",
		"thingslink_edge_mtls_cert_reloads_total",
	} {
		if !strings.Contains(text, metricName) {
			t.Fatalf("missing L2-C Prometheus metric %q in /metrics output", metricName)
		}
	}
}

func TestL2CMTLSDualCertHotRotationLiveHandshake(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	cliPEM1, cliKeyPEM1 := makeTestCertPEM(t, caCert, caKey, "gw-mtls-v1", nil, true)
	cliPEM2, cliKeyPEM2 := makeTestCertPEM(t, caCert, caKey, "gw-mtls-v2", nil, true)

	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(certPath, cliPEM1, 0o644)
	_ = os.WriteFile(keyPath, cliKeyPEM1, 0o600)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	var peerMu sync.Mutex
	var lastPeerCN string
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerMu.Lock()
			lastPeerCN = r.TLS.PeerCertificates[0].Subject.CommonName
			peerMu.Unlock()
		}
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(envelope.SyncManifest{
			EdgeProtocolVersion: 3,
			ServerTime:          envelope.FormatRFC3339UTC(now),
			ServerTimeMs:        now.UnixMilli(),
			TopologyRevision:    "1",
		})
	}))
	httpsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Edge.DataDir = dir
	cfg.Storage.SQLitePath = filepath.Join(dir, "edge-mtls.db")
	cfg.Cloud.HTTPSBaseURL = httpsSrv.URL
	cfg.Cloud.MQTTBrokerURI = "tls://127.0.0.1:1"
	cfg.Cloud.ProjectKey = "proj-mtls"
	cfg.Cloud.GatewayKey = "gw-mtls"
	cfg.Cloud.Auth.Mode = config.AuthModeX509MTLS
	cfg.Cloud.Auth.ClientCertFile = certPath
	cfg.Cloud.Auth.ClientKeyFile = keyPath
	cfg.Cloud.Auth.ReloadIntervalSeconds = 1
	cfg.Cloud.TLS.CACertFile = caPath
	cfg.Observability.ListenAddr = "127.0.0.1:0"

	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load x509_mtls: %v", err)
	}
	rt, err := app.NewRuntime(ctx, cfg, creds, observability.NewLogger("warn", "json", io.Discard))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = rt.Shutdown(shutCtx)
		cancel()
	}()

	// 1. Initial mTLS handshake presents gw-mtls-v1.
	if _, _, err := rt.HTTPS.FetchSyncManifest(ctx); err != nil {
		t.Fatalf("initial mTLS FetchSyncManifest failed: %v", err)
	}
	peerMu.Lock()
	cn1 := lastPeerCN
	peerMu.Unlock()
	if cn1 != "gw-mtls-v1" {
		t.Fatalf("expected initial mTLS peer CN gw-mtls-v1, got %q", cn1)
	}

	// 2. Fail-Safe: corrupt cert mismatch -> ReloadCertificates fails, gw-mtls-v1 stays active!
	_ = os.WriteFile(certPath, cliPEM2, 0o644) // mismatched with key1!
	if swapped, err := rt.ReloadCertificates(); err == nil || swapped {
		t.Fatalf("expected mismatched keypair reload to fail, got swapped=%v err=%v", swapped, err)
	}
	rt.HTTPS.CloseIdleConnections()
	if _, _, err := rt.HTTPS.FetchSyncManifest(ctx); err != nil {
		t.Fatalf("fail-safe mTLS handshake after rejected reload failed: %v", err)
	}
	peerMu.Lock()
	cnAfterBad := lastPeerCN
	peerMu.Unlock()
	if cnAfterBad != "gw-mtls-v1" {
		t.Fatalf("fail-safe violated: expected gw-mtls-v1 retained, got %q", cnAfterBad)
	}

	// 3. Valid hot rotation to gw-mtls-v2 -> next TLS handshake uses gw-mtls-v2 with zero restart!
	_ = os.WriteFile(keyPath, cliKeyPEM2, 0o600)
	if swapped, err := rt.ReloadCertificates(); err != nil || !swapped {
		t.Fatalf("expected valid hot rotation to succeed, got swapped=%v err=%v", swapped, err)
	}
	rt.HTTPS.CloseIdleConnections()
	if _, _, err := rt.HTTPS.FetchSyncManifest(ctx); err != nil {
		t.Fatalf("post-rotation mTLS FetchSyncManifest failed: %v", err)
	}
	peerMu.Lock()
	cn2 := lastPeerCN
	peerMu.Unlock()
	if cn2 != "gw-mtls-v2" {
		t.Fatalf("expected rotated mTLS peer CN gw-mtls-v2, got %q", cn2)
	}
}

func waitUntilL2C(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(msg)
}

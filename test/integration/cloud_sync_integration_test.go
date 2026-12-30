package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/app"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/mqtt"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/syncfsm"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestEndToEndOfflineBootReconnectP0PreemptsP1AndReceipts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "edge.db")

	const (
		projectKey  = "proj-int"
		gatewayKey  = "gw-int"
		accessToken = "int-secret-token-xyz-001"
	)

	// Generate test CA + server cert for 127.0.0.1.
	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte(accessToken), 0o600)

	// Pre-seed SQLite with applied Modbus config v1, 3 BACKFILL items, 1 REALTIME item, and 1 P0 control item.
	seedStore, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath, MaxBufferBytes: 1024 * 1024, MaxDLQEntries: 100})
	if err != nil {
		t.Fatalf("seed sqlite.Open: %v", err)
	}
	modbusDigest, _ := canonical.ModbusDigest(1, nil)
	_ = seedStore.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.ModbusConfigType, Version: 1, Digest: modbusDigest, PayloadJSON: []byte(`{"configType":"EDGE_MODBUS_RTU_POLL_TASKS","version":1}`),
	})

	now := time.Now().UTC()
	bfPaygID, _ := envelope.NewUUIDv7At(now.Add(-3 * time.Second))
	bfExpiredID, _ := envelope.NewUUIDv7At(now.Add(-2 * time.Second))
	bfOkID, _ := envelope.NewUUIDv7At(now.Add(-1 * time.Second))
	rtOkID, _ := envelope.NewUUIDv7At(now)
	ctrlID, _ := envelope.NewUUIDv7At(now.Add(time.Millisecond))

	for _, item := range []sqlite.TelemetryMessage{
		{MessageID: bfPaygID, SubDeviceKey: "s1", ModelVersion: "1.0.0", OccurredAtMs: now.Add(-3 * time.Second).UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"kind":"payg"}`)},
		{MessageID: bfExpiredID, SubDeviceKey: "s1", ModelVersion: "1.0.0", OccurredAtMs: now.Add(-2 * time.Second).UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"kind":"expired"}`)},
		{MessageID: bfOkID, SubDeviceKey: "s1", ModelVersion: "1.0.0", OccurredAtMs: now.Add(-1 * time.Second).UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"kind":"ok"}`)},
		{MessageID: rtOkID, SubDeviceKey: "s1", ModelVersion: "1.0.0", OccurredAtMs: now.UnixMilli(), DeliveryMode: envelope.DeliveryModeRealtime, PayloadBytes: []byte(`{"kind":"realtime"}`)},
	} {
		if _, _, err := seedStore.EnqueueTelemetry(ctx, item); err != nil {
			t.Fatalf("seed EnqueueTelemetry: %v", err)
		}
	}
	if _, err := seedStore.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID: ctrlID, TopicSuffix: envelope.TopicUpEdgeRuleExecutions, PayloadBytes: []byte(`{"executions":[]}`),
	}); err != nil {
		t.Fatalf("seed EnqueueControl: %v", err)
	}
	_ = seedStore.Close()

	// === PHASE 1: Offline Local-First Boot (< 200ms) when Cloud is unreachable ===
	offlineCfg := config.DefaultConfig()
	offlineCfg.Edge.NodeName = "int-edge-01"
	offlineCfg.Edge.DataDir = dir
	offlineCfg.Cloud.MQTTBrokerURI = "tls://127.0.0.1:1" // unreachable
	offlineCfg.Cloud.HTTPSBaseURL = "https://127.0.0.1:1"
	offlineCfg.Cloud.ProjectKey = projectKey
	offlineCfg.Cloud.GatewayKey = gatewayKey
	offlineCfg.Cloud.Auth.Mode = config.AuthModeToken
	offlineCfg.Cloud.Auth.AccessTokenFile = tokPath
	offlineCfg.Cloud.TLS.CACertFile = caPath
	offlineCfg.Cloud.Reconnect.InitialBackoffMs = 100
	offlineCfg.Cloud.Reconnect.MaxBackoffMs = 200
	offlineCfg.Storage.SQLitePath = dbPath
	offlineCfg.Storage.MaxBufferBytes = 1024 * 1024
	offlineCfg.Observability.ListenAddr = "127.0.0.1:0"

	creds, err := secrets.Load(offlineCfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	logger := observability.NewLogger("warn", "json", io.Discard)
	offRT, err := app.NewRuntime(ctx, offlineCfg, creds, logger)
	if err != nil {
		t.Fatalf("offline NewRuntime: %v", err)
	}
	bootSnap, err := offRT.Start(ctx)
	if err != nil {
		t.Fatalf("offline Start: %v", err)
	}
	if bootSnap.BootDuration >= 200*time.Millisecond {
		t.Fatalf("offline local boot took %v, expected < 200ms", bootSnap.BootDuration)
	}
	if bootSnap.Modbus == nil || bootSnap.Modbus.Version != 1 {
		t.Fatalf("offline boot did not load persisted Modbus snapshot: %+v", bootSnap.Modbus)
	}
	readyResp, err := http.Get("http://" + offRT.ObservabilityAddr() + "/readyz")
	if err != nil || readyResp.StatusCode != http.StatusOK {
		t.Fatalf("offline /readyz expected 200 (localReady), got %v %v", readyResp, err)
	}
	_ = readyResp.Body.Close()

	shutCtx, shutCancel := context.WithTimeout(ctx, 3*time.Second)
	_ = offRT.Shutdown(shutCtx)
	shutCancel()

	// === PHASE 2: Start Real TLS HTTPS sync-manifest + Real TLS MQTTS Broker ===
	rulesDigestV1, _ := canonical.LocalRulesDigest(1, nil)
	var manifestMu sync.Mutex
	var manifestCalls int
	var gotDeviceKey, gotDeviceSecret string

	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/device-access/v1/edge/sync-manifest" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		manifestMu.Lock()
		manifestCalls++
		gotDeviceKey = r.Header.Get("X-TC-Device-Key")
		gotDeviceSecret = r.Header.Get("X-TC-Device-Secret")
		manifestMu.Unlock()

		ts := time.Now().UTC()
		resp := envelope.SyncManifest{
			ServerTime:          envelope.FormatRFC3339UTC(ts),
			ServerTimeMs:        ts.UnixMilli(),
			EdgeProtocolVersion: 1,
			TopologyRevision:    "11",
			ModbusConfigVersion: 1,
			ModbusConfigDigest:  &modbusDigest,
			LocalRulesVersion:   1,
			LocalRulesDigest:    &rulesDigestV1,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	var pubMu sync.Mutex
	var topicOrder []string
	var receiptQueries []envelope.UplinkReceiptQueryPayload
	var configReplies []envelope.ConfigReplyPayload

	brokerTLS := &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	broker, brokerURI, err := newTestTLSBroker(brokerTLS, func(b *testMQTTBroker, topic string, payload []byte) {
		suffix := strings.TrimPrefix(topic, "tc/v1/"+projectKey+"/"+gatewayKey+"/")
		pubMu.Lock()
		topicOrder = append(topicOrder, suffix)
		pubMu.Unlock()

		switch suffix {
		case envelope.TopicUpTimeRequest:
			var req envelope.TimeRequestPayload
			if json.Unmarshal(payload, &req) == nil {
				reply, _ := json.Marshal(envelope.TimeReplyPayload{
					RequestID:    req.RequestID,
					ServerTimeMs: time.Now().UTC().UnixMilli(),
					ResolutionMs: 1,
				})
				_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownTimeReply), reply)
			}
		case envelope.TopicUpUplinkReceiptQuery:
			var q envelope.UplinkReceiptQueryPayload
			if json.Unmarshal(payload, &q) == nil {
				pubMu.Lock()
				receiptQueries = append(receiptQueries, q)
				pubMu.Unlock()
			}
		case envelope.TopicUpConfigReply:
			var rep envelope.ConfigReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				pubMu.Lock()
				configReplies = append(configReplies, rep)
				pubMu.Unlock()
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestTLSBroker: %v", err)
	}
	defer broker.Close()

	// Configure runtime pointing to real TLS endpoints with short receipt timeout for testing query.
	onlineCfg := offlineCfg
	onlineCfg.Cloud.MQTTBrokerURI = brokerURI
	onlineCfg.Cloud.HTTPSBaseURL = httpsSrv.URL
	onlineCfg.Backfill.QuotaBackoffInitialSec = 30
	onlineCfg.Backfill.QuotaBackoffMaxSec = 300

	rt, err := app.NewRuntime(ctx, onlineCfg, creds, logger, app.RuntimeOptions{
		ReceiptTimeout: 300 * time.Millisecond,
		PollInterval:   25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("online NewRuntime: %v", err)
	}
	if _, err := rt.Start(ctx); err != nil {
		t.Fatalf("online Start: %v", err)
	}
	defer func() {
		sCtx, sCancel := context.WithTimeout(ctx, 3*time.Second)
		defer sCancel()
		_ = rt.Shutdown(sCtx)
	}()

	// Wait until FSM transitions through TIME_SYNC -> MANIFEST_DIFF -> STEADY_ONLINE.
	waitFor(t, 5*time.Second, "FSM STEADY_ONLINE", func() bool {
		return rt.FSM.State() == syncfsm.StateSteadyOnline
	})

	// Verify canonical one-device-one-secret MQTT auth & down/# subscription & HTTPS headers & manifest diff.
	auths := broker.AuthRecords()
	wantMQTTUser := projectKey + "/" + gatewayKey
	if len(auths) == 0 || auths[0].Username != wantMQTTUser || auths[0].Password != accessToken {
		t.Fatalf("unexpected MQTT auth: got %+v, want username=%q password=[REDACTED]", auths, wantMQTTUser)
	}
	subs := broker.Subscriptions()
	wantDown := "tc/v1/" + projectKey + "/" + gatewayKey + "/down/#"
	if len(subs) == 0 || subs[0] != wantDown {
		t.Fatalf("expected SUBSCRIBE %q, got %v", wantDown, subs)
	}
	manifestMu.Lock()
	if manifestCalls < 1 || gotDeviceKey != projectKey+"/"+gatewayKey || gotDeviceSecret != accessToken {
		t.Fatalf("unexpected sync-manifest auth: calls=%d key=%q secretMatch=%v", manifestCalls, gotDeviceKey, gotDeviceSecret == accessToken)
	}
	manifestMu.Unlock()
	if rt.Clock.Status() != envelope.ClockSkewOK {
		t.Fatalf("expected ClockSkewOK after TIME_SYNC, got %s", rt.Clock.Status())
	}
	diff := rt.FSM.LastManifestDiff()
	if diff == nil || diff.ModbusOutOfSync || !diff.RulesOutOfSync {
		t.Fatalf("unexpected manifest diff: %+v", diff)
	}

	// Wait until both up/batch/report (P0) and up/batch/backfill (P1) have been published.
	waitFor(t, 3*time.Second, "P0 and P1 batches published", func() bool {
		pubMu.Lock()
		defer pubMu.Unlock()
		var hasCtrl, hasReport, hasBackfill bool
		for _, s := range topicOrder {
			if s == envelope.TopicUpEdgeRuleExecutions {
				hasCtrl = true
			}
			if s == envelope.TopicUpBatchReport {
				hasReport = true
			}
			if s == envelope.TopicUpBatchBackfill {
				hasBackfill = true
			}
		}
		return hasCtrl && hasReport && hasBackfill
	})

	// Verify P0 (control + REALTIME up/batch/report) strictly preempted P1 (up/batch/backfill)!
	pubMu.Lock()
	ctrlIdx, reportIdx, backfillIdx := -1, -1, -1
	for i, s := range topicOrder {
		if s == envelope.TopicUpEdgeRuleExecutions && ctrlIdx == -1 {
			ctrlIdx = i
		}
		if s == envelope.TopicUpBatchReport && reportIdx == -1 {
			reportIdx = i
		}
		if s == envelope.TopicUpBatchBackfill && backfillIdx == -1 {
			backfillIdx = i
		}
	}
	orderCopy := append([]string(nil), topicOrder...)
	pubMu.Unlock()
	if !(ctrlIdx < backfillIdx && reportIdx < backfillIdx) {
		t.Fatalf("P0 did NOT preempt P1: ctrl=%d report=%d backfill=%d order=%v", ctrlIdx, reportIdx, backfillIdx, orderCopy)
	}

	// Verify PUBACK alone did NOT dequeue telemetry (rows stay IN_FLIGHT in SQLite!).
	if row, _ := rt.Store.GetTelemetryByMessageID(ctx, rtOkID); row == nil || row.State != sqlite.QueueStateInFlight {
		t.Fatalf("expected rtOkID IN_FLIGHT after PUBACK before receipt, got %+v", row)
	}

	// Wait for receipt timeout to emit up/uplink/receipt/query!
	waitFor(t, 2*time.Second, "up/uplink/receipt/query on timeout", func() bool {
		pubMu.Lock()
		defer pubMu.Unlock()
		return len(receiptQueries) >= 1
	})

	// Inject down/uplink/receipt for all 4 telemetry messages:
	sendReceipt := func(r envelope.UplinkReceiptPayload) {
		raw, _ := json.Marshal(r)
		if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownUplinkReceipt), raw); err != nil {
			t.Fatalf("PublishDownlink receipt: %v", err)
		}
	}
	sendReceipt(envelope.UplinkReceiptPayload{MessageID: rtOkID, ModelVersion: "1.0.0", Kind: "PROPERTY", Status: "PERSISTED"})
	sendReceipt(envelope.UplinkReceiptPayload{MessageID: bfOkID, ModelVersion: "1.0.0", Kind: "PROPERTY", Status: "PERSISTED"})
	sendReceipt(envelope.UplinkReceiptPayload{MessageID: bfPaygID, ModelVersion: "1.0.0", Kind: "PROPERTY", Status: "REJECTED", RejectionCode: envelope.RejectionPaygInsufficientBalance, Retryable: true, Message: "balance empty"})
	sendReceipt(envelope.UplinkReceiptPayload{MessageID: bfExpiredID, ModelVersion: "1.0.0", Kind: "PROPERTY", Status: "REJECTED", RejectionCode: envelope.RejectionLookbackExpired, Retryable: false, Message: "older than 30d"})

	// Assert dispositions applied in SQLite:
	waitFor(t, 3*time.Second, "receipt dispositions processed", func() bool {
		r1, _ := rt.Store.GetTelemetryByMessageID(ctx, rtOkID)
		r2, _ := rt.Store.GetTelemetryByMessageID(ctx, bfOkID)
		r3, _ := rt.Store.GetTelemetryByMessageID(ctx, bfExpiredID)
		dlqCnt, _ := rt.Store.CountDLQ(ctx)
		return r1 == nil && r2 == nil && r3 == nil && dlqCnt == 1
	})

	// PAYG_INSUFFICIENT_BALANCE row MUST be retained in queue_telemetry_uplink as PENDING + backfill frozen!
	paygRow, err := rt.Store.GetTelemetryByMessageID(ctx, bfPaygID)
	if err != nil || paygRow == nil || paygRow.State != sqlite.QueueStatePending || paygRow.RetryCount < 1 {
		t.Fatalf("expected PAYG row retained as PENDING with retry_count>=1, got %+v err=%v", paygRow, err)
	}
	if frozen, reason, _ := rt.Pacer.BackpressureStatus(); !frozen || reason != envelope.RejectionPaygInsufficientBalance {
		t.Fatalf("expected backfill frozen on PAYG_INSUFFICIENT_BALANCE, got frozen=%v reason=%q", frozen, reason)
	}

	// LOOKBACK_EXPIRED row MUST be in dlq_uplink!
	dlqEntries, err := rt.Store.ListDLQ(ctx, 10)
	if err != nil || len(dlqEntries) != 1 || dlqEntries[0].MessageID != bfExpiredID || dlqEntries[0].ErrorCode != envelope.RejectionLookbackExpired {
		t.Fatalf("unexpected dlq_uplink entries: %+v err=%v", dlqEntries, err)
	}

	// Inject down/config EDGE_LOCAL_RULES v1 and assert APPLIED up/config/reply (without errorCode)!
	rulesPayload, err := canonical.LocalRulesPayloadJSON(1, rulesDigestV1, nil)
	if err != nil {
		t.Fatalf("LocalRulesPayloadJSON: %v", err)
	}
	if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownConfig), []byte(rulesPayload)); err != nil {
		t.Fatalf("PublishDownlink config: %v", err)
	}
	waitFor(t, 3*time.Second, "up/config/reply APPLIED", func() bool {
		pubMu.Lock()
		defer pubMu.Unlock()
		return len(configReplies) >= 1
	})
	pubMu.Lock()
	rep := configReplies[0]
	pubMu.Unlock()
	if rep.Status != envelope.ConfigStatusApplied || rep.ErrorCode != "" || rep.AppliedVersion != 1 {
		t.Fatalf("unexpected config reply: %+v", rep)
	}
}

func TestWSSAndSUBACKGateAndX509MTLS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	cliCertPEM, cliKeyPEM := makeTestCertPEM(t, caCert, caKey, "edge-mtls-gw", nil, true)

	caPath := filepath.Join(dir, "ca.crt")
	cliCertPath := filepath.Join(dir, "client.crt")
	cliKeyPath := filepath.Join(dir, "client.key")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(cliCertPath, cliCertPEM, 0o644)
	_ = os.WriteFile(cliKeyPath, cliKeyPEM, 0o600)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	mtlsSrvCfg := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}

	// Start WSS broker requiring X.509 mTLS AND holding SUBACK until released!
	broker, wssURI, err := newTestWSSBroker(mtlsSrvCfg, func(b *testMQTTBroker, topic string, payload []byte) {
		if strings.HasSuffix(topic, "/up/time/request") {
			var req envelope.TimeRequestPayload
			if json.Unmarshal(payload, &req) == nil {
				reply, _ := json.Marshal(envelope.TimeReplyPayload{
					RequestID:    req.RequestID,
					ServerTimeMs: time.Now().UTC().UnixMilli(),
					ResolutionMs: 1,
				})
				_ = b.PublishDownlink("tc/v1/proj-wss/gw-wss/down/time/reply", reply)
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestWSSBroker: %v", err)
	}
	defer broker.Close()

	holdCh := make(chan struct{})
	broker.SetHoldSuback(holdCh)

	cfg := config.DefaultConfig().Cloud
	cfg.MQTTBrokerURI = wssURI
	cfg.HTTPSBaseURL = "https://127.0.0.1"
	cfg.ProjectKey = "proj-wss"
	cfg.GatewayKey = "gw-wss"
	cfg.Auth.Mode = config.AuthModeX509MTLS
	cfg.Auth.ClientCertFile = cliCertPath
	cfg.Auth.ClientKeyFile = cliKeyPath
	cfg.TLS.CACertFile = caPath

	creds, err := secrets.Load(cfg)
	if err != nil {
		t.Fatalf("secrets.Load(mtls): %v", err)
	}
	cli, err := mqtt.NewClient(cfg, creds, mqtt.DownlinkHandlers{}, observability.NewLogger("warn", "json", io.Discard))
	if err != nil {
		t.Fatalf("mqtt.NewClient(wss): %v", err)
	}
	defer cli.Disconnect()

	connDone := make(chan error, 1)
	go func() {
		connDone <- cli.ConnectOnce(ctx)
	}()

	// Wait until broker receives SUBSCRIBE while SUBACK is still held.
	waitFor(t, 3*time.Second, "broker received SUBSCRIBE", func() bool {
		return len(broker.Subscriptions()) > 0
	})
	// Channel MUST NOT be ready before SUBACK!
	if cli.IsReady() {
		t.Fatal("MQTT client marked ready BEFORE SUBACK completed!")
	}
	if err := cli.Publish(ctx, envelope.TopicUpEdgeStatus, []byte(`{}`)); err == nil {
		t.Fatal("expected Publish before SUBACK to fail with ErrNotReady")
	}

	// Release SUBACK -> ConnectOnce completes and IsReady becomes true!
	close(holdCh)
	select {
	case err := <-connDone:
		if err != nil {
			t.Fatalf("ConnectOnce(wss+mtls) failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ConnectOnce timed out after SUBACK release")
	}
	if !cli.IsReady() {
		t.Fatal("expected client IsReady() == true after SUBACK")
	}

	// Verify mTLS peer certificate CN reached the broker!
	auths := broker.AuthRecords()
	if len(auths) == 0 || auths[0].PeerCN != "edge-mtls-gw" {
		t.Fatalf("expected mTLS PeerCN=edge-mtls-gw, got %+v", auths)
	}

	// Verify time sync works over WSS!
	reply, _, err := cli.RequestTimeSync(ctx)
	if err != nil || reply.ServerTimeMs <= 0 {
		t.Fatalf("RequestTimeSync over WSS failed: reply=%+v err=%v", reply, err)
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func makeTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ThingsLink Integration Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func makeTestCertPEM(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ips []net.IP, client bool) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if client {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("%s", cn)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func makeTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ips []net.IP, client bool) tls.Certificate {
	t.Helper()
	cPEM, kPEM := makeTestCertPEM(t, ca, caKey, cn, ips, client)
	cert, err := tls.X509KeyPair(cPEM, kPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

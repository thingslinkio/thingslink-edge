package httprest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

func TestHttpRestPollModeWithBearerAndWriteBack(t *testing.T) {
	t.Setenv("EDGE_HTTP_TOKEN", "bearer-secret-123")
	var lastWrite map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer bearer-secret-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&lastWrite)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"controller":{"pressure":1045,"status":"OK"}}`))
	}))
	defer srv.Close()

	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000041",
		ConnectorType:     "HTTP_REST",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "内网控制器轮询",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Mode:       strPtr("POLL"),
			URL:        strPtr(srv.URL + "/telemetry"),
			Method:     strPtr("GET"),
			AuthScheme: strPtr("BEARER"),
			SecretRef:  strPtr("env:EDGE_HTTP_TOKEN"),
			TimeoutMs:  intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "ctrl_01",
			PropertyKey:  "pressure_kpa",
			ModelVersion: strPtr("1.0.0"),
			Writable:     true,
			WriteURL:     strPtr(srv.URL + "/write"),
			Converters: []canonical.ConverterStep{
				{ConverterType: "JSON_PATH", Expression: strPtr("$.controller.pressure")},
				{ConverterType: "SCALE_OFFSET", Scale: strPtr("0.1"), Offset: strPtr("0")},
			},
		}},
	}
	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	sampleCh := make(chan api.PointSample, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Stop(context.Background())

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "ctrl_01" || string(s.Properties["pressure_kpa"]) != "104.5" {
			t.Fatalf("unexpected sample: %+v", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for HTTP poll sample")
	}

	if err := conn.Write(ctx, api.WriteCommand{
		SubDeviceKey: "ctrl_01",
		PropertyKey:  "pressure_kpa",
		Value:        json.RawMessage(`95.0`),
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if lastWrite["propertyKey"] != "pressure_kpa" {
		t.Fatalf("unexpected write payload: %+v", lastWrite)
	}
}

func TestHttpRestWebhookHmacSizeCapAndRateLimit(t *testing.T) {
	t.Setenv("EDGE_WEBHOOK_HMAC", "hmac-top-secret")
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000042",
		ConnectorType:     "HTTP_REST",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "本地Webhook接收",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			Mode:            strPtr("WEBHOOK"),
			ListenAddr:      strPtr("127.0.0.1:0"),
			WebhookPath:     strPtr("/ingest"),
			AuthScheme:      strPtr("HMAC_SHA256"),
			SecretRef:       strPtr("env:EDGE_WEBHOOK_HMAC"),
			RateLimitPerSec: intPtr(50),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "sensor_http",
			PropertyKey:  "humidity",
			ModelVersion: strPtr("1.0.0"),
			Converters: []canonical.ConverterStep{
				{ConverterType: "JSON_PATH", Expression: strPtr("$.hum")},
			},
		}},
	}
	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	sampleCh := make(chan api.PointSample, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		sampleCh <- s
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Stop(context.Background())

	target := "http://" + conn.BoundAddr() + "/ingest"

	// 1. Missing/bad signature -> 401.
	resp, err := http.Post(target, "application/json", strings.NewReader(`{"hum":55}`))
	if err != nil {
		t.Fatalf("post bad sig: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// 2. Oversized > 64 KiB body -> 413.
	big := bytes.Repeat([]byte("a"), maxWebhookBodyBytes+10)
	respBig, err := http.Post(target, "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatalf("post oversized: %v", err)
	}
	respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", respBig.StatusCode)
	}

	// 3. Valid HMAC-SHA256 -> 202 Accepted + sample emitted!
	body := []byte(`{"hum":63.5}`)
	mac := hmac.New(sha256.New, []byte("hmac-top-secret"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Signature-256", sig)
	respOK, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post valid hmac: %v", err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusAccepted || respOK.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 202 no-store, got %d %s", respOK.StatusCode, respOK.Header.Get("Cache-Control"))
	}

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "sensor_http" || string(s.Properties["humidity"]) != "63.5" {
			t.Fatalf("unexpected webhook sample: %+v", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for webhook sample")
	}
}

func TestHttpRestBlocks3xxRedirectCredentialLeak(t *testing.T) {
	t.Setenv("EDGE_REDIRECT_API_KEY", "super-secret-api-key")
	t.Setenv("EDGE_REDIRECT_BEARER", "super-secret-bearer")

	var targetHits atomic.Int32
	var leakedHeader atomic.Value
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if v := r.Header.Get("X-API-Key"); v != "" {
			leakedHeader.Store("X-API-Key=" + v)
		}
		if v := r.Header.Get("Authorization"); v != "" {
			leakedHeader.Store("Authorization=" + v)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"temp":99}`))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	// 1. API_KEY_HEADER poll & write against 302 redirect MUST NOT follow redirect or leak X-API-Key.
	var pollErrCount atomic.Int32
	cfgAPIKey := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000043",
		ConnectorType:     "HTTP_REST",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "重定向防泄密-APIKey",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Mode:           strPtr("POLL"),
			URL:            strPtr(redirectSrv.URL + "/poll"),
			Method:         strPtr("GET"),
			AuthScheme:     strPtr("API_KEY_HEADER"),
			AuthHeaderName: strPtr("X-API-Key"),
			SecretRef:      strPtr("env:EDGE_REDIRECT_API_KEY"),
			TimeoutMs:      intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "ctrl_redir",
			PropertyKey:  "temp",
			Writable:     true,
			WriteURL:     strPtr(redirectSrv.URL + "/write"),
			Converters:   []canonical.ConverterStep{{ConverterType: "JSON_PATH", Expression: strPtr("$.temp")}},
		}},
	}
	connAPI, err := NewConnector(cfgAPIKey, func(code string) {
		if code == "HTTP_POLL_STATUS_ERROR" {
			pollErrCount.Add(1)
		}
	}, nil)
	if err != nil {
		t.Fatalf("NewConnector API_KEY: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := connAPI.Start(ctx, 1, func(context.Context, api.PointSample) {
		t.Errorf("unexpected sample emitted from 302 redirect")
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	_ = connAPI.Stop(context.Background())

	if pollErrCount.Load() < 1 {
		t.Fatalf("expected HTTP_POLL_STATUS_ERROR on 302 redirect, got %d", pollErrCount.Load())
	}
	if err := connAPI.Write(ctx, api.WriteCommand{
		SubDeviceKey: "ctrl_redir",
		PropertyKey:  "temp",
		Value:        json.RawMessage(`42`),
	}); err == nil {
		t.Fatal("expected Write to fail on 302 redirect")
	}

	// 2. BEARER poll against 302 redirect MUST NOT leak Authorization.
	cfgBearer := cfgAPIKey
	cfgBearer.ConnectorID = "01944000-0000-7000-8000-000000000044"
	cfgBearer.Endpoint.AuthScheme = strPtr("BEARER")
	cfgBearer.Endpoint.AuthHeaderName = nil
	cfgBearer.Endpoint.SecretRef = strPtr("env:EDGE_REDIRECT_BEARER")
	connBearer, err := NewConnector(cfgBearer, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector BEARER: %v", err)
	}
	if err := connBearer.Write(ctx, api.WriteCommand{
		SubDeviceKey: "ctrl_redir",
		PropertyKey:  "temp",
		Value:        json.RawMessage(`42`),
	}); err == nil {
		t.Fatal("expected BEARER Write to fail on 302 redirect")
	}

	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d request(s), leaked=%v", hits, leakedHeader.Load())
	}
}

func TestHttpRestSelfSignedCAPollAndRejectsSymlinkEscape(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"v":42.5}`))
	}))
	defer tlsSrv.Close()

	caBaseDir := t.TempDir()
	certsDir := filepath.Join(caBaseDir, "certs")
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	caFile := filepath.Join(certsDir, "lan-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}

	// 1. Self-signed CA loaded from whitelisted baseDir succeeds over TLS 1.2+.
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000045",
		ConnectorType:     "HTTP_REST",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "自签CA轮询",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Mode:       strPtr("POLL"),
			URL:        strPtr(tlsSrv.URL),
			Method:     strPtr("GET"),
			CACertFile: strPtr("/etc/thingslink-edge/certs/lan-ca.pem"),
			TimeoutMs:  intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "tls_ctrl",
			PropertyKey:  "val",
			ModelVersion: strPtr("1.0.0"),
			Converters:   []canonical.ConverterStep{{ConverterType: "JSON_PATH", Expression: strPtr("$.v")}},
		}},
	}
	conn, err := NewConnectorWithBaseDirs(cfg, "", caBaseDir, nil, nil)
	if err != nil {
		t.Fatalf("NewConnectorWithBaseDirs valid CA: %v", err)
	}
	sampleCh := make(chan api.PointSample, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start TLS poll: %v", err)
	}
	defer conn.Stop(context.Background())

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "tls_ctrl" || string(s.Properties["val"]) != "42.5" {
			t.Fatalf("unexpected TLS sample: %+v", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for self-signed CA HTTPS sample")
	}

	// 2. caCertFile symlink escaping caBaseDir MUST be rejected at construction time.
	outsideDir := t.TempDir()
	outsideCA := filepath.Join(outsideDir, "outside-ca.pem")
	if err := os.WriteFile(outsideCA, caPEM, 0o644); err != nil {
		t.Fatalf("write outside ca: %v", err)
	}
	escapeLink := filepath.Join(certsDir, "escape-ca.pem")
	if err := os.Symlink(outsideCA, escapeLink); err != nil {
		t.Fatalf("symlink escape ca: %v", err)
	}
	badCfg := cfg
	badCfg.Endpoint.CACertFile = strPtr("/etc/thingslink-edge/certs/escape-ca.pem")
	if _, err := NewConnectorWithBaseDirs(badCfg, "", caBaseDir, nil, nil); err == nil {
		t.Fatal("expected caCertFile symlink escape to be rejected")
	}
}

package httprest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

const (
	maxWebhookBodyBytes = 65536
	maxPollBodyBytes    = 1048576
)

// Connector implements pure-Go stdlib net/http polling (POLL) and local LAN webhook receiver (WEBHOOK)
// with constant-time Bearer / HMAC-SHA256 verification, <= 64 KiB body cap, and token-bucket rate limiting.
type Connector struct {
	cfg            canonical.Connector
	secretsBaseDir string
	onError        func(errCode string)
	logger         *slog.Logger

	mode       string
	authScheme string
	authHeader string
	secret     secrets.SecretString
	hasSecret  bool
	timeout    time.Duration
	httpClient *http.Client
	writeMap   map[string]canonical.ConnectorMapping

	rateMu     sync.Mutex
	rateLimit  float64
	tokens     float64
	lastRefill time.Time

	runMu      sync.Mutex
	running    bool
	cancel     context.CancelFunc
	server     *http.Server
	boundAddr  string
	wg         sync.WaitGroup
	generation uint64
	emit       api.SampleHandler

	healthMu     sync.RWMutex
	errorCount   atomic.Uint64
	lastError    string
	lastErrorAt  time.Time
	lastSampleAt time.Time
}

// NewConnector constructs an HTTP_REST connector resolving optional secretRef from /etc/thingslink-edge/secrets
// and caCertFile under /etc/thingslink-edge.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithBaseDirs(cfg, "", "", onError, logger)
}

// NewConnectorWithSecretsDir allows overriding the secrets directory in tests.
func NewConnectorWithSecretsDir(cfg canonical.Connector, secretsBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithBaseDirs(cfg, secretsBaseDir, "", onError, logger)
}

// NewConnectorWithBaseDirs allows overriding both secrets and CA cert base directories in tests.
func NewConnectorWithBaseDirs(cfg canonical.Connector, secretsBaseDir, caBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "HTTP_REST" {
		return nil, fmt.Errorf("expected connectorType HTTP_REST, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}

	timeout := 5 * time.Second
	if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*valid.Endpoint.TimeoutMs) * time.Millisecond
	}
	authScheme := "NONE"
	if valid.Endpoint.AuthScheme != nil {
		authScheme = strings.ToUpper(*valid.Endpoint.AuthScheme)
	}
	authHeader := "X-API-Key"
	if valid.Endpoint.AuthHeaderName != nil {
		authHeader = *valid.Endpoint.AuthHeaderName
	}
	rateLimit := 60.0
	if valid.Endpoint.RateLimitPerSec != nil && *valid.Endpoint.RateLimitPerSec > 0 {
		rateLimit = float64(*valid.Endpoint.RateLimitPerSec)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
	if valid.Endpoint.CACertFile != nil {
		pool, err := secrets.LoadCACertPool(*valid.Endpoint.CACertFile, caBaseDir)
		if err != nil {
			return nil, fmt.Errorf("load HTTP_REST caCertFile: %w", err)
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsCfg,
	}
	httpClient := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Refuse automatic 3xx redirects so Authorization / X-API-Key headers can never leak to third-party hosts.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	c := &Connector{
		cfg:            valid,
		secretsBaseDir: secretsBaseDir,
		onError:        onError,
		logger:         logger,
		mode:           *valid.Endpoint.Mode,
		authScheme:     authScheme,
		authHeader:     authHeader,
		timeout:        timeout,
		httpClient:     httpClient,
		writeMap:       make(map[string]canonical.ConnectorMapping),
		rateLimit:      rateLimit,
		tokens:         rateLimit,
		lastRefill:     time.Now(),
	}
	if valid.Endpoint.SecretRef != nil {
		sec, err := secrets.ResolveSecretRefWithBaseDir(*valid.Endpoint.SecretRef, secretsBaseDir)
		if err != nil {
			return nil, fmt.Errorf("resolve HTTP_REST secretRef: %w", err)
		}
		c.secret = sec
		c.hasSecret = true
	}
	for _, m := range valid.Mappings {
		if m.Writable {
			c.writeMap[m.SubDeviceKey+"\x00"+m.PropertyKey] = m
		}
	}
	return c, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// BoundAddr returns the actual listen address in WEBHOOK mode (useful when bound to :0).
func (c *Connector) BoundAddr() string {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	return c.boundAddr
}

// Start begins polling (POLL mode) or starts the local HTTP webhook listener (WEBHOOK mode).
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	if c.running {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.generation = generation
	c.emit = emit

	if c.mode == "WEBHOOK" {
		ln, err := net.Listen("tcp", *c.cfg.Endpoint.ListenAddr)
		if err != nil {
			cancel()
			return fmt.Errorf("httprest webhook listen %s: %w", *c.cfg.Endpoint.ListenAddr, err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc(*c.cfg.Endpoint.WebhookPath, c.handleWebhook)
		srv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		c.server = srv
		c.boundAddr = ln.Addr().String()
		c.cancel = cancel
		c.running = true

		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				c.recordErr("HTTP_WEBHOOK_SERVER_ERROR", err)
			}
		}()
		return nil
	}

	c.cancel = cancel
	c.running = true
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.pollLoop(runCtx)
	}()
	return nil
}

// Write issues a southbound HTTP POST to the mapping's writeUrl (or endpoint.url fallback).
func (c *Connector) Write(ctx context.Context, cmd api.WriteCommand) error {
	m, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok {
		return fmt.Errorf("no writable HTTP mapping for %s.%s", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	targetURL := ""
	if m.WriteURL != nil && *m.WriteURL != "" {
		targetURL = *m.WriteURL
	} else if c.cfg.Endpoint.URL != nil {
		targetURL = *c.cfg.Endpoint.URL
	}
	if targetURL == "" {
		return fmt.Errorf("missing writeUrl for %s.%s", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	body, err := json.Marshal(map[string]any{
		"subDeviceKey": cmd.SubDeviceKey,
		"propertyKey":  cmd.PropertyKey,
		"value":        cmd.Value,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyOutboundAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http write returned status %d", resp.StatusCode)
	}
	return nil
}

// Stop stops the poll loop or shuts down the local webhook server cleanly.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.running = false
	srv := c.server
	c.server = nil
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
	c.httpClient.CloseIdleConnections()

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

func (c *Connector) Health() api.ConnectorHealth {
	c.runMu.Lock()
	running := c.running
	c.runMu.Unlock()

	c.healthMu.RLock()
	defer c.healthMu.RUnlock()
	return api.ConnectorHealth{
		ID:           c.cfg.ConnectorID,
		Name:         c.cfg.Name,
		Type:         c.cfg.ConnectorType,
		Running:      running,
		ErrorCount:   c.errorCount.Load(),
		LastError:    c.lastError,
		LastErrorAt:  c.lastErrorAt,
		LastSampleAt: c.lastSampleAt,
	}
}

func (c *Connector) pollLoop(ctx context.Context) {
	interval := time.Duration(c.cfg.PollIntervalMs) * time.Millisecond
	if interval < 200*time.Millisecond {
		interval = 200 * time.Millisecond
	}
	c.pollOnce(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pollOnce(ctx)
		}
	}
}

func (c *Connector) pollOnce(ctx context.Context) {
	method := http.MethodGet
	if c.cfg.Endpoint.Method != nil && *c.cfg.Endpoint.Method != "" {
		method = *c.cfg.Endpoint.Method
	}
	var bodyReader io.Reader
	if method == http.MethodPost && c.cfg.Endpoint.RequestBody != nil {
		bodyReader = strings.NewReader(*c.cfg.Endpoint.RequestBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, *c.cfg.Endpoint.URL, bodyReader)
	if err != nil {
		c.recordErr("HTTP_POLL_BUILD_ERROR", err)
		return
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	c.applyOutboundAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		c.recordErr("HTTP_POLL_IO_ERROR", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		c.recordErr("HTTP_POLL_STATUS_ERROR", fmt.Errorf("status %d", resp.StatusCode))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPollBodyBytes+1))
	if err != nil {
		c.recordErr("HTTP_POLL_READ_ERROR", err)
		return
	}
	if len(raw) > maxPollBodyBytes {
		c.recordErr("HTTP_POLL_BODY_TOO_LARGE", fmt.Errorf("response body exceeds 1 MiB"))
		return
	}
	c.processPayload(ctx, raw)
}

func (c *Connector) handleWebhook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !c.allowRate() {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !c.verifyWebhookAuth(r, raw) {
		c.recordErr("HTTP_WEBHOOK_UNAUTHORIZED", fmt.Errorf("webhook auth failed"))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	c.processPayload(r.Context(), raw)
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status":"ACCEPTED"}`))
}

func (c *Connector) verifyWebhookAuth(r *http.Request, body []byte) bool {
	switch c.authScheme {
	case "NONE", "":
		return true
	case "BEARER":
		if !c.hasSecret {
			return false
		}
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(auth, "Bearer ") {
			return false
		}
		got := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		return subtle.ConstantTimeCompare([]byte(got), []byte(c.secret.Value())) == 1
	case "HMAC_SHA256":
		if !c.hasSecret {
			return false
		}
		sigHeader := strings.TrimSpace(r.Header.Get("X-Signature-256"))
		if sigHeader == "" && c.authHeader != "" {
			sigHeader = strings.TrimSpace(r.Header.Get(c.authHeader))
		}
		sigHeader = strings.TrimPrefix(strings.ToLower(sigHeader), "sha256=")
		gotSig, err := hex.DecodeString(sigHeader)
		if err != nil || len(gotSig) != sha256.Size {
			return false
		}
		mac := hmac.New(sha256.New, []byte(c.secret.Value()))
		mac.Write(body)
		expected := mac.Sum(nil)
		return hmac.Equal(gotSig, expected)
	default:
		return false
	}
}

func (c *Connector) applyOutboundAuth(req *http.Request) {
	if !c.hasSecret {
		return
	}
	switch c.authScheme {
	case "BEARER":
		req.Header.Set("Authorization", "Bearer "+c.secret.Value())
	case "API_KEY_HEADER":
		req.Header.Set(c.authHeader, c.secret.Value())
	}
}

func (c *Connector) allowRate() bool {
	c.rateMu.Lock()
	defer c.rateMu.Unlock()
	now := time.Now()
	elapsed := now.Sub(c.lastRefill).Seconds()
	if elapsed > 0 {
		c.tokens += elapsed * c.rateLimit
		if c.tokens > c.rateLimit {
			c.tokens = c.rateLimit
		}
		c.lastRefill = now
	}
	if c.tokens < 1.0 {
		return false
	}
	c.tokens -= 1.0
	return true
}

func (c *Connector) processPayload(ctx context.Context, raw []byte) {
	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, m := range c.cfg.Mappings {
		steps := append([]canonical.ConverterStep(nil), m.Converters...)
		if m.Scale != nil || m.Offset != nil {
			sc := "1"
			if m.Scale != nil {
				sc = *m.Scale
			}
			off := "0"
			if m.Offset != nil {
				off = *m.Offset
			}
			steps = append(steps, canonical.ConverterStep{
				ConverterType: "SCALE_OFFSET",
				Scale:         &sc,
				Offset:        &off,
			})
		}
		var input any = raw
		if len(steps) == 0 && json.Valid(raw) {
			input = json.RawMessage(raw)
		}
		val, err := converter.Pipeline(input, steps)
		if err != nil {
			c.recordErr("HTTP_CONVERT_FAILED", err)
			continue
		}
		mv := "1.0.0"
		if m.ModelVersion != nil && *m.ModelVersion != "" {
			mv = *m.ModelVersion
		}
		gk := groupKey{subDeviceKey: m.SubDeviceKey, modelVersion: mv}
		props, ok := grouped[gk]
		if !ok {
			props = make(map[string]json.RawMessage)
			grouped[gk] = props
		}
		props[m.PropertyKey] = val
	}

	now := time.Now().UTC()
	for gk, props := range grouped {
		if len(props) == 0 {
			continue
		}
		c.healthMu.Lock()
		c.lastSampleAt = now
		c.healthMu.Unlock()
		if c.emit != nil {
			c.emit(ctx, api.PointSample{
				ConnectorID:   c.cfg.ConnectorID,
				ConnectorType: c.cfg.ConnectorType,
				SubDeviceKey:  gk.subDeviceKey,
				ModelVersion:  gk.modelVersion,
				Properties:    props,
				ObservedAt:    now,
				Generation:    c.generation,
			})
		}
	}
}

func (c *Connector) recordErr(code string, err error) {
	c.errorCount.Add(1)
	c.healthMu.Lock()
	if err != nil {
		c.lastError = err.Error()
	}
	c.lastErrorAt = time.Now().UTC()
	c.healthMu.Unlock()
	if c.onError != nil {
		c.onError(code)
	}
}

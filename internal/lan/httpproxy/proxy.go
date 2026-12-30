package httpproxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/lan/broker"
)

// DesiredShadowView represents the read-only desired shadow returned to a LAN HTTP sub-device.
type DesiredShadowView struct {
	SubDeviceKey   string         `json:"subDeviceKey"`
	DesiredVersion int64          `json:"desiredVersion"`
	Desired        map[string]any `json:"desired"`
	Delta          map[string]any `json:"delta"`
}

// Handlers connects the LAN HTTP proxy to the edge runtime pipeline.
type Handlers struct {
	OnPropertyReport func(ctx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, occurredAt time.Time)
	GetDesiredShadow func(ctx context.Context, subDeviceKey string) (*DesiredShadowView, error)
	OnAuthResult     func(result string)
}

// Proxy provides an optional LAN HTTP gateway (disabled by default) for non-MQTT sub-devices,
// reusing the exact same offline PBKDF2-HMAC-SHA256 tlelc1.* authenticator as the embedded MQTT broker.
type Proxy struct {
	cfg      config.LANHTTPProxyConfig
	auth     *broker.Authenticator
	handlers Handlers
	logger   *slog.Logger

	mu       sync.Mutex
	server   *http.Server
	listener net.Listener
	addr     string

	rlMu     sync.Mutex
	rlTokens float64
	rlLast   time.Time
}

// New constructs a LAN HTTP proxy server (not listening until Start is called).
func New(cfg config.LANHTTPProxyConfig, auth *broker.Authenticator, handlers Handlers, logger *slog.Logger) *Proxy {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 65536
	}
	if cfg.RateLimitPerSec <= 0 {
		cfg.RateLimitPerSec = 100
	}
	return &Proxy{
		cfg:      cfg,
		auth:     auth,
		handlers: handlers,
		logger:   logger,
		rlTokens: float64(cfg.RateLimitPerSec),
		rlLast:   time.Now(),
	}
}

// Start binds the LAN HTTP proxy listener. Returns ("", nil) when disabled.
func (p *Proxy) Start() (string, error) {
	if !p.cfg.Enabled {
		return "", nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.server != nil {
		return p.addr, nil
	}

	var tlsCfg *tls.Config
	if p.cfg.TLSEnabled {
		cert, err := tls.LoadX509KeyPair(p.cfg.CertFile, p.cfg.KeyFile)
		if err != nil {
			return "", fmt.Errorf("load lan http_proxy TLS keypair: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
	} else {
		host, _, _ := net.SplitHostPort(p.cfg.ListenAddr)
		ip := net.ParseIP(host)
		isLoop := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
		if !isLoop {
			if !p.cfg.AllowLANPlaintext {
				return "", fmt.Errorf("lan.http_proxy on non-loopback %q without TLS requires allow_lan_plaintext: true", p.cfg.ListenAddr)
			}
			p.logger.Warn("SECURITY NOTICE: LAN HTTP proxy listening without TLS on non-loopback address (allow_lan_plaintext=true)",
				"listenAddr", p.cfg.ListenAddr)
		}
	}

	ln, err := net.Listen("tcp", p.cfg.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("listen lan http_proxy on %s: %w", p.cfg.ListenAddr, err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/lan/v1/sub-devices/", p.handleSubDeviceRoute)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	p.listener = ln
	p.server = srv
	p.addr = ln.Addr().String()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.logger.Warn("lan http_proxy exited with error", "error", err)
		}
	}()

	p.logger.Info("LAN HTTP proxy started", "listenAddr", p.addr, "tlsEnabled", p.cfg.TLSEnabled)
	return p.addr, nil
}

// ListenAddr returns the bound listener address once started.
func (p *Proxy) ListenAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addr
}

// Shutdown gracefully closes the LAN HTTP proxy.
func (p *Proxy) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	srv := p.server
	p.server = nil
	p.listener = nil
	p.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (p *Proxy) handleSubDeviceRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if !p.allowRate() {
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "LAN HTTP proxy rate limit exceeded")
		return
	}

	// Parse /lan/v1/sub-devices/{subDeviceKey}/{action...}
	rel := strings.TrimPrefix(r.URL.Path, "/lan/v1/sub-devices/")
	parts := strings.SplitN(rel, "/", 2)
	if len(parts) != 2 || parts[0] == "" {
		writeJSONError(w, http.StatusNotFound, "NOT_FOUND", "unknown LAN proxy endpoint")
		return
	}
	pathSubKey := parts[0]
	action := parts[1]

	username, password, ok := extractCredentials(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "AUTH_REQUIRED", "missing sub-device credentials")
		return
	}
	decision := p.auth.Authenticate(r.RemoteAddr, username, password)
	if !decision.Allowed {
		if p.handlers.OnAuthResult != nil {
			if decision.Reason == "rate_limited" {
				p.handlers.OnAuthResult("rate_limited")
			} else {
				p.handlers.OnAuthResult("denied")
			}
		}
		if decision.Reason == "rate_limited" {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "AUTH_RATE_LIMITED", "too many failed authentication attempts")
			return
		}
		writeJSONError(w, http.StatusUnauthorized, "AUTH_DENIED", "invalid or expired LAN sub-device credential")
		return
	}
	if p.handlers.OnAuthResult != nil {
		p.handlers.OnAuthResult("ok")
	}

	// Strict anti-spoofing: authenticated subDeviceKey MUST equal path parameter.
	if decision.SubDeviceKey != pathSubKey {
		writeJSONError(w, http.StatusForbidden, "FORBIDDEN", "credential does not belong to target sub-device")
		return
	}

	switch {
	case action == "properties" && r.Method == http.MethodPost:
		p.handlePostProperties(w, r, decision)
	case action == "shadow/desired" && r.Method == http.MethodGet:
		p.handleGetDesiredShadow(w, r, decision.SubDeviceKey)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "unsupported method or endpoint")
	}
}

func (p *Proxy) handlePostProperties(w http.ResponseWriter, r *http.Request, decision broker.AuthDecision) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(p.cfg.MaxBodyBytes)+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "READ_ERROR", "failed to read request body")
		return
	}
	if len(body) > p.cfg.MaxBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "payload exceeds configured max_body_bytes")
		return
	}
	props, mv, occurredAt, err := broker.ParseSubDevicePropertyPayload(body, decision.ModelVersion)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "PAYLOAD_INVALID", err.Error())
		return
	}
	if p.handlers.OnPropertyReport != nil {
		p.handlers.OnPropertyReport(r.Context(), decision.SubDeviceKey, mv, props, occurredAt)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":       "ACCEPTED",
		"subDeviceKey": decision.SubDeviceKey,
	})
}

func (p *Proxy) handleGetDesiredShadow(w http.ResponseWriter, r *http.Request, subDeviceKey string) {
	var view *DesiredShadowView
	if p.handlers.GetDesiredShadow != nil {
		var err error
		view, err = p.handlers.GetDesiredShadow(r.Context(), subDeviceKey)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "SHADOW_READ_ERROR", "failed to read local desired shadow")
			return
		}
	}
	if view == nil {
		view = &DesiredShadowView{
			SubDeviceKey:   subDeviceKey,
			DesiredVersion: 0,
			Desired:        map[string]any{},
			Delta:          map[string]any{},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(view)
}

func extractCredentials(r *http.Request) (username, password string, ok bool) {
	if u, p, hasBasic := r.BasicAuth(); hasBasic && u != "" && p != "" {
		return u, p, true
	}
	u := strings.TrimSpace(r.Header.Get("X-TC-Device-Key"))
	p := strings.TrimSpace(r.Header.Get("X-TC-Device-Secret"))
	if u != "" && p != "" {
		return u, p, true
	}
	return "", "", false
}

func (p *Proxy) allowRate() bool {
	p.rlMu.Lock()
	defer p.rlMu.Unlock()
	now := time.Now()
	elapsed := now.Sub(p.rlLast).Seconds()
	if elapsed > 0 {
		p.rlTokens += elapsed * float64(p.cfg.RateLimitPerSec)
		maxBurst := float64(p.cfg.RateLimitPerSec)
		if p.rlTokens > maxBurst {
			p.rlTokens = maxBurst
		}
		p.rlLast = now
	}
	if p.rlTokens < 1 {
		return false
	}
	p.rlTokens--
	return true
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"errorCode": code,
		"message":   msg,
	})
}

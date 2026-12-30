package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	mochi "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

// Callbacks bridges LAN sub-device events with the edge runtime (TSL, rules, filter, shadow, metrics).
type Callbacks struct {
	OnPropertyReport    func(ctx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, occurredAt time.Time)
	OnClientConnected   func(subDeviceKey string)
	OnClientCountChange func(count int)
	OnAuthResult        func(result string) // "ok" | "denied" | "rate_limited"
}

type activeSession struct {
	client       *mochi.Client
	subDeviceKey string
	credentialID string
	modelVersion string
}

// Broker embeds a zero-CGO Mochi-MQTT v2 server for LAN sub-device connectivity with
// offline PBKDF2-HMAC-SHA256 authentication, strict per-device topic ACL isolation,
// and immediate kick-on-revoke/unbind (D10 / ADR 0830).
type Broker struct {
	cfg        config.LANMQTTBrokerConfig
	projectKey string
	auth       *Authenticator
	callbacks  Callbacks
	logger     *slog.Logger

	mu       sync.Mutex
	server   *mochi.Server
	listener *listeners.TCP
	started  bool
	addr     string

	sessMu   sync.RWMutex
	sessions map[string]activeSession // key: clientID
}

// New constructs an embedded LAN MQTT broker (not yet listening until Start is called).
func New(cfg config.LANMQTTBrokerConfig, projectKey string, auth *Authenticator, callbacks Callbacks, logger *slog.Logger) *Broker {
	if logger == nil {
		logger = slog.Default()
	}
	return &Broker{
		cfg:        cfg,
		projectKey: projectKey,
		auth:       auth,
		callbacks:  callbacks,
		logger:     logger,
		sessions:   make(map[string]activeSession),
	}
}

// Start binds the LAN MQTT listener and starts serving sub-devices.
// If cfg.Enabled is false, Start is a no-op returning ("", nil).
func (b *Broker) Start(_ context.Context) (string, error) {
	if !b.cfg.Enabled {
		return "", nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return b.addr, nil
	}

	var tlsCfg *tls.Config
	if b.cfg.TLSEnabled {
		cert, err := tls.LoadX509KeyPair(b.cfg.CertFile, b.cfg.KeyFile)
		if err != nil {
			return "", fmt.Errorf("load lan mqtt_broker TLS keypair: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
	} else {
		host, _, _ := net.SplitHostPort(b.cfg.ListenAddr)
		ip := net.ParseIP(host)
		isLoop := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
		if !isLoop {
			if !b.cfg.AllowLANPlaintext {
				return "", fmt.Errorf("lan.mqtt_broker on non-loopback %q without TLS requires allow_lan_plaintext: true", b.cfg.ListenAddr)
			}
			b.logger.Warn("SECURITY NOTICE: embedded LAN MQTT broker listening without TLS on non-loopback address (allow_lan_plaintext=true)",
				"listenAddr", b.cfg.ListenAddr)
		}
	}

	// Silence verbose internal mochi debug logs unless edge logger is debug.
	mochiLogger := slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelError}))
	srv := mochi.New(&mochi.Options{
		InlineClient:           true,
		Logger:                 mochiLogger,
		SysTopicResendInterval: 0,
		Capabilities:           mochi.NewDefaultServerCapabilities(),
	})

	hook := &lanAuthHook{broker: b}
	if err := srv.AddHook(hook, nil); err != nil {
		return "", fmt.Errorf("register lan mqtt auth hook: %w", err)
	}

	tcp := listeners.NewTCP(listeners.Config{
		ID:        "lan-mqtt",
		Address:   b.cfg.ListenAddr,
		TLSConfig: tlsCfg,
	})
	if err := srv.AddListener(tcp); err != nil {
		return "", fmt.Errorf("add lan mqtt listener on %s: %w", b.cfg.ListenAddr, err)
	}
	if err := srv.Serve(); err != nil {
		_ = srv.Close()
		return "", fmt.Errorf("serve lan mqtt broker: %w", err)
	}

	b.server = srv
	b.listener = tcp
	b.addr = tcp.Address()
	b.started = true
	b.logger.Info("embedded LAN MQTT broker started",
		"listenAddr", b.addr,
		"tlsEnabled", b.cfg.TLSEnabled,
		"maxClients", b.cfg.MaxClients,
	)
	return b.addr, nil
}

// ListenAddr returns the actual bound host:port once started.
func (b *Broker) ListenAddr() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.addr
}

// Stop gracefully closes all client sessions and stops the embedded broker.
func (b *Broker) Stop() error {
	b.mu.Lock()
	srv := b.server
	b.server = nil
	b.listener = nil
	b.started = false
	b.mu.Unlock()

	if srv == nil {
		return nil
	}
	err := srv.Close()

	b.sessMu.Lock()
	b.sessions = make(map[string]activeSession)
	b.sessMu.Unlock()
	if b.callbacks.OnClientCountChange != nil {
		b.callbacks.OnClientCountChange(0)
	}
	return err
}

// ActiveClientCount returns the number of currently authenticated LAN sub-device sessions.
func (b *Broker) ActiveClientCount() int {
	b.sessMu.RLock()
	defer b.sessMu.RUnlock()
	return len(b.sessions)
}

// HasActiveSubDevice returns true if at least one authenticated LAN MQTT client is connected for subDeviceKey.
func (b *Broker) HasActiveSubDevice(subDeviceKey string) bool {
	b.sessMu.RLock()
	defer b.sessMu.RUnlock()
	for _, s := range b.sessions {
		if s.subDeviceKey == subDeviceKey {
			return true
		}
	}
	return false
}

// KickRevokedSessions scans all active LAN sessions and immediately disconnects any client whose
// sub-device was unbound/disabled or whose local credential was revoked/expired (D10 / ADR 0830).
func (b *Broker) KickRevokedSessions(now time.Time) int {
	b.mu.Lock()
	srv := b.server
	b.mu.Unlock()
	if srv == nil || b.auth == nil {
		return 0
	}

	var toKick []activeSession
	b.sessMu.RLock()
	for _, sess := range b.sessions {
		if !b.auth.IsCredentialStillValid(sess.subDeviceKey, sess.credentialID, now) {
			toKick = append(toKick, sess)
		}
	}
	b.sessMu.RUnlock()

	for _, sess := range toKick {
		b.logger.Info("disconnecting LAN sub-device due to credential revocation or topology unbind",
			"clientId", sess.client.ID,
			"subDeviceKey", sess.subDeviceKey,
		)
		_ = srv.DisconnectClient(sess.client, packets.Code{Code: 0x87, Reason: "Not authorized"})
	}
	return len(toKick)
}

// HasConnectedSubDevice implements command.LANDownlinkBridge.
func (b *Broker) HasConnectedSubDevice(subDeviceKey string) bool {
	return b.HasActiveSubDevice(subDeviceKey)
}

// PublishDownlinkShadowDesiredRaw pushes pre-marshaled down/shadow/desired bytes to a LAN sub-device.
func (b *Broker) PublishDownlinkShadowDesiredRaw(subDeviceKey string, payload []byte) error {
	b.mu.Lock()
	srv := b.server
	b.mu.Unlock()
	if srv == nil {
		return fmt.Errorf("lan mqtt broker is not running")
	}
	topic := envelope.BuildTopic(b.projectKey, subDeviceKey, "down/shadow/desired")
	return srv.Publish(topic, payload, false, 1)
}

// PublishDownlinkShadowDesired pushes a pending local desired shadow delta to a connected LAN sub-device.
func (b *Broker) PublishDownlinkShadowDesired(subDeviceKey string, desiredVersion int64, delta map[string]any) error {
	b.mu.Lock()
	srv := b.server
	b.mu.Unlock()
	if srv == nil {
		return fmt.Errorf("lan mqtt broker is not running")
	}
	payload, err := json.Marshal(map[string]any{
		"desiredVersion": desiredVersion,
		"delta":          delta,
	})
	if err != nil {
		return err
	}
	topic := envelope.BuildTopic(b.projectKey, subDeviceKey, "down/shadow/desired")
	return srv.Publish(topic, payload, false, 1)
}

// PublishDownlinkCommand forwards a cloud downlink command to tc/v1/{projectKey}/{subDeviceKey}/down/command/{commandId}.
func (b *Broker) PublishDownlinkCommand(subDeviceKey, commandID string, payload []byte) error {
	b.mu.Lock()
	srv := b.server
	b.mu.Unlock()
	if srv == nil {
		return fmt.Errorf("lan mqtt broker is not running")
	}
	topic := envelope.BuildTopic(b.projectKey, subDeviceKey, envelope.TopicDownCommandPrefix+commandID)
	return srv.Publish(topic, payload, false, 1)
}

// PublishDownlinkPropertySet forwards a cloud property set to tc/v1/{projectKey}/{subDeviceKey}/down/property/set.
func (b *Broker) PublishDownlinkPropertySet(subDeviceKey string, payload []byte) error {
	b.mu.Lock()
	srv := b.server
	b.mu.Unlock()
	if srv == nil {
		return fmt.Errorf("lan mqtt broker is not running")
	}
	topic := envelope.BuildTopic(b.projectKey, subDeviceKey, envelope.TopicDownPropertySet)
	return srv.Publish(topic, payload, false, 1)
}

type lanAuthHook struct {
	mochi.HookBase
	broker *Broker
}

func (h *lanAuthHook) ID() string { return "thingslink-edge-lan-zero-trust" }

func (h *lanAuthHook) Provides(b byte) bool {
	return bytes.Contains([]byte{
		mochi.OnConnectAuthenticate,
		mochi.OnACLCheck,
		mochi.OnConnect,
		mochi.OnSubscribed,
		mochi.OnDisconnect,
		mochi.OnPublish,
		mochi.OnPublished,
	}, []byte{b})
}

func (h *lanAuthHook) OnConnectAuthenticate(cl *mochi.Client, pk packets.Packet) bool {
	b := h.broker
	if b.auth == nil {
		return false
	}
	decision := b.auth.Authenticate(cl.Net.Remote, string(pk.Connect.Username), string(pk.Connect.Password))
	if !decision.Allowed {
		if b.callbacks.OnAuthResult != nil {
			if decision.Reason == "rate_limited" {
				b.callbacks.OnAuthResult("rate_limited")
			} else {
				b.callbacks.OnAuthResult("denied")
			}
		}
		return false
	}

	b.sessMu.Lock()
	_, replacing := b.sessions[cl.ID]
	if !replacing && len(b.sessions) >= b.cfg.MaxClients {
		b.sessMu.Unlock()
		if b.callbacks.OnAuthResult != nil {
			b.callbacks.OnAuthResult("denied")
		}
		return false
	}
	b.sessions[cl.ID] = activeSession{
		client:       cl,
		subDeviceKey: decision.SubDeviceKey,
		credentialID: decision.CredentialID,
		modelVersion: decision.ModelVersion,
	}
	count := len(b.sessions)
	b.sessMu.Unlock()

	if b.callbacks.OnAuthResult != nil {
		b.callbacks.OnAuthResult("ok")
	}
	if b.callbacks.OnClientCountChange != nil {
		b.callbacks.OnClientCountChange(count)
	}
	return true
}

func (h *lanAuthHook) OnConnect(cl *mochi.Client, _ packets.Packet) error {
	b := h.broker
	b.sessMu.RLock()
	sess, ok := b.sessions[cl.ID]
	b.sessMu.RUnlock()
	if ok && sess.client == cl && b.callbacks.OnClientConnected != nil {
		go b.callbacks.OnClientConnected(sess.subDeviceKey)
	}
	return nil
}

func (h *lanAuthHook) OnSubscribed(cl *mochi.Client, pk packets.Packet, reasonCodes []byte) {
	if cl == nil || cl.Net.Inline {
		return
	}
	b := h.broker
	if b.callbacks.OnClientConnected == nil {
		return
	}
	b.sessMu.RLock()
	sess, ok := b.sessions[cl.ID]
	b.sessMu.RUnlock()
	if !ok || sess.client != cl || sess.subDeviceKey == "" {
		return
	}
	downPrefix := envelope.TopicPrefix + "/" + b.projectKey + "/" + sess.subDeviceKey + "/"
	for i, sub := range pk.Filters {
		if i < len(reasonCodes) && reasonCodes[i] >= 0x80 {
			continue
		}
		rel := strings.TrimPrefix(sub.Filter, downPrefix)
		if rel == "down/#" || rel == "down/shadow/#" || rel == "down/shadow/desired" {
			go b.callbacks.OnClientConnected(sess.subDeviceKey)
			return
		}
	}
}

func (h *lanAuthHook) OnDisconnect(cl *mochi.Client, _ error, _ bool) {
	b := h.broker
	b.sessMu.Lock()
	removed := false
	if cur, ok := b.sessions[cl.ID]; ok && cur.client == cl {
		delete(b.sessions, cl.ID)
		removed = true
	}
	count := len(b.sessions)
	b.sessMu.Unlock()
	if removed && b.callbacks.OnClientCountChange != nil {
		b.callbacks.OnClientCountChange(count)
	}
}

// OnACLCheck strictly isolates every LAN sub-device to its own namespace:
//   - PUBLISH (write=true):  tc/v1/{projectKey}/{subDeviceKey}/up/<suffix> (no wildcards)
//   - SUBSCRIBE (write=false): tc/v1/{projectKey}/{subDeviceKey}/down/# or down/<suffix>
func (h *lanAuthHook) OnACLCheck(cl *mochi.Client, topic string, write bool) bool {
	if cl == nil || cl.Net.Inline {
		return true
	}
	b := h.broker
	b.sessMu.RLock()
	sess, ok := b.sessions[cl.ID]
	b.sessMu.RUnlock()
	if !ok || sess.client != cl || sess.subDeviceKey == "" {
		return false
	}
	if topic == "" || strings.HasPrefix(topic, "$") || strings.Contains(topic, "..") {
		return false
	}
	basePrefix := envelope.TopicPrefix + "/" + b.projectKey + "/" + sess.subDeviceKey + "/"
	if !strings.HasPrefix(topic, basePrefix) {
		return false
	}
	rel := strings.TrimPrefix(topic, basePrefix)
	if write {
		if !strings.HasPrefix(rel, "up/") || len(rel) <= len("up/") {
			return false
		}
		if strings.ContainsAny(rel, "+#") {
			return false
		}
		return true
	}
	// Subscribe: strictly scoped to own down/# or down/<specific>.
	return rel == "down/#" || (strings.HasPrefix(rel, "down/") && len(rel) > len("down/"))
}

func (h *lanAuthHook) OnPublish(cl *mochi.Client, pk packets.Packet) (packets.Packet, error) {
	if cl != nil && !cl.Net.Inline && len(pk.Payload) > h.broker.cfg.MaxPayloadBytes {
		return pk, packets.Code{Code: 0x95, Reason: "Packet too large"}
	}
	return pk, nil
}

func (h *lanAuthHook) OnPublished(cl *mochi.Client, pk packets.Packet) {
	if cl == nil || cl.Net.Inline {
		return
	}
	b := h.broker
	if b.callbacks.OnPropertyReport == nil {
		return
	}
	b.sessMu.RLock()
	sess, ok := b.sessions[cl.ID]
	b.sessMu.RUnlock()
	if !ok || sess.client != cl {
		return
	}

	expectedTopic := envelope.BuildTopic(b.projectKey, sess.subDeviceKey, "up/property/report")
	if pk.TopicName != expectedTopic {
		return
	}

	props, mv, occurredAt, err := ParseSubDevicePropertyPayload(pk.Payload, sess.modelVersion)
	if err != nil {
		b.logger.Warn("invalid LAN sub-device property payload", "subDeviceKey", sess.subDeviceKey, "error", err)
		return
	}
	b.callbacks.OnPropertyReport(context.Background(), sess.subDeviceKey, mv, props, occurredAt)
}

// ParseSubDevicePropertyPayload decodes either an enveloped {"properties":{...},"modelVersion":...,"occurredAt":...}
// payload or a flat {"temp":25.3} JSON object emitted by a LAN sub-device.
func ParseSubDevicePropertyPayload(raw []byte, defaultModelVersion string) (map[string]json.RawMessage, string, time.Time, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, "", time.Time{}, fmt.Errorf("payload must be a JSON object")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil, "", time.Time{}, fmt.Errorf("unmarshal property payload: %w", err)
	}
	if len(top) == 0 {
		return nil, "", time.Time{}, fmt.Errorf("property payload is empty")
	}

	mv := defaultModelVersion
	if mv == "" {
		mv = "1.0.0"
	}
	occurredAt := time.Now().UTC()

	if propRaw, hasNested := top["properties"]; hasNested {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(propRaw, &nested); err != nil || len(nested) == 0 {
			return nil, "", time.Time{}, fmt.Errorf("properties field must be a non-empty JSON object")
		}
		if mvRaw, ok := top["modelVersion"]; ok {
			var s string
			if json.Unmarshal(mvRaw, &s) == nil && s != "" {
				mv = s
			}
		}
		if tsRaw, ok := top["occurredAt"]; ok {
			var s string
			if json.Unmarshal(tsRaw, &s) == nil && s != "" {
				if parsed, err := envelope.ParseRFC3339UTC(s); err == nil {
					occurredAt = parsed
				}
			}
		}
		return nested, mv, occurredAt, nil
	}

	return top, mv, occurredAt, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

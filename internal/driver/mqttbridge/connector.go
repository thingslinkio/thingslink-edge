package mqttbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

// Connector bridges an external MQTT Broker (physically isolated from ThingsLink Cloud EMQX)
// into ThingsLink Edge PointSamples and southbound write-backs.
// Enforces TLS 1.2+ by default; plaintext tcp:// is allowed ONLY for RFC1918/loopback LAN targets
// when endpoint.AllowLanPlaintext == true.
type Connector struct {
	cfg            canonical.Connector
	secretsBaseDir string
	onError        func(errCode string)
	logger         *slog.Logger

	brokerURI string
	useTLS    bool
	tlsCfg    *tls.Config
	username  string
	password  secrets.SecretString
	hasPass   bool
	qos       byte
	clientID  string
	writeMap  map[string]canonical.ConnectorMapping // subDeviceKey + "\x00" + propertyKey

	runMu      sync.Mutex
	running    bool
	client     pahomqtt.Client
	generation uint64
	emit       api.SampleHandler

	healthMu     sync.RWMutex
	errorCount   atomic.Uint64
	lastError    string
	lastErrorAt  time.Time
	lastSampleAt time.Time
}

// NewConnector constructs an isolated external MQTT bridge connector.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithBaseDirs(cfg, "", "", onError, logger)
}

// NewConnectorWithSecretsDir allows overriding the secrets base directory in tests.
func NewConnectorWithSecretsDir(cfg canonical.Connector, secretsBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithBaseDirs(cfg, secretsBaseDir, "", onError, logger)
}

// NewConnectorWithBaseDirs allows overriding both secrets and CA cert base directories in tests.
func NewConnectorWithBaseDirs(cfg canonical.Connector, secretsBaseDir, caBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "MQTT_BRIDGE" {
		return nil, fmt.Errorf("expected connectorType MQTT_BRIDGE, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}

	u, err := url.Parse(*valid.Endpoint.BrokerURI)
	if err != nil {
		return nil, fmt.Errorf("parse brokerUri: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("brokerUri missing host")
	}

	isTLS := scheme == "tls" || scheme == "ssl" || scheme == "wss"
	isPlain := scheme == "tcp" || scheme == "mqtt"
	if !isTLS && !isPlain {
		return nil, fmt.Errorf("unsupported brokerUri scheme %q", u.Scheme)
	}
	if isPlain {
		if valid.Endpoint.AllowLanPlaintext == nil || !*valid.Endpoint.AllowLanPlaintext {
			return nil, fmt.Errorf("MQTT_BRIDGE plaintext requires allowLanPlaintext=true")
		}
		if err := requireLANOrLoopbackHost(host); err != nil {
			return nil, fmt.Errorf("MQTT_BRIDGE plaintext refused for non-LAN host %q: %w", host, err)
		}
	}

	var tlsCfg *tls.Config
	if isTLS {
		tlsCfg = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
			ServerName:         host,
		}
		if valid.Endpoint.CACertFile != nil {
			pool, err := secrets.LoadCACertPool(*valid.Endpoint.CACertFile, caBaseDir)
			if err != nil {
				return nil, fmt.Errorf("load MQTT_BRIDGE caCertFile: %w", err)
			}
			tlsCfg.RootCAs = pool
		}
	}

	c := &Connector{
		cfg:            valid,
		secretsBaseDir: secretsBaseDir,
		onError:        onError,
		logger:         logger,
		brokerURI:      normalizePahoURI(*valid.Endpoint.BrokerURI),
		useTLS:         isTLS,
		tlsCfg:         tlsCfg,
		qos:            1,
		writeMap:       make(map[string]canonical.ConnectorMapping),
	}
	if valid.Endpoint.QoS != nil {
		c.qos = byte(*valid.Endpoint.QoS)
	}
	if valid.Endpoint.Username != nil {
		c.username = *valid.Endpoint.Username
	}
	if valid.Endpoint.ClientID != nil {
		c.clientID = *valid.Endpoint.ClientID
	} else {
		c.clientID = "tl-edge-bridge-" + valid.ConnectorID[len(valid.ConnectorID)-12:]
	}
	if valid.Endpoint.SecretRef != nil {
		sec, err := secrets.ResolveSecretRefWithBaseDir(*valid.Endpoint.SecretRef, secretsBaseDir)
		if err != nil {
			return nil, fmt.Errorf("resolve MQTT_BRIDGE secretRef: %w", err)
		}
		c.password = sec
		c.hasPass = true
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

// Start establishes the isolated external MQTT client connection and subscribes to configured topics.
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	if c.running {
		return nil
	}
	c.generation = generation
	c.emit = emit

	opts := pahomqtt.NewClientOptions().
		AddBroker(c.brokerURI).
		SetClientID(c.clientID).
		SetCleanSession(true).
		SetAutoReconnect(true).
		SetConnectRetry(false).
		SetKeepAlive(30 * time.Second).
		SetPingTimeout(10 * time.Second).
		SetConnectTimeout(5 * time.Second)
	if c.useTLS && c.tlsCfg != nil {
		opts.SetTLSConfig(c.tlsCfg.Clone())
	}
	if c.username != "" {
		opts.SetUsername(c.username)
	}
	if c.hasPass {
		opts.SetPassword(c.password.Value())
	}

	filters := c.collectTopicFilters()
	opts.SetOnConnectHandler(func(cl pahomqtt.Client) {
		if len(filters) == 0 {
			return
		}
		tok := cl.SubscribeMultiple(filters, c.handleMessage)
		if !tok.WaitTimeout(5*time.Second) || tok.Error() != nil {
			c.recordErr("MQTT_BRIDGE_SUBSCRIBE_FAILED", fmt.Errorf("subscribe failed: %v", tok.Error()))
		}
	})
	opts.SetConnectionLostHandler(func(_ pahomqtt.Client, err error) {
		c.recordErr("MQTT_BRIDGE_DISCONNECTED", err)
	})

	client := pahomqtt.NewClient(opts)
	tok := client.Connect()
	timeout := 5 * time.Second
	if c.cfg.Endpoint.TimeoutMs != nil && *c.cfg.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*c.cfg.Endpoint.TimeoutMs) * time.Millisecond
	}
	select {
	case <-ctx.Done():
		client.Disconnect(100)
		return ctx.Err()
	case <-tok.Done():
		if tok.Error() != nil {
			c.recordErr("MQTT_BRIDGE_CONNECT_FAILED", tok.Error())
			return tok.Error()
		}
	case <-time.After(timeout):
		client.Disconnect(100)
		err := fmt.Errorf("mqtt bridge connect timeout")
		c.recordErr("MQTT_BRIDGE_CONNECT_TIMEOUT", err)
		return err
	}

	c.client = client
	c.running = true
	return nil
}

// Write publishes a southbound property value to the external MQTT broker on the mapped writeTopic.
func (c *Connector) Write(_ context.Context, cmd api.WriteCommand) error {
	m, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok || m.WriteTopic == nil || *m.WriteTopic == "" {
		return fmt.Errorf("no writable MQTT topic configured for %s.%s", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	c.runMu.Lock()
	client := c.client
	c.runMu.Unlock()
	if client == nil || !client.IsConnected() {
		return fmt.Errorf("mqtt bridge client not connected")
	}
	tok := client.Publish(*m.WriteTopic, c.qos, false, []byte(cmd.Value))
	if !tok.WaitTimeout(5 * time.Second) {
		return fmt.Errorf("mqtt bridge publish timeout")
	}
	return tok.Error()
}

// Stop disconnects the isolated external MQTT session cleanly.
func (c *Connector) Stop(_ context.Context) error {
	c.runMu.Lock()
	c.running = false
	cl := c.client
	c.client = nil
	c.runMu.Unlock()
	if cl != nil {
		cl.Disconnect(250)
	}
	return nil
}

func (c *Connector) Health() api.ConnectorHealth {
	c.runMu.Lock()
	running := c.running && c.client != nil && c.client.IsConnected()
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

func (c *Connector) collectTopicFilters() map[string]byte {
	filters := make(map[string]byte)
	for _, m := range c.cfg.Mappings {
		if m.SourceTopic != nil && *m.SourceTopic != "" {
			filters[*m.SourceTopic] = c.qos
		}
	}
	return filters
}

func (c *Connector) handleMessage(_ pahomqtt.Client, msg pahomqtt.Message) {
	topic := msg.Topic()
	payload := msg.Payload()

	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, m := range c.cfg.Mappings {
		if m.SourceTopic == nil || !TopicMatches(*m.SourceTopic, topic) {
			continue
		}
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
		var input any = payload
		if len(steps) == 0 && json.Valid(payload) {
			input = json.RawMessage(payload)
		}
		val, err := converter.Pipeline(input, steps)
		if err != nil {
			c.recordErr("MQTT_BRIDGE_CONVERT_FAILED", err)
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
			c.emit(context.Background(), api.PointSample{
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

// TopicMatches evaluates standard MQTT topic filter matching (+ single-level, # multi-level).
func TopicMatches(filter, topic string) bool {
	if filter == topic {
		return true
	}
	fParts := strings.Split(filter, "/")
	tParts := strings.Split(topic, "/")
	for i := 0; i < len(fParts); i++ {
		fp := fParts[i]
		if fp == "#" {
			return i == len(fParts)-1
		}
		if i >= len(tParts) {
			return false
		}
		if fp != "+" && fp != tParts[i] {
			return false
		}
	}
	return len(fParts) == len(tParts)
}

func normalizePahoURI(raw string) string {
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mqtt://") {
		return "tcp://" + raw[len("mqtt://"):]
	}
	return raw
}

func requireLANOrLoopbackHost(host string) error {
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if isLANOrLoopbackIP(ip) {
			return nil
		}
		return fmt.Errorf("IP %s is not RFC1918 private LAN or loopback", ip)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("cannot verify LAN/loopback address for host %q", host)
	}
	for _, ip := range ips {
		if !isLANOrLoopbackIP(ip) {
			return fmt.Errorf("resolved IP %s is not RFC1918 private LAN or loopback", ip)
		}
	}
	return nil
}

func isLANOrLoopbackIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	return false
}

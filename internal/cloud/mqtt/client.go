package mqtt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

// ErrNotReady indicates the MQTT transport has not completed CONNACK + SUBACK on down/#.
var ErrNotReady = errors.New("mqtt transport is not ready (waiting for CONNACK+SUBACK)")

// DownlinkHandlers receives validated messages delivered on tc/v1/{projectKey}/{gatewayKey}/down/#.
type DownlinkHandlers struct {
	OnUplinkReceipt func(receipt envelope.UplinkReceiptPayload)
	OnConfig        func(rawPayload []byte)
	OnCommand       func(commandID string, cmd envelope.DownlinkCommandPayload)
	OnPropertySet   func(pset envelope.DownlinkPropertySetPayload)
	OnDisconnect    func(err error)
}

// Client manages the encrypted Northbound MQTTS (tls://) or WSS (wss://) connection.
// It marks the channel ready ONLY AFTER receiving SUBACK on tc/v1/{projectKey}/{gatewayKey}/down/#.
type Client struct {
	cfg        config.CloudConfig
	creds      *secrets.Credentials
	brokerHost string
	logger     *slog.Logger
	handlers   DownlinkHandlers

	mu             sync.Mutex
	client         paho.Client
	ready          atomic.Bool
	connectTimeout time.Duration
	publishTimeout time.Duration

	waiterMu    sync.Mutex
	timeWaiters map[string]chan envelope.TimeReplyPayload
}

// NewClient constructs a hardened MQTTS/WSS client without connecting yet.
func NewClient(cfg config.CloudConfig, creds *secrets.Credentials, handlers DownlinkHandlers, logger *slog.Logger) (*Client, error) {
	if creds == nil {
		return nil, fmt.Errorf("credentials are required")
	}
	parsed, err := url.Parse(strings.TrimSpace(cfg.MQTTBrokerURI))
	if err != nil || parsed.Hostname() == "" {
		return nil, fmt.Errorf("invalid mqtt_broker_uri")
	}
	if parsed.Scheme != "tls" && parsed.Scheme != "wss" {
		return nil, fmt.Errorf("mqtt_broker_uri scheme must be tls:// or wss://, got %q", parsed.Scheme)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{
		cfg:            cfg,
		creds:          creds,
		brokerHost:     parsed.Hostname(),
		logger:         logger,
		handlers:       handlers,
		connectTimeout: 15 * time.Second,
		publishTimeout: 10 * time.Second,
		timeWaiters:    make(map[string]chan envelope.TimeReplyPayload),
	}, nil
}

// IsReady returns true ONLY when MQTT is connected AND SUBACK on down/# has succeeded.
func (c *Client) IsReady() bool {
	if !c.ready.Load() {
		return false
	}
	c.mu.Lock()
	cli := c.client
	c.mu.Unlock()
	return cli != nil && cli.IsConnectionOpen()
}

// ConnectOnce establishes a fresh TLS/WSS MQTT session and subscribes QoS 1 to down/#.
// The channel is marked ready ONLY after SUBACK succeeds.
func (c *Client) ConnectOnce(ctx context.Context) error {
	c.Disconnect()

	opts := paho.NewClientOptions()
	opts.AddBroker(c.cfg.MQTTBrokerURI)
	opts.SetClientID(buildClientID(c.cfg.ProjectKey, c.cfg.GatewayKey))
	opts.SetProtocolVersion(4) // MQTT 3.1.1
	opts.SetCleanSession(true)
	opts.SetAutoReconnect(false)
	opts.SetOrderMatters(false)
	opts.SetKeepAlive(30 * time.Second)
	opts.SetPingTimeout(10 * time.Second)
	opts.SetConnectTimeout(c.connectTimeout)
	opts.SetWriteTimeout(c.publishTimeout)
	opts.SetTLSConfig(c.creds.TLSConfigForHost(c.brokerHost))

	applyConnectAuth(opts, c.cfg, c.creds)

	opts.SetConnectionLostHandler(func(_ paho.Client, err error) {
		wasReady := c.ready.Swap(false)
		c.failAllTimeWaiters()
		if wasReady && c.handlers.OnDisconnect != nil {
			c.handlers.OnDisconnect(err)
		}
	})

	cli := paho.NewClient(opts)

	// Step 1: CONNECT -> CONNACK
	connTok := cli.Connect()
	if err := waitToken(ctx, connTok, c.connectTimeout); err != nil {
		cli.Disconnect(50)
		return fmt.Errorf("mqtt connect: %w", err)
	}

	// Step 2: SUBSCRIBE tc/v1/{projectKey}/{gatewayKey}/down/# QoS 1 -> SUBACK
	downFilter := envelope.BuildTopic(c.cfg.ProjectKey, c.cfg.GatewayKey, envelope.TopicDownWildcard)
	subTok := cli.Subscribe(downFilter, 1, c.handleDownlinkMessage)
	if err := waitToken(ctx, subTok, c.connectTimeout); err != nil {
		cli.Disconnect(50)
		return fmt.Errorf("mqtt subscribe %s: %w", downFilter, err)
	}

	// Verify broker did not return MQTT 0x80 (SUBACK failure).
	if st, ok := subTok.(*paho.SubscribeToken); ok {
		if res := st.Result(); res != nil {
			if code, exists := res[downFilter]; exists && code >= 0x80 {
				cli.Disconnect(50)
				return fmt.Errorf("mqtt suback rejected %s with code 0x%02x", downFilter, code)
			}
		}
	}

	// Step 3: Mark ready ONLY AFTER SUBACK succeeds.
	c.mu.Lock()
	c.client = cli
	c.ready.Store(true)
	c.mu.Unlock()
	return nil
}

// Disconnect closes the active MQTT session and marks the transport not ready.
func (c *Client) Disconnect() {
	c.ready.Store(false)
	c.mu.Lock()
	cli := c.client
	c.client = nil
	c.mu.Unlock()
	c.failAllTimeWaiters()
	if cli != nil && cli.IsConnected() {
		cli.Disconnect(250)
	}
}

// Publish sends a QoS 1, retained=false message under tc/v1/{projectKey}/{gatewayKey}/{topicSuffix}.
// Returning nil confirms Broker PUBACK only — callers MUST wait for down/uplink/receipt PERSISTED
// before dequeuing telemetry!
func (c *Client) Publish(ctx context.Context, topicSuffix string, payload []byte) error {
	if !c.IsReady() {
		return ErrNotReady
	}
	c.mu.Lock()
	cli := c.client
	c.mu.Unlock()
	if cli == nil {
		return ErrNotReady
	}

	fullTopic := envelope.BuildTopic(c.cfg.ProjectKey, c.cfg.GatewayKey, topicSuffix)
	tok := cli.Publish(fullTopic, 1, false, payload)
	if err := waitToken(ctx, tok, c.publishTimeout); err != nil {
		return fmt.Errorf("mqtt publish %s: %w", topicSuffix, err)
	}
	return nil
}

// RequestTimeSync executes the authenticated MQTT up/time/request <-> down/time/reply handshake.
func (c *Client) RequestTimeSync(ctx context.Context) (envelope.TimeReplyPayload, time.Duration, error) {
	reqID, err := envelope.NewRequestIDHex()
	if err != nil {
		return envelope.TimeReplyPayload{}, 0, err
	}
	payload, err := (envelope.TimeRequestPayload{RequestID: reqID}).Encode()
	if err != nil {
		return envelope.TimeReplyPayload{}, 0, err
	}

	ch := make(chan envelope.TimeReplyPayload, 1)
	c.waiterMu.Lock()
	c.timeWaiters[reqID] = ch
	c.waiterMu.Unlock()
	defer func() {
		c.waiterMu.Lock()
		delete(c.timeWaiters, reqID)
		c.waiterMu.Unlock()
	}()

	start := time.Now()
	if err := c.Publish(ctx, envelope.TopicUpTimeRequest, payload); err != nil {
		return envelope.TimeReplyPayload{}, time.Since(start), err
	}

	select {
	case reply, ok := <-ch:
		if !ok {
			return envelope.TimeReplyPayload{}, time.Since(start), fmt.Errorf("mqtt disconnected while awaiting time reply")
		}
		return reply, time.Since(start), nil
	case <-ctx.Done():
		return envelope.TimeReplyPayload{}, time.Since(start), ctx.Err()
	}
}

func (c *Client) handleDownlinkMessage(_ paho.Client, msg paho.Message) {
	suffix, commandID, ok := envelope.ParseDownlinkTopic(c.cfg.ProjectKey, c.cfg.GatewayKey, msg.Topic())
	if !ok {
		c.logger.Warn("ignoring unexpected mqtt downlink topic", "topic", msg.Topic())
		return
	}
	payload := append([]byte(nil), msg.Payload()...)

	switch {
	case suffix == envelope.TopicDownTimeReply:
		reply, err := envelope.DecodeTimeReply(payload)
		if err != nil {
			c.logger.Warn("invalid down/time/reply", "error", err)
			return
		}
		c.waiterMu.Lock()
		if ch, exists := c.timeWaiters[reply.RequestID]; exists {
			delete(c.timeWaiters, reply.RequestID)
			ch <- reply
		}
		c.waiterMu.Unlock()

	case suffix == envelope.TopicDownUplinkReceipt:
		receipt, err := envelope.DecodeUplinkReceipt(payload)
		if err != nil {
			c.logger.Warn("invalid down/uplink/receipt", "error", err)
			return
		}
		if c.handlers.OnUplinkReceipt != nil {
			c.handlers.OnUplinkReceipt(receipt)
		}

	case suffix == envelope.TopicDownConfig:
		if c.handlers.OnConfig != nil {
			c.handlers.OnConfig(payload)
		}

	case commandID != "":
		cmd, err := envelope.DecodeDownlinkCommand(payload)
		if err != nil {
			c.logger.Warn("invalid down/command payload", "commandId", commandID, "error", err)
			return
		}
		if c.handlers.OnCommand != nil {
			c.handlers.OnCommand(commandID, cmd)
		}

	case suffix == envelope.TopicDownPropertySet:
		pset, err := envelope.DecodeDownlinkPropertySet(payload)
		if err != nil {
			c.logger.Warn("invalid down/property/set payload", "error", err)
			return
		}
		if c.handlers.OnPropertySet != nil {
			c.handlers.OnPropertySet(pset)
		}

	default:
		c.logger.Debug("unhandled downlink suffix", "suffix", suffix)
	}
}

func (c *Client) failAllTimeWaiters() {
	c.waiterMu.Lock()
	for id, ch := range c.timeWaiters {
		close(ch)
		delete(c.timeWaiters, id)
	}
	c.waiterMu.Unlock()
}

func waitToken(ctx context.Context, tok paho.Token, timeout time.Duration) error {
	done := make(chan struct{})
	go func() {
		tok.Wait()
		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-done:
		return tok.Error()
	case <-timer.C:
		return fmt.Errorf("operation timed out after %s", timeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func buildClientID(projectKey, gatewayKey string) string {
	id := "tl-edge-" + projectKey + "-" + gatewayKey
	if len(id) > 64 {
		return id[:64]
	}
	return id
}

func applyConnectAuth(opts *paho.ClientOptions, cfg config.CloudConfig, creds *secrets.Credentials) {
	if creds == nil {
		return
	}
	switch creds.Mode {
	case config.AuthModeToken:
		switch creds.AuthStyle {
		case config.AuthStyleV2Token:
			// Explicit v2 dual-secret token mode: Username = 64-hex accessToken, Password = full projectSecret.
			opts.SetUsername(creds.AccessToken())
			opts.SetPassword(creds.ProjectSecret())
		default:
			// Canonical ThingsLink one-device-one-secret contract (matches EmqxAuthService & HTTPS sync-manifest):
			// Username = "{projectKey}/{gatewayKey}", Password = "{deviceSecret}".
			opts.SetUsername(cfg.ProjectKey + "/" + cfg.GatewayKey)
			opts.SetPassword(creds.AccessToken())
		}
	case config.AuthModeX509MTLS:
		// ADR 0821: send canonical "{projectKey}/{gatewayKey}" username with NO password so EMQX auth
		// cross-checks the X.509 certificate binding (zero password downgrade) and durable uplink
		// handoff validates MqttUplinkTopic.belongsTo(username).
		opts.SetUsername(cfg.ProjectKey + "/" + cfg.GatewayKey)
	}
}

package config

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	AuthModeToken    = "token"
	AuthModeSecret   = "secret"
	AuthModeX509MTLS = "x509_mtls"

	TSLModeStrict            = "strict"
	TSLModeDropInvalidFields = "drop_invalid_fields"

	// AuthStyleDeviceSecret is the canonical ThingsLink one-device-one-secret contract:
	// MQTT Username = "{projectKey}/{gatewayKey}", Password = "{deviceSecret}" (same 0600 file as HTTPS sync-manifest).
	AuthStyleDeviceSecret = "device_secret"
	// AuthStyleV2Token is the optional dual-secret token mode:
	// MQTT Username = "{accessToken}" (64-hex), Password = "{projectSecret}" (from project_secret_file).
	AuthStyleV2Token = "v2_token"

	MinBufferBytesLimit int64 = 64 * 1024               // 64 KiB
	MaxBufferBytesLimit int64 = 10 * 1024 * 1024 * 1024 // 10 GiB
	DefaultBufferBytes  int64 = 256 * 1024 * 1024       // 256 MiB
)

var (
	envPlaceholderRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	keyPatternRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	validLogLevels   = map[string]struct{}{"debug": {}, "info": {}, "warn": {}, "error": {}}
	validLogFormats  = map[string]struct{}{"json": {}, "text": {}}
	validParities    = map[string]struct{}{"N": {}, "E": {}, "O": {}}
)

// Config is the strict root configuration matching configs/edge.example.yaml.
type Config struct {
	Edge          EdgeConfig          `yaml:"edge"`
	Cloud         CloudConfig         `yaml:"cloud"`
	Storage       StorageConfig       `yaml:"storage"`
	Backfill      BackfillConfig      `yaml:"backfill"`
	Drivers       DriversConfig       `yaml:"drivers"`
	Discovery     DiscoveryConfig     `yaml:"discovery"`
	LAN           LANConfig           `yaml:"lan"`
	TSL           TSLConfig           `yaml:"tsl"`
	Sandbox       SandboxConfig       `yaml:"sandbox"`
	Observability ObservabilityConfig `yaml:"observability"`
}

// EdgeConfig defines node identity, data directory, and structured logging settings.
type EdgeConfig struct {
	NodeName  string `yaml:"node_name"`
	DataDir   string `yaml:"data_dir"`
	LogLevel  string `yaml:"log_level"`
	LogFormat string `yaml:"log_format"`
}

// CloudConfig defines Northbound MQTTS/WSS + HTTPS endpoints, credentials, TLS, and reconnect policy.
type CloudConfig struct {
	MQTTBrokerURI        string          `yaml:"mqtt_broker_uri"`
	HTTPSBaseURL         string          `yaml:"https_base_url"`
	ProjectKey           string          `yaml:"project_key"`
	GatewayKey           string          `yaml:"gateway_key"`
	Auth                 AuthConfig      `yaml:"auth"`
	TLS                  TLSConfig       `yaml:"tls"`
	Reconnect            ReconnectConfig `yaml:"reconnect"`
	HeartbeatIntervalSec int             `yaml:"heartbeat_interval_sec"`
}

// AuthConfig configures device authentication (one-device-one-secret token or X.509 mTLS).
type AuthConfig struct {
	Mode                  string `yaml:"mode"`
	AuthStyle             string `yaml:"auth_style,omitempty"`
	AccessTokenFile       string `yaml:"access_token_file"`
	ProjectSecretFile     string `yaml:"project_secret_file,omitempty"`
	ClientCertFile        string `yaml:"client_cert_file"`
	ClientKeyFile         string `yaml:"client_key_file"`
	CACertFile            string `yaml:"ca_cert_file,omitempty"`
	ReloadIntervalSeconds int    `yaml:"reload_interval_seconds,omitempty"`
}

// TLSConfig enforces TLS 1.2+ with full chain and hostname verification (no insecure skip option).
type TLSConfig struct {
	CACertFile string `yaml:"ca_cert_file"`
	MinVersion string `yaml:"min_version"`
}

// ReconnectConfig bounds exponential backoff with jitter for Northbound connections.
type ReconnectConfig struct {
	InitialBackoffMs int     `yaml:"initial_backoff_ms"`
	MaxBackoffMs     int     `yaml:"max_backoff_ms"`
	JitterFactor     float64 `yaml:"jitter_factor"`
}

// StorageConfig configures embedded SQLite WAL persistence and bounded ring quotas.
type StorageConfig struct {
	SQLitePath           string `yaml:"sqlite_path"`
	MaxBufferBytes       int64  `yaml:"max_buffer_bytes"`
	MaxDLQEntries        int    `yaml:"max_dlq_entries"`
	CommandDedupTTLHours int    `yaml:"command_dedup_ttl_hours"`
}

// BackfillConfig configures the P1 low-priority backfill token bucket, HTTP gzip batching, and quota backoff.
type BackfillConfig struct {
	MaxBatchesPerSec       int   `yaml:"max_batches_per_sec"`
	MaxItemsPerBatch       int   `yaml:"max_items_per_batch"`
	MaxBatchBytes          int   `yaml:"max_batch_bytes"`
	QuotaBackoffInitialSec int   `yaml:"quota_backoff_initial_sec"`
	QuotaBackoffMaxSec     int   `yaml:"quota_backoff_max_sec"`
	HTTPGzipEnabled        *bool `yaml:"http_gzip_enabled,omitempty"`
	HTTPMaxItemsPerBatch   int   `yaml:"http_max_items_per_batch,omitempty"`
	HTTPMaxRawBytes        int   `yaml:"http_max_raw_bytes,omitempty"`
	HTTPMaxCompressedBytes int   `yaml:"http_max_compressed_bytes,omitempty"`
}

// HTTPGzipActive returns whether HTTPS gzip bulk backfill is preferred (defaults to true).
func (b BackfillConfig) HTTPGzipActive() bool {
	if b.HTTPGzipEnabled == nil {
		return true
	}
	return *b.HTTPGzipEnabled
}

// LANConfig configures the optional embedded LAN Mochi-MQTT broker and LAN HTTP proxy (D10 / ADR 0830).
type LANConfig struct {
	MQTTBroker LANMQTTBrokerConfig `yaml:"mqtt_broker"`
	HTTPProxy  LANHTTPProxyConfig  `yaml:"http_proxy"`
}

// LANMQTTBrokerConfig configures the embedded Mochi-MQTT broker (disabled by default).
type LANMQTTBrokerConfig struct {
	Enabled           bool   `yaml:"enabled"`
	ListenAddr        string `yaml:"listen_addr"`
	TLSEnabled        bool   `yaml:"tls_enabled"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	AllowLANPlaintext bool   `yaml:"allow_lan_plaintext"`
	MaxClients        int    `yaml:"max_clients"`
	MaxPayloadBytes   int    `yaml:"max_payload_bytes"`
}

// LANHTTPProxyConfig configures the optional LAN HTTP proxy for non-MQTT sub-devices (disabled by default).
type LANHTTPProxyConfig struct {
	Enabled           bool   `yaml:"enabled"`
	ListenAddr        string `yaml:"listen_addr"`
	TLSEnabled        bool   `yaml:"tls_enabled"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	AllowLANPlaintext bool   `yaml:"allow_lan_plaintext"`
	MaxBodyBytes      int    `yaml:"max_body_bytes"`
	RateLimitPerSec   int    `yaml:"rate_limit_per_sec"`
}

// TSLConfig configures local immutable thing-model validation (ADR 0830).
type TSLConfig struct {
	Enabled bool   `yaml:"enabled"`
	Mode    string `yaml:"mode"` // strict | drop_invalid_fields
}

// SandboxConfig configures offline custom protocol codec sandboxes (D11 / wazero WASM + optional goja JS).
type SandboxConfig struct {
	WASM WASMSandboxConfig `yaml:"wasm"`
	JS   JSSandboxConfig   `yaml:"js"`
}

// WASMSandboxConfig configures the pure-Go zero-WASI wazero WASM codec sandbox.
type WASMSandboxConfig struct {
	Enabled        bool `yaml:"enabled"`
	TimeoutMs      int  `yaml:"timeout_ms"`
	MaxModuleBytes int  `yaml:"max_module_bytes"`
	MaxMemoryPages int  `yaml:"max_memory_pages"`
	MaxOutputBytes int  `yaml:"max_output_bytes"`
}

// JSSandboxConfig configures the optional goja JS codec sandbox (disabled by default).
type JSSandboxConfig struct {
	Enabled           bool `yaml:"enabled"`
	TimeoutMs         int  `yaml:"timeout_ms"`
	MaxCallStackDepth int  `yaml:"max_call_stack_depth"`
	MaxOutputBytes    int  `yaml:"max_output_bytes"`
}

// DriversConfig configures Southbound industrial drivers (Modbus RTU / TCP).
type DriversConfig struct {
	ModbusRTU ModbusRTUDriverConfig `yaml:"modbus_rtu"`
	ModbusTCP ModbusTCPDriverConfig `yaml:"modbus_tcp"`
}

// ModbusRTUDriverConfig configures RS485/RS232 serial buses.
type ModbusRTUDriverConfig struct {
	Enabled bool                `yaml:"enabled"`
	Buses   []ModbusRTUBusEntry `yaml:"buses"`
}

// ModbusRTUBusEntry defines one physical serial bus.
type ModbusRTUBusEntry struct {
	ID           string `yaml:"id"`
	Device       string `yaml:"device"`
	BaudRate     int    `yaml:"baud_rate"`
	DataBits     int    `yaml:"data_bits"`
	Parity       string `yaml:"parity"`
	StopBits     int    `yaml:"stop_bits"`
	TimeoutMs    int    `yaml:"timeout_ms"`
	FrameDelayMs int    `yaml:"frame_delay_ms"`
}

// ModbusTCPDriverConfig configures Modbus TCP endpoints.
type ModbusTCPDriverConfig struct {
	Enabled   bool                     `yaml:"enabled"`
	Endpoints []ModbusTCPEndpointEntry `yaml:"endpoints"`
}

// ModbusTCPEndpointEntry defines one Modbus TCP target.
type ModbusTCPEndpointEntry struct {
	ID        string `yaml:"id"`
	Address   string `yaml:"address"`
	TimeoutMs int    `yaml:"timeout_ms"`
}

// DiscoveryConfig configures controlled low-frequency sub-device discovery (ADR 0829).
// Disabled by default; when enabled, probes ONLY explicit administrator allowlist targets
// at scan_interval_sec >= 60 (unbounded subnet/port scanning is forbidden).
type DiscoveryConfig struct {
	Enabled          bool                `yaml:"enabled"`
	ScanIntervalSec  int                 `yaml:"scan_interval_sec"`
	ProbeTimeoutMs   int                 `yaml:"probe_timeout_ms"`
	BACnetTargets    []string            `yaml:"bacnet_targets"`
	OPCUAEndpoints   []string            `yaml:"opcua_endpoints"`
	ModbusTCPTargets []string            `yaml:"modbus_tcp_targets"`
	S7Targets        []S7DiscoveryTarget `yaml:"s7_targets"`
}

// S7DiscoveryTarget declares one explicit Siemens S7 PLC target for controlled handshake probing.
type S7DiscoveryTarget struct {
	Address  string `yaml:"address"`
	Rack     int    `yaml:"rack"`
	Slot     int    `yaml:"slot"`
	PLCModel string `yaml:"plc_model"`
}

// ObservabilityConfig configures loopback-only read-only diagnostics and Prometheus /metrics.
type ObservabilityConfig struct {
	ListenAddr     string `yaml:"listen_addr"`
	MetricsEnabled bool   `yaml:"metrics_enabled"`
}

// DefaultConfig returns a Config initialized with safe L1 defaults.
func DefaultConfig() Config {
	return Config{
		Edge: EdgeConfig{
			NodeName:  "thingslink-edge",
			DataDir:   "/var/lib/thingslink-edge",
			LogLevel:  "info",
			LogFormat: "json",
		},
		Cloud: CloudConfig{
			Auth: AuthConfig{
				Mode:                  AuthModeToken,
				AuthStyle:             AuthStyleDeviceSecret,
				ReloadIntervalSeconds: 30,
			},
			TLS: TLSConfig{
				MinVersion: "1.2",
			},
			Reconnect: ReconnectConfig{
				InitialBackoffMs: 1000,
				MaxBackoffMs:     32000,
				JitterFactor:     0.15,
			},
			HeartbeatIntervalSec: 60,
		},
		Storage: StorageConfig{
			SQLitePath:           "/var/lib/thingslink-edge/edge.db",
			MaxBufferBytes:       DefaultBufferBytes,
			MaxDLQEntries:        2000,
			CommandDedupTTLHours: 168,
		},
		Backfill: BackfillConfig{
			MaxBatchesPerSec:       10,
			MaxItemsPerBatch:       50,
			MaxBatchBytes:          65536,
			QuotaBackoffInitialSec: 30,
			QuotaBackoffMaxSec:     300,
			HTTPMaxItemsPerBatch:   500,
			HTTPMaxRawBytes:        1887436,
			HTTPMaxCompressedBytes: 491520,
		},
		Discovery: DiscoveryConfig{
			Enabled:         false,
			ScanIntervalSec: 300,
			ProbeTimeoutMs:  2000,
		},
		LAN: LANConfig{
			MQTTBroker: LANMQTTBrokerConfig{
				Enabled:           false,
				ListenAddr:        "127.0.0.1:1883",
				TLSEnabled:        false,
				AllowLANPlaintext: false,
				MaxClients:        256,
				MaxPayloadBytes:   65536,
			},
			HTTPProxy: LANHTTPProxyConfig{
				Enabled:           false,
				ListenAddr:        "127.0.0.1:18080",
				TLSEnabled:        false,
				AllowLANPlaintext: false,
				MaxBodyBytes:      65536,
				RateLimitPerSec:   100,
			},
		},
		TSL: TSLConfig{
			Enabled: true,
			Mode:    TSLModeDropInvalidFields,
		},
		Sandbox: SandboxConfig{
			WASM: WASMSandboxConfig{
				Enabled:        true,
				TimeoutMs:      100,
				MaxModuleBytes: 4 * 1024 * 1024,
				MaxMemoryPages: 256,
				MaxOutputBytes: 65536,
			},
			JS: JSSandboxConfig{
				Enabled:           false,
				TimeoutMs:         100,
				MaxCallStackDepth: 64,
				MaxOutputBytes:    65536,
			},
		},
		Observability: ObservabilityConfig{
			ListenAddr:     "127.0.0.1:9108",
			MetricsEnabled: true,
		},
	}
}

// LoadFile reads a YAML file, expands ${VAR} placeholders from the environment,
// decodes strictly with KnownFields(true), and validates all invariants.
func LoadFile(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("config file path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config file %q: %w", path, err)
	}
	return ParseYAML(raw, os.LookupEnv)
}

// ParseYAML expands ${VAR} placeholders using lookupEnv, decodes strictly with KnownFields(true),
// and validates all closed-set and numeric bounds.
func ParseYAML(raw []byte, lookupEnv func(string) (string, bool)) (Config, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	expanded := expandEnvPlaceholders(string(raw), lookupEnv)

	cfg := DefaultConfig()
	dec := yaml.NewDecoder(bytes.NewBufferString(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if err == io.EOF {
			return Config{}, fmt.Errorf("config YAML is empty")
		}
		return Config{}, fmt.Errorf("decode config YAML: %w", err)
	}
	// Reject trailing multi-document YAML.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, fmt.Errorf("config YAML must contain a single document")
	}

	if cfg.Cloud.Auth.AuthStyle == "" {
		cfg.Cloud.Auth.AuthStyle = AuthStyleDeviceSecret
	}
	if cfg.Cloud.Auth.Mode == AuthModeSecret {
		cfg.Cloud.Auth.Mode = AuthModeToken
	}
	if cfg.Cloud.Auth.ReloadIntervalSeconds == 0 {
		cfg.Cloud.Auth.ReloadIntervalSeconds = 30
	}
	if cfg.Cloud.TLS.CACertFile == "" && cfg.Cloud.Auth.CACertFile != "" {
		cfg.Cloud.TLS.CACertFile = cfg.Cloud.Auth.CACertFile
	}
	if cfg.Backfill.HTTPMaxItemsPerBatch == 0 {
		cfg.Backfill.HTTPMaxItemsPerBatch = 500
	}
	if cfg.Backfill.HTTPMaxRawBytes == 0 {
		cfg.Backfill.HTTPMaxRawBytes = 1887436
	}
	if cfg.Backfill.HTTPMaxCompressedBytes == 0 {
		cfg.Backfill.HTTPMaxCompressedBytes = 491520
	}
	if cfg.TSL.Mode == "" {
		cfg.TSL.Mode = TSLModeDropInvalidFields
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// expandEnvPlaceholders replaces ${VAR} using lookupEnv without mutating unrelated $ characters.
func expandEnvPlaceholders(input string, lookupEnv func(string) (string, bool)) string {
	return envPlaceholderRe.ReplaceAllStringFunc(input, func(match string) string {
		sub := envPlaceholderRe.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		if val, ok := lookupEnv(sub[1]); ok {
			return val
		}
		return ""
	})
}

// Validate checks every closed-set enum, URL scheme, key format, and numeric bound.
func (c *Config) Validate() error {
	if err := validateText(c.Edge.NodeName, "edge.node_name", 128); err != nil {
		return err
	}
	if strings.TrimSpace(c.Edge.DataDir) == "" {
		return fmt.Errorf("edge.data_dir is required")
	}
	if _, ok := validLogLevels[c.Edge.LogLevel]; !ok {
		return fmt.Errorf("edge.log_level must be one of debug|info|warn|error, got %q", c.Edge.LogLevel)
	}
	if _, ok := validLogFormats[c.Edge.LogFormat]; !ok {
		return fmt.Errorf("edge.log_format must be one of json|text, got %q", c.Edge.LogFormat)
	}

	// Cloud endpoints (strictly encrypted schemes only).
	mqttURL, err := url.Parse(strings.TrimSpace(c.Cloud.MQTTBrokerURI))
	if err != nil || mqttURL.Hostname() == "" {
		return fmt.Errorf("cloud.mqtt_broker_uri must be a valid URI with host")
	}
	if mqttURL.Scheme != "tls" && mqttURL.Scheme != "wss" {
		return fmt.Errorf("cloud.mqtt_broker_uri scheme must be tls:// or wss://, got %q", mqttURL.Scheme)
	}

	httpsURL, err := url.Parse(strings.TrimSpace(c.Cloud.HTTPSBaseURL))
	if err != nil || httpsURL.Hostname() == "" {
		return fmt.Errorf("cloud.https_base_url must be a valid HTTPS URL with host")
	}
	if httpsURL.Scheme != "https" {
		return fmt.Errorf("cloud.https_base_url scheme must be https://, got %q", httpsURL.Scheme)
	}

	if !keyPatternRe.MatchString(c.Cloud.ProjectKey) {
		return fmt.Errorf("cloud.project_key is required and must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
	}
	if !keyPatternRe.MatchString(c.Cloud.GatewayKey) {
		return fmt.Errorf("cloud.gateway_key is required and must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
	}

	switch c.Cloud.Auth.Mode {
	case AuthModeToken, AuthModeSecret:
		if strings.TrimSpace(c.Cloud.Auth.AccessTokenFile) == "" {
			return fmt.Errorf("cloud.auth.access_token_file is required when auth.mode=token|secret")
		}
		switch c.Cloud.Auth.AuthStyle {
		case "", AuthStyleDeviceSecret:
			// Standard one-device-one-secret mode (username=projectKey/gatewayKey, password=accessToken).
		case AuthStyleV2Token:
			if strings.TrimSpace(c.Cloud.Auth.ProjectSecretFile) == "" {
				return fmt.Errorf("cloud.auth.project_secret_file is required when auth_style=v2_token")
			}
		default:
			return fmt.Errorf("cloud.auth.auth_style unsupported: %q", c.Cloud.Auth.AuthStyle)
		}
	case AuthModeX509MTLS:
		if strings.TrimSpace(c.Cloud.Auth.ClientCertFile) == "" || strings.TrimSpace(c.Cloud.Auth.ClientKeyFile) == "" {
			return fmt.Errorf("cloud.auth.client_cert_file and client_key_file are required when auth.mode=x509_mtls")
		}
	default:
		return fmt.Errorf("cloud.auth.mode must be token, secret, or x509_mtls, got %q", c.Cloud.Auth.Mode)
	}
	if c.Cloud.Auth.ReloadIntervalSeconds < 5 || c.Cloud.Auth.ReloadIntervalSeconds > 86400 {
		return fmt.Errorf("cloud.auth.reload_interval_seconds must be in 5..86400")
	}

	if c.Cloud.TLS.MinVersion != "1.2" && c.Cloud.TLS.MinVersion != "1.3" {
		return fmt.Errorf("cloud.tls.min_version must be 1.2 or 1.3, got %q", c.Cloud.TLS.MinVersion)
	}

	if c.Cloud.Reconnect.InitialBackoffMs < 100 || c.Cloud.Reconnect.InitialBackoffMs > 60000 {
		return fmt.Errorf("cloud.reconnect.initial_backoff_ms must be in 100..60000")
	}
	if c.Cloud.Reconnect.MaxBackoffMs < c.Cloud.Reconnect.InitialBackoffMs || c.Cloud.Reconnect.MaxBackoffMs > 600000 {
		return fmt.Errorf("cloud.reconnect.max_backoff_ms must be in initial_backoff_ms..600000")
	}
	if c.Cloud.Reconnect.JitterFactor < 0 || c.Cloud.Reconnect.JitterFactor > 0.5 {
		return fmt.Errorf("cloud.reconnect.jitter_factor must be in 0.0..0.5")
	}
	if c.Cloud.HeartbeatIntervalSec < 15 || c.Cloud.HeartbeatIntervalSec > 3600 {
		return fmt.Errorf("cloud.heartbeat_interval_sec must be in 15..3600")
	}

	if strings.TrimSpace(c.Storage.SQLitePath) == "" {
		return fmt.Errorf("storage.sqlite_path is required")
	}
	if c.Storage.MaxBufferBytes < MinBufferBytesLimit || c.Storage.MaxBufferBytes > MaxBufferBytesLimit {
		return fmt.Errorf("storage.max_buffer_bytes must be in %d..%d", MinBufferBytesLimit, MaxBufferBytesLimit)
	}
	if c.Storage.MaxDLQEntries < 1 || c.Storage.MaxDLQEntries > 100000 {
		return fmt.Errorf("storage.max_dlq_entries must be in 1..100000")
	}
	if c.Storage.CommandDedupTTLHours < 1 || c.Storage.CommandDedupTTLHours > 720 {
		return fmt.Errorf("storage.command_dedup_ttl_hours must be in 1..720")
	}

	if c.Backfill.MaxBatchesPerSec < 1 || c.Backfill.MaxBatchesPerSec > 200 {
		return fmt.Errorf("backfill.max_batches_per_sec must be in 1..200")
	}
	if c.Backfill.MaxItemsPerBatch < 1 || c.Backfill.MaxItemsPerBatch > 50 {
		return fmt.Errorf("backfill.max_items_per_batch must be in 1..50")
	}
	if c.Backfill.MaxBatchBytes < 1024 || c.Backfill.MaxBatchBytes > 65536 {
		return fmt.Errorf("backfill.max_batch_bytes must be in 1024..65536")
	}
	if c.Backfill.QuotaBackoffInitialSec < 1 || c.Backfill.QuotaBackoffInitialSec > 3600 {
		return fmt.Errorf("backfill.quota_backoff_initial_sec must be in 1..3600")
	}
	if c.Backfill.QuotaBackoffMaxSec < c.Backfill.QuotaBackoffInitialSec || c.Backfill.QuotaBackoffMaxSec > 86400 {
		return fmt.Errorf("backfill.quota_backoff_max_sec must be in quota_backoff_initial_sec..86400")
	}
	if c.Backfill.HTTPMaxItemsPerBatch < 1 || c.Backfill.HTTPMaxItemsPerBatch > 500 {
		return fmt.Errorf("backfill.http_max_items_per_batch must be in 1..500")
	}
	if c.Backfill.HTTPMaxRawBytes < 4096 || c.Backfill.HTTPMaxRawBytes > 1887436 {
		return fmt.Errorf("backfill.http_max_raw_bytes must be in 4096..1887436")
	}
	if c.Backfill.HTTPMaxCompressedBytes < 4096 || c.Backfill.HTTPMaxCompressedBytes > 491520 {
		return fmt.Errorf("backfill.http_max_compressed_bytes must be in 4096..491520")
	}

	seenBusIDs := make(map[string]struct{}, len(c.Drivers.ModbusRTU.Buses))
	for i, b := range c.Drivers.ModbusRTU.Buses {
		if err := validateText(b.ID, fmt.Sprintf("drivers.modbus_rtu.buses[%d].id", i), 64); err != nil {
			return err
		}
		if _, dup := seenBusIDs[b.ID]; dup {
			return fmt.Errorf("duplicate drivers.modbus_rtu bus id %q", b.ID)
		}
		seenBusIDs[b.ID] = struct{}{}
		if strings.TrimSpace(b.Device) == "" {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].device is required", i)
		}
		if b.BaudRate < 300 || b.BaudRate > 921600 {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].baud_rate out of range 300..921600", i)
		}
		if b.DataBits != 7 && b.DataBits != 8 {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].data_bits must be 7 or 8", i)
		}
		if _, ok := validParities[b.Parity]; !ok {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].parity must be N|E|O", i)
		}
		if b.StopBits != 1 && b.StopBits != 2 {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].stop_bits must be 1 or 2", i)
		}
		if b.TimeoutMs < 50 || b.TimeoutMs > 30000 {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].timeout_ms must be in 50..30000", i)
		}
		if b.FrameDelayMs < 0 || b.FrameDelayMs > 5000 {
			return fmt.Errorf("drivers.modbus_rtu.buses[%d].frame_delay_ms must be in 0..5000", i)
		}
	}

	seenEndpoints := make(map[string]struct{}, len(c.Drivers.ModbusTCP.Endpoints))
	for i, ep := range c.Drivers.ModbusTCP.Endpoints {
		if err := validateText(ep.ID, fmt.Sprintf("drivers.modbus_tcp.endpoints[%d].id", i), 64); err != nil {
			return err
		}
		if _, dup := seenEndpoints[ep.ID]; dup {
			return fmt.Errorf("duplicate drivers.modbus_tcp endpoint id %q", ep.ID)
		}
		seenEndpoints[ep.ID] = struct{}{}
		if _, _, err := net.SplitHostPort(ep.Address); err != nil {
			return fmt.Errorf("drivers.modbus_tcp.endpoints[%d].address must be host:port", i)
		}
		if ep.TimeoutMs < 50 || ep.TimeoutMs > 30000 {
			return fmt.Errorf("drivers.modbus_tcp.endpoints[%d].timeout_ms must be in 50..30000", i)
		}
	}

	if err := validateDiscoveryConfig(&c.Discovery); err != nil {
		return err
	}
	if err := validateLANConfig(&c.LAN); err != nil {
		return err
	}
	if err := validateTSLAndSandboxConfig(&c.TSL, &c.Sandbox); err != nil {
		return err
	}

	if err := validateLoopbackAddr(c.Observability.ListenAddr); err != nil {
		return fmt.Errorf("observability.listen_addr: %w", err)
	}
	return nil
}

// RedactedSummary returns a safe diagnostic summary containing no secret contents.
func (c Config) RedactedSummary() map[string]any {
	return map[string]any{
		"nodeName":             c.Edge.NodeName,
		"logLevel":             c.Edge.LogLevel,
		"logFormat":            c.Edge.LogFormat,
		"mqttBrokerUri":        c.Cloud.MQTTBrokerURI,
		"httpsBaseUrl":         c.Cloud.HTTPSBaseURL,
		"projectKey":           c.Cloud.ProjectKey,
		"gatewayKey":           c.Cloud.GatewayKey,
		"authMode":             c.Cloud.Auth.Mode,
		"tlsMinVersion":        c.Cloud.TLS.MinVersion,
		"customCaConfigured":   strings.TrimSpace(c.Cloud.TLS.CACertFile) != "",
		"heartbeatIntervalSec": c.Cloud.HeartbeatIntervalSec,
		"sqlitePath":           c.Storage.SQLitePath,
		"maxBufferBytes":       c.Storage.MaxBufferBytes,
		"maxDlqEntries":        c.Storage.MaxDLQEntries,
		"discoveryEnabled":     c.Discovery.Enabled,
		"listenAddr":           c.Observability.ListenAddr,
		"metricsEnabled":       c.Observability.MetricsEnabled,
	}
}

var validDiscoveryS7Models = map[string]struct{}{
	"S7_200SMART": {}, "S7_300": {}, "S7_400": {}, "S7_1200": {}, "S7_1500": {},
}

func validateDiscoveryConfig(d *DiscoveryConfig) error {
	if d.ScanIntervalSec < 60 || d.ScanIntervalSec > 86400 {
		return fmt.Errorf("discovery.scan_interval_sec must be in 60..86400 (minimum 60s anti-scan floor)")
	}
	if d.ProbeTimeoutMs < 200 || d.ProbeTimeoutMs > 10000 {
		return fmt.Errorf("discovery.probe_timeout_ms must be in 200..10000")
	}
	if len(d.BACnetTargets) > 32 {
		return fmt.Errorf("discovery.bacnet_targets exceeds max 32 allowlist entries")
	}
	for i, target := range d.BACnetTargets {
		if err := validateExplicitHostPort(target, fmt.Sprintf("discovery.bacnet_targets[%d]", i)); err != nil {
			return err
		}
	}
	if len(d.ModbusTCPTargets) > 32 {
		return fmt.Errorf("discovery.modbus_tcp_targets exceeds max 32 allowlist entries")
	}
	for i, target := range d.ModbusTCPTargets {
		if err := validateExplicitHostPort(target, fmt.Sprintf("discovery.modbus_tcp_targets[%d]", i)); err != nil {
			return err
		}
	}
	if len(d.OPCUAEndpoints) > 32 {
		return fmt.Errorf("discovery.opcua_endpoints exceeds max 32 allowlist entries")
	}
	for i, ep := range d.OPCUAEndpoints {
		trimmed := strings.TrimSpace(ep)
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme != "opc.tcp" || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("discovery.opcua_endpoints[%d] must be a valid opc.tcp://host[:port] without userinfo", i)
		}
	}
	if len(d.S7Targets) > 32 {
		return fmt.Errorf("discovery.s7_targets exceeds max 32 allowlist entries")
	}
	for i := range d.S7Targets {
		t := &d.S7Targets[i]
		if err := validateExplicitHostPort(t.Address, fmt.Sprintf("discovery.s7_targets[%d].address", i)); err != nil {
			return err
		}
		if t.Rack < 0 || t.Rack > 7 {
			return fmt.Errorf("discovery.s7_targets[%d].rack must be in 0..7", i)
		}
		if t.Slot < 0 || t.Slot > 31 {
			return fmt.Errorf("discovery.s7_targets[%d].slot must be in 0..31", i)
		}
		if strings.TrimSpace(t.PLCModel) == "" {
			t.PLCModel = "S7_1200"
		}
		if _, ok := validDiscoveryS7Models[t.PLCModel]; !ok {
			return fmt.Errorf("discovery.s7_targets[%d].plc_model unsupported: %q", i, t.PLCModel)
		}
	}
	return nil
}

func validateExplicitHostPort(addr, field string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || strings.ContainsAny(trimmed, "/*") {
		return fmt.Errorf("%s must be an explicit host:port (CIDR/wildcards are forbidden)", field)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("%s must be explicit host:port", field)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%s port must be 1..65535", field)
	}
	return nil
}

func validateText(v, field string, maxLen int) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || len([]rune(trimmed)) > maxLen {
		return fmt.Errorf("%s is blank or exceeds %d characters", field, maxLen)
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

func validateLoopbackAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("must be host:port (%w)", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	return nil
}

func isLoopbackListenAddr(addr string) (bool, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false, fmt.Errorf("must be host:port (%w)", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return false, fmt.Errorf("invalid port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback(), nil
}

func validateLANConfig(lan *LANConfig) error {
	if lan.MQTTBroker.MaxClients < 1 || lan.MQTTBroker.MaxClients > 4096 {
		return fmt.Errorf("lan.mqtt_broker.max_clients must be in 1..4096")
	}
	if lan.MQTTBroker.MaxPayloadBytes < 1024 || lan.MQTTBroker.MaxPayloadBytes > 262144 {
		return fmt.Errorf("lan.mqtt_broker.max_payload_bytes must be in 1024..262144")
	}
	if lan.MQTTBroker.Enabled {
		loopback, err := isLoopbackListenAddr(lan.MQTTBroker.ListenAddr)
		if err != nil {
			return fmt.Errorf("lan.mqtt_broker.listen_addr: %w", err)
		}
		if lan.MQTTBroker.TLSEnabled {
			if strings.TrimSpace(lan.MQTTBroker.CertFile) == "" || strings.TrimSpace(lan.MQTTBroker.KeyFile) == "" {
				return fmt.Errorf("lan.mqtt_broker.cert_file and key_file are required when tls_enabled=true")
			}
		} else if !loopback && !lan.MQTTBroker.AllowLANPlaintext {
			return fmt.Errorf("lan.mqtt_broker on non-loopback address %q without TLS requires explicit allow_lan_plaintext: true", lan.MQTTBroker.ListenAddr)
		}
	}

	if lan.HTTPProxy.MaxBodyBytes < 1024 || lan.HTTPProxy.MaxBodyBytes > 262144 {
		return fmt.Errorf("lan.http_proxy.max_body_bytes must be in 1024..262144")
	}
	if lan.HTTPProxy.RateLimitPerSec < 1 || lan.HTTPProxy.RateLimitPerSec > 10000 {
		return fmt.Errorf("lan.http_proxy.rate_limit_per_sec must be in 1..10000")
	}
	if lan.HTTPProxy.Enabled {
		loopback, err := isLoopbackListenAddr(lan.HTTPProxy.ListenAddr)
		if err != nil {
			return fmt.Errorf("lan.http_proxy.listen_addr: %w", err)
		}
		if lan.HTTPProxy.TLSEnabled {
			if strings.TrimSpace(lan.HTTPProxy.CertFile) == "" || strings.TrimSpace(lan.HTTPProxy.KeyFile) == "" {
				return fmt.Errorf("lan.http_proxy.cert_file and key_file are required when tls_enabled=true")
			}
		} else if !loopback && !lan.HTTPProxy.AllowLANPlaintext {
			return fmt.Errorf("lan.http_proxy on non-loopback address %q without TLS requires explicit allow_lan_plaintext: true", lan.HTTPProxy.ListenAddr)
		}
	}
	return nil
}

func validateTSLAndSandboxConfig(tsl *TSLConfig, sb *SandboxConfig) error {
	if tsl.Mode != TSLModeStrict && tsl.Mode != TSLModeDropInvalidFields {
		return fmt.Errorf("tsl.mode must be strict or drop_invalid_fields, got %q", tsl.Mode)
	}
	if sb.WASM.TimeoutMs < 50 || sb.WASM.TimeoutMs > 500 {
		return fmt.Errorf("sandbox.wasm.timeout_ms must be in 50..500")
	}
	if sb.WASM.MaxModuleBytes < 1024 || sb.WASM.MaxModuleBytes > 4*1024*1024 {
		return fmt.Errorf("sandbox.wasm.max_module_bytes must be in 1024..4194304")
	}
	if sb.WASM.MaxMemoryPages < 1 || sb.WASM.MaxMemoryPages > 256 {
		return fmt.Errorf("sandbox.wasm.max_memory_pages must be in 1..256")
	}
	if sb.WASM.MaxOutputBytes < 1024 || sb.WASM.MaxOutputBytes > 65536 {
		return fmt.Errorf("sandbox.wasm.max_output_bytes must be in 1024..65536")
	}
	if sb.JS.TimeoutMs < 50 || sb.JS.TimeoutMs > 500 {
		return fmt.Errorf("sandbox.js.timeout_ms must be in 50..500")
	}
	if sb.JS.MaxCallStackDepth < 8 || sb.JS.MaxCallStackDepth > 256 {
		return fmt.Errorf("sandbox.js.max_call_stack_depth must be in 8..256")
	}
	if sb.JS.MaxOutputBytes < 1024 || sb.JS.MaxOutputBytes > 65536 {
		return fmt.Errorf("sandbox.js.max_output_bytes must be in 1024..65536")
	}
	return nil
}

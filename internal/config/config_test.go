package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadExampleYAMLWithEnvExpansion(t *testing.T) {
	t.Setenv("THINGSLINK_PROJECT_KEY", "proj-demo-01")
	t.Setenv("THINGSLINK_GATEWAY_KEY", "gw-edge-01")

	examplePath := filepath.Join("..", "..", "configs", "edge.example.yaml")
	cfg, err := LoadFile(examplePath)
	if err != nil {
		t.Fatalf("LoadFile(edge.example.yaml) failed: %v", err)
	}
	if cfg.Cloud.ProjectKey != "proj-demo-01" || cfg.Cloud.GatewayKey != "gw-edge-01" {
		t.Fatalf("env expansion failed: project=%q gateway=%q", cfg.Cloud.ProjectKey, cfg.Cloud.GatewayKey)
	}
	if cfg.Storage.MaxBufferBytes != DefaultBufferBytes {
		t.Fatalf("unexpected max_buffer_bytes: %d", cfg.Storage.MaxBufferBytes)
	}
	if cfg.Cloud.Auth.AuthStyle != AuthStyleDeviceSecret {
		t.Fatalf("expected default auth_style %q, got %q", AuthStyleDeviceSecret, cfg.Cloud.Auth.AuthStyle)
	}
}

func TestParseYAMLRejectsUnknownFieldsAndInvalidBounds(t *testing.T) {
	base := `
edge:
  node_name: "gw-1"
  data_dir: "/tmp/edge"
  log_level: "info"
  log_format: "json"
cloud:
  mqtt_broker_uri: "tls://broker.local:8883"
  https_base_url: "https://api.local"
  project_key: "proj-1"
  gateway_key: "gw-1"
  auth:
    mode: "token"
    access_token_file: "/tmp/token"
  tls:
    min_version: "1.2"
storage:
  sqlite_path: "/tmp/edge.db"
`
	if _, err := ParseYAML([]byte(base), nil); err != nil {
		t.Fatalf("valid base YAML failed: %v", err)
	}

	// Unknown field (including insecure_skip_verify attempt) MUST be rejected by KnownFields(true).
	unknown := strings.Replace(base, `min_version: "1.2"`, "min_version: \"1.2\"\n    insecure_skip_verify: true", 1)
	if _, err := ParseYAML([]byte(unknown), nil); err == nil {
		t.Fatal("expected unknown field insecure_skip_verify to be rejected")
	}

	// Plaintext tcp:// MQTT URI rejected.
	plainMQTT := strings.Replace(base, "tls://broker.local:8883", "tcp://broker.local:1883", 1)
	if _, err := ParseYAML([]byte(plainMQTT), nil); err == nil {
		t.Fatal("expected tcp:// mqtt_broker_uri to be rejected")
	}

	// Plaintext http:// HTTPS URL rejected.
	plainHTTP := strings.Replace(base, "https://api.local", "http://api.local", 1)
	if _, err := ParseYAML([]byte(plainHTTP), nil); err == nil {
		t.Fatal("expected http:// https_base_url to be rejected")
	}

	// Non-loopback observability listen_addr rejected.
	nonLoopback := base + "\nobservability:\n  listen_addr: \"0.0.0.0:9108\"\n  metrics_enabled: true\n"
	if _, err := ParseYAML([]byte(nonLoopback), nil); err == nil {
		t.Fatal("expected 0.0.0.0 observability.listen_addr to be rejected")
	}

	// Backfill > 50 items rejected.
	tooManyItems := base + "\nbackfill:\n  max_items_per_batch: 51\n"
	if _, err := ParseYAML([]byte(tooManyItems), nil); err == nil {
		t.Fatal("expected max_items_per_batch > 50 to be rejected")
	}

	// Heartbeat < 15s rejected.
	tooFastHB := strings.Replace(base, `min_version: "1.2"`, "min_version: \"1.2\"\n  heartbeat_interval_sec: 5", 1)
	if _, err := ParseYAML([]byte(tooFastHB), nil); err == nil {
		t.Fatal("expected heartbeat_interval_sec < 15 to be rejected")
	}

	// v2_token without project_secret_file MUST be rejected (must never misuse public project_key as secret).
	v2MissingSecret := strings.Replace(base, `mode: "token"`, "mode: \"token\"\n    auth_style: \"v2_token\"", 1)
	if _, err := ParseYAML([]byte(v2MissingSecret), nil); err == nil {
		t.Fatal("expected auth_style=v2_token without project_secret_file to be rejected")
	}

	// v2_token with project_secret_file succeeds.
	v2WithSecret := strings.Replace(base, `mode: "token"`, "mode: \"token\"\n    auth_style: \"v2_token\"\n    project_secret_file: \"/tmp/project.secret\"", 1)
	if parsed, err := ParseYAML([]byte(v2WithSecret), nil); err != nil || parsed.Cloud.Auth.AuthStyle != AuthStyleV2Token {
		t.Fatalf("expected valid auth_style=v2_token config to pass, got err=%v", err)
	}

	// Discovery default must be disabled with >= 60s interval.
	if parsed, err := ParseYAML([]byte(base), nil); err != nil || parsed.Discovery.Enabled || parsed.Discovery.ScanIntervalSec < 60 {
		t.Fatalf("expected discovery disabled by default with >= 60s interval, got %+v err=%v", parsed.Discovery, err)
	}

	// Discovery scan_interval_sec < 60 MUST be rejected.
	fastDiscovery := base + "\ndiscovery:\n  enabled: true\n  scan_interval_sec: 15\n"
	if _, err := ParseYAML([]byte(fastDiscovery), nil); err == nil {
		t.Fatal("expected discovery.scan_interval_sec < 60 to be rejected")
	}

	// Discovery CIDR/wildcard target MUST be rejected.
	cidrDiscovery := base + "\ndiscovery:\n  enabled: true\n  scan_interval_sec: 60\n  modbus_tcp_targets:\n    - \"192.168.1.0/24:502\"\n"
	if _, err := ParseYAML([]byte(cidrDiscovery), nil); err == nil {
		t.Fatal("expected CIDR target in discovery.modbus_tcp_targets to be rejected")
	}

	// Discovery OPC-UA target with embedded userinfo MUST be rejected.
	badOpcDiscovery := base + "\ndiscovery:\n  enabled: true\n  scan_interval_sec: 60\n  opcua_endpoints:\n    - \"opc.tcp://admin:pass@192.168.1.10:4840\"\n"
	if _, err := ParseYAML([]byte(badOpcDiscovery), nil); err == nil {
		t.Fatal("expected userinfo in discovery.opcua_endpoints to be rejected")
	}

	// Valid controlled discovery allowlist passes.
	okDiscovery := base + "\ndiscovery:\n  enabled: true\n  scan_interval_sec: 120\n  bacnet_targets:\n    - \"192.168.1.40:47808\"\n  opcua_endpoints:\n    - \"opc.tcp://192.168.1.20:4840\"\n  modbus_tcp_targets:\n    - \"192.168.1.50:502\"\n  s7_targets:\n    - address: \"192.168.1.30:102\"\n      rack: 0\n      slot: 1\n      plc_model: \"S7_1200\"\n"
	if parsed, err := ParseYAML([]byte(okDiscovery), nil); err != nil || !parsed.Discovery.Enabled || len(parsed.Discovery.S7Targets) != 1 {
		t.Fatalf("expected valid discovery allowlist to pass, got err=%v", err)
	}
}

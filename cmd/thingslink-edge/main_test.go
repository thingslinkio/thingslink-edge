package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestRunCLIVersionDoctorStatusAndDLQ(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version returned %d: %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"doctor"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor returned %d: %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"unknown-subcommand"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown subcommand returned %d, want 2", code)
	}

	// Prepare temp config + 0600 token + SQLite DB to test doctor --config, status --db, dlq --db.
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "access.token")
	const secretToken = "cli-never-leak-token-42"
	if err := os.WriteFile(tokPath, []byte(secretToken), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "edge.db")
	cfgPath := filepath.Join(dir, "edge.yaml")
	cfgYAML := fmt.Sprintf(`
edge:
  node_name: "cli-test-gw"
  data_dir: %q
  log_level: "info"
  log_format: "json"
cloud:
  mqtt_broker_uri: "tls://broker.example.com:8883"
  https_base_url: "https://api.example.com"
  project_key: "proj-cli"
  gateway_key: "gw-cli"
  auth:
    mode: "token"
    access_token_file: %q
  tls:
    min_version: "1.2"
storage:
  sqlite_path: %q
  max_buffer_bytes: 1048576
  max_dlq_entries: 100
  command_dedup_ttl_hours: 24
`, dir, tokPath, dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// doctor --config must pass and NEVER leak accessToken.
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"doctor", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor --config returned %d: stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if strings.Contains(out.String(), secretToken) || strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("doctor leaked secret token!")
	}

	// Populate SQLite with a config snapshot and DLQ entry, then test status & dlq commands.
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath, MaxBufferBytes: 1048576, MaxDLQEntries: 100})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := canonical.LocalRulesDigest(2, nil)
	_ = st.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType:  canonical.LocalRulesConfigType,
		Version:     2,
		Digest:      d,
		PayloadJSON: []byte(`{"version":2}`),
	})
	connDigest, _ := canonical.ConnectorsDigest(3, nil)
	_ = st.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType:  canonical.ConnectorsConfigType,
		Version:     3,
		Digest:      connDigest,
		PayloadJSON: []byte(`{"version":3,"connectors":[]}`),
	})
	filterDigest, _ := canonical.FilterPolicyDigest(4, nil)
	_ = st.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType:  canonical.FilterPolicyConfigType,
		Version:     4,
		Digest:      filterDigest,
		PayloadJSON: []byte(`{"version":4,"policies":[]}`),
	})
	_, _ = st.AddFilteredOutCount(ctx, 7)
	id, _ := envelope.NewUUIDv7()
	_, _, _ = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
		MessageID: id, SubDeviceKey: "s1", ModelVersion: "1.0.0",
		OccurredAtMs: time.Now().UTC().UnixMilli(), DeliveryMode: envelope.DeliveryModeBackfill, PayloadBytes: []byte(`{"v":1}`),
	})
	_, _ = st.MoveTelemetryToDLQ(ctx, id, "", envelope.RejectionLookbackExpired, "expired")
	_ = st.Close()

	// status --db
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"status", "--db", dbPath}, &out, &errBuf); code != 0 {
		t.Fatalf("status --db returned %d: %s", code, errBuf.String())
	}
	var statusObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &statusObj); err != nil {
		t.Fatalf("parse status JSON: %v", err)
	}
	if statusObj["integrityCheck"] != "ok" ||
		statusObj["appliedRulesVersion"].(float64) != 2 ||
		statusObj["appliedConnectorsVersion"].(float64) != 3 ||
		statusObj["appliedFilterPolicyVersion"].(float64) != 4 ||
		statusObj["filteredOutCount"].(float64) != 7 ||
		statusObj["dlqCount"].(float64) != 1 {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	// dlq --db --list
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"dlq", "--db", dbPath, "--list"}, &out, &errBuf); code != 0 {
		t.Fatalf("dlq --list returned %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), envelope.RejectionLookbackExpired) {
		t.Fatalf("dlq --list missing expected entry: %s", out.String())
	}

	// dlq --db --purge
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"dlq", "--db", dbPath, "--purge"}, &out, &errBuf); code != 0 {
		t.Fatalf("dlq --purge returned %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"purged": 1`) {
		t.Fatalf("unexpected dlq --purge output: %s", out.String())
	}
}

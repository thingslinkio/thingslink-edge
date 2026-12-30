#!/usr/bin/env bash
set -euo pipefail

# ThingsLink Edge v0.4.0 Field Acceptance Verifier (Linux amd64/arm64/armv7 & macOS)
# Validates (backward-compatible with L1 v0.1.0, L2-A v0.2.0 & L2-B v0.3.0; upgraded for Wave L2-C v0.4.0):
#   1. Binary version & offline `doctor` preflight (config, 0600 secret permissions, SQLite integrity)
#   2. Loopback `/healthz`, `/readyz` (localReady, dbHealthy, fsmState, clockSkewStatus)
#   3. Prometheus `/metrics` completeness (all 29 L1+L2-A+L2-B+L2-C metric families, dlq=0, dropped=0)
#   4. SQLite `status --db` (`integrityCheck == ok`, L1+L2 applied versions & filteredOutCount) and `dlq --db --list`
#   5. Live process RSS memory footprint <= 72 MiB (configurable via --max-rss-mib)
#   6. Optional zero-plaintext secret leak scan against systemd/file logs (NEVER prints secret!)

BIN="${THINGSLINK_EDGE_BIN:-/usr/local/bin/thingslink-edge}"
CONFIG="${THINGSLINK_EDGE_CONFIG:-/etc/thingslink-edge/edge.yaml}"
DB_PATH="${THINGSLINK_EDGE_DB:-/var/lib/thingslink-edge/edge.db}"
OBS_ADDR="${THINGSLINK_EDGE_OBS_ADDR:-127.0.0.1:9108}"
MAX_RSS_MIB=72
PID=""
SECRET_FILE=""
LOG_FILE=""
REQUIRE_ONLINE=1
EXPECT_CONNECTORS_V=-1
EXPECT_FILTER_V=-1
EXPECT_DISCOVERY_ENABLED=0
EXPECT_ACTIVE_CONNECTORS=-1
EXPECT_HTTP_BACKFILL=0
EXPECT_LAN_BROKER=0
EXPECT_MTLS_RELOAD=0

usage() {
  cat <<'EOF'
Usage: verify-field-acceptance.sh [options]
  --bin <path>                 Path to thingslink-edge binary (default: /usr/local/bin/thingslink-edge)
  --config <path>              Path to edge.yaml (default: /etc/thingslink-edge/edge.yaml)
  --db <path>                  Path to edge.db (default: /var/lib/thingslink-edge/edge.db)
  --obs-addr <host:port>       Loopback observability address (default: 127.0.0.1:9108)
  --pid <pid>                  Running thingslink-edge PID for RSS check (auto-detected if omitted)
  --max-rss-mib <int>          Maximum allowed RSS in MiB (default: 72)
  --expect-connectors-v <int>  Optional minimum appliedConnectorsVersion asserted in status --db
  --expect-filter-v <int>      Optional minimum appliedFilterPolicyVersion asserted in status --db
  --expect-active-connectors <int>  Optional minimum thingslink_edge_connectors_active gauge
  --expect-discovery-enabled   Assert L2-B controlled discovery scans & reported devices > 0 in /metrics
  --expect-http-backfill       Assert L2-C HTTPS gzip backfill batches ok > 0 in /metrics
  --expect-lan-broker          Assert L2-C embedded LAN MQTT broker auth ok > 0 in /metrics
  --expect-mtls-reload         Assert L2-C ADR 0821 mTLS cert hot-reload ok > 0 in /metrics
  --secret-file <path>         Optional 0600 secret file to verify zero leaks in --log-file (never printed)
  --log-file <path>            Optional log file path to scan for secret leaks
  --allow-offline              Do not fail if node is currently in OFFLINE_AUTONOMY
  -h, --help                   Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN="$2"; shift 2 ;;
    --config) CONFIG="$2"; shift 2 ;;
    --db) DB_PATH="$2"; shift 2 ;;
    --obs-addr) OBS_ADDR="$2"; shift 2 ;;
    --pid) PID="$2"; shift 2 ;;
    --max-rss-mib) MAX_RSS_MIB="$2"; shift 2 ;;
    --expect-connectors-v) EXPECT_CONNECTORS_V="$2"; shift 2 ;;
    --expect-filter-v) EXPECT_FILTER_V="$2"; shift 2 ;;
    --expect-active-connectors) EXPECT_ACTIVE_CONNECTORS="$2"; shift 2 ;;
    --expect-discovery-enabled) EXPECT_DISCOVERY_ENABLED=1; shift ;;
    --expect-http-backfill) EXPECT_HTTP_BACKFILL=1; shift ;;
    --expect-lan-broker) EXPECT_LAN_BROKER=1; shift ;;
    --expect-mtls-reload) EXPECT_MTLS_RELOAD=1; shift ;;
    --secret-file) SECRET_FILE="$2"; shift 2 ;;
    --log-file) LOG_FILE="$2"; shift 2 ;;
    --allow-offline) REQUIRE_ONLINE=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

fail() {
  echo "[FAIL] $*" >&2
  exit 1
}

pass() {
  echo "[PASS] $*"
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
[ -x "${BIN}" ] || fail "thingslink-edge binary not executable: ${BIN}"
[ -f "${CONFIG}" ] || fail "config file not found: ${CONFIG}"

echo "=== ThingsLink Edge Field Acceptance Verifier ==="
ver_out="$("${BIN}" version)"
pass "Binary version: ${ver_out}"

# 1. Offline preflight doctor
doctor_json="$("${BIN}" doctor --config "${CONFIG}")" || fail "thingslink-edge doctor exited non-zero"
python3 - "${doctor_json}" <<'PY' || fail "doctor checks did not all return OK"
import json, sys
d = json.loads(sys.argv[1])
assert d.get("status") == "OK", f"status={d.get('status')}"
assert d.get("configCheck") == "OK", f"configCheck={d.get('configCheck')}"
assert d.get("secretsCheck") == "OK", f"secretsCheck={d.get('secretsCheck')}"
assert d.get("sqliteCheck") == "OK", f"sqliteCheck={d.get('sqliteCheck')}"
PY
pass "doctor preflight (config=OK, secrets 0600=OK, sqlite=OK)"

# 2. Loopback /healthz and /readyz
healthz_json="$(curl -fsS "http://${OBS_ADDR}/healthz")" || fail "GET /healthz failed on ${OBS_ADDR}"
readyz_json="$(curl -fsS "http://${OBS_ADDR}/readyz")" || fail "GET /readyz failed on ${OBS_ADDR}"
python3 - "${healthz_json}" "${readyz_json}" "${REQUIRE_ONLINE}" <<'PY' || fail "/healthz or /readyz assertion failed"
import json, sys
h = json.loads(sys.argv[1])
r = json.loads(sys.argv[2])
req_online = int(sys.argv[3]) == 1
assert h.get("status") == "ok", f"healthz status={h}"
assert r.get("localReady") is True, f"localReady={r.get('localReady')}"
assert r.get("dbHealthy") is True, f"dbHealthy={r.get('dbHealthy')}"
if req_online:
    assert r.get("online") is True, f"expected online=true, got {r}"
    assert r.get("fsmState") == "STEADY_ONLINE", f"expected STEADY_ONLINE, got {r.get('fsmState')}"
    assert r.get("clockSkewStatus") == "OK", f"expected clockSkewStatus=OK, got {r.get('clockSkewStatus')}"
print(f"fsmState={r.get('fsmState')} online={r.get('online')} clockSkewStatus={r.get('clockSkewStatus')} uptimeSeconds={r.get('uptimeSeconds')}")
PY
pass "/healthz & /readyz verified"

# 3. Prometheus /metrics completeness
metrics_txt="$(curl -fsS "http://${OBS_ADDR}/metrics")" || fail "GET /metrics failed on ${OBS_ADDR}"
python3 - "${metrics_txt}" "${EXPECT_DISCOVERY_ENABLED}" "${EXPECT_ACTIVE_CONNECTORS}" "${EXPECT_HTTP_BACKFILL}" "${EXPECT_LAN_BROKER}" "${EXPECT_MTLS_RELOAD}" <<'PY' || fail "Prometheus /metrics completeness check failed"
import sys
txt = sys.argv[1]
expect_discovery = int(sys.argv[2]) == 1
expect_active = int(sys.argv[3])
expect_http_bf = int(sys.argv[4]) == 1
expect_lan = int(sys.argv[5]) == 1
expect_mtls = int(sys.argv[6]) == 1
required = [
    "thingslink_edge_online",
    "thingslink_edge_queue_control_pending_count",
    "thingslink_edge_queue_control_pending_bytes",
    "thingslink_edge_queue_telemetry_pending_count",
    "thingslink_edge_buffer_pending_count",
    "thingslink_edge_buffer_pending_bytes",
    "thingslink_edge_buffer_capacity_bytes",
    "thingslink_edge_dropped_telemetry_count",
    "thingslink_edge_dlq_entries",
    "thingslink_edge_mqtt_reconnects_total",
    "thingslink_edge_uplink_receipts_total",
    "thingslink_edge_receipt_queries_total",
    "thingslink_edge_clock_skew_seconds",
    "thingslink_edge_bus_errors_total",
    "thingslink_edge_modbus_polls_total",
    "thingslink_edge_local_rules_triggered_total",
    "thingslink_edge_config_drift",
    "thingslink_edge_connectors_active",
    "thingslink_edge_connector_polls_total",
    "thingslink_edge_connector_errors_total",
    "thingslink_edge_telemetry_filtered_out_total",
    "thingslink_edge_discovery_scans_total",
    "thingslink_edge_discovered_devices_reported_total",
    "thingslink_edge_lan_broker_clients",
    "thingslink_edge_lan_broker_auth_total",
    "thingslink_edge_backfill_http_batches_total",
    "thingslink_edge_local_alarms_active",
    "thingslink_edge_sandbox_executions_total",
    "thingslink_edge_mtls_cert_reloads_total",
]
missing = [m for m in required if m not in txt]
assert not missing, f"missing metrics: {missing}"
required_drift_labels = [
    'thingslink_edge_config_drift{config_type="modbus"}',
    'thingslink_edge_config_drift{config_type="rules"}',
    'thingslink_edge_config_drift{config_type="connectors"}',
    'thingslink_edge_config_drift{config_type="filter"}',
]
missing_drift = [d for d in required_drift_labels if d not in txt]
assert not missing_drift, f"missing config_drift labels: {missing_drift}"
required_l2b_types = [
    'thingslink_edge_connector_polls_total{status="ok",type="OPC_UA"}',
    'thingslink_edge_connector_polls_total{status="ok",type="SIEMENS_S7"}',
    'thingslink_edge_connector_polls_total{status="ok",type="BACNET_IP"}',
    'thingslink_edge_connector_polls_total{status="ok",type="RAW_SOCKET"}',
]
missing_l2b = [s for s in required_l2b_types if s not in txt]
assert not missing_l2b, f"missing L2-B connector metric baselines: {missing_l2b}"

active_connectors = 0.0
discovery_scans_ok = 0.0
discovered_reported = 0.0
http_bf_ok = 0.0
lan_auth_ok = 0.0
mtls_reload_ok = 0.0
local_alarms_active = 0.0
for line in txt.splitlines():
    if line.startswith("#") or not line.strip():
        continue
    if line.startswith("thingslink_edge_dlq_entries "):
        val = float(line.split()[-1])
        assert val == 0.0, f"expected dlq_entries == 0, got {val}"
    elif line.startswith("thingslink_edge_dropped_telemetry_count "):
        val = float(line.split()[-1])
        assert val == 0.0, f"expected dropped_telemetry_count == 0, got {val}"
    elif line.startswith("thingslink_edge_connectors_active "):
        active_connectors = float(line.split()[-1])
    elif line.startswith("thingslink_edge_discovery_scans_total{") and 'status="ok"' in line:
        discovery_scans_ok += float(line.split()[-1])
    elif line.startswith("thingslink_edge_discovered_devices_reported_total{"):
        discovered_reported += float(line.split()[-1])
    elif line.startswith('thingslink_edge_backfill_http_batches_total{result="ok"} '):
        http_bf_ok = float(line.split()[-1])
    elif line.startswith('thingslink_edge_lan_broker_auth_total{result="ok"} '):
        lan_auth_ok = float(line.split()[-1])
    elif line.startswith('thingslink_edge_mtls_cert_reloads_total{result="ok"} '):
        mtls_reload_ok = float(line.split()[-1])
    elif line.startswith("thingslink_edge_local_alarms_active "):
        local_alarms_active = float(line.split()[-1])

if expect_active >= 0:
    assert active_connectors >= expect_active, f"connectors_active={active_connectors} < {expect_active}"
if expect_discovery:
    assert discovery_scans_ok > 0.0, f"expected discovery_scans_total(ok) > 0, got {discovery_scans_ok}"
    assert discovered_reported > 0.0, f"expected discovered_devices_reported_total > 0, got {discovered_reported}"
if expect_http_bf:
    assert http_bf_ok > 0.0, f"expected backfill_http_batches_total(ok) > 0, got {http_bf_ok}"
if expect_lan:
    assert lan_auth_ok > 0.0, f"expected lan_broker_auth_total(ok) > 0, got {lan_auth_ok}"
if expect_mtls:
    assert mtls_reload_ok > 0.0, f"expected mtls_cert_reloads_total(ok) > 0, got {mtls_reload_ok}"
print(
    f"activeConnectors={int(active_connectors)} discoveryScansOk={int(discovery_scans_ok)} "
    f"discoveredReported={int(discovered_reported)} httpBackfillOk={int(http_bf_ok)} "
    f"lanAuthOk={int(lan_auth_ok)} mtlsReloadOk={int(mtls_reload_ok)} localAlarmsActive={int(local_alarms_active)}"
)
PY
pass "Prometheus /metrics verified (all 29 L1+L2-A+L2-B+L2-C metric families present, dlq=0, dropped=0)"

# 4. SQLite status & DLQ CLI
if [ -f "${DB_PATH}" ]; then
  status_json="$("${BIN}" status --db "${DB_PATH}")" || fail "status --db failed"
  dlq_json="$("${BIN}" dlq --db "${DB_PATH}" --list)" || fail "dlq --db --list failed"
  python3 - "${status_json}" "${dlq_json}" "${EXPECT_CONNECTORS_V}" "${EXPECT_FILTER_V}" <<'PY' || fail "SQLite status/dlq check failed"
import json, sys
st = json.loads(sys.argv[1])
dlq = json.loads(sys.argv[2])
exp_conn = int(sys.argv[3])
exp_filt = int(sys.argv[4])
assert st.get("integrityCheck") == "ok", f"integrityCheck={st.get('integrityCheck')}"
assert dlq.get("total") == 0, f"dlq total={dlq.get('total')}"
assert "appliedConnectorsVersion" in st, f"missing appliedConnectorsVersion in status --db: {st}"
assert "appliedFilterPolicyVersion" in st, f"missing appliedFilterPolicyVersion in status --db: {st}"
assert "filteredOutCount" in st, f"missing filteredOutCount in status --db: {st}"
if exp_conn >= 0:
    assert int(st["appliedConnectorsVersion"]) >= exp_conn, f"appliedConnectorsVersion={st['appliedConnectorsVersion']} < {exp_conn}"
if exp_filt >= 0:
    assert int(st["appliedFilterPolicyVersion"]) >= exp_filt, f"appliedFilterPolicyVersion={st['appliedFilterPolicyVersion']} < {exp_filt}"
print(
    f"integrityCheck=ok modbusV={st.get('appliedModbusVersion')} rulesV={st.get('appliedRulesVersion')} "
    f"connectorsV={st.get('appliedConnectorsVersion')} filterV={st.get('appliedFilterPolicyVersion')} "
    f"filteredOut={st.get('filteredOutCount')} pending={st.get('telemetryPendingCount')} dlq=0"
)
PY
  pass "SQLite WAL integrity_check=ok, L1+L2 versions verified & DLQ empty"
else
  echo "[WARN] DB path ${DB_PATH} not readable by current user; skipped direct SQLite CLI check"
fi

# 5. Live process RSS footprint check
if [ -z "${PID}" ]; then
  PID="$(pgrep -xo thingslink-edge 2>/dev/null || pgrep -f "thingslink-edge run" 2>/dev/null | head -n 1 || true)"
fi
if [ -n "${PID}" ]; then
  rss_kib=""
  if [ -r "/proc/${PID}/status" ]; then
    rss_kib="$(awk '/^VmRSS:/ {print $2}' "/proc/${PID}/status" 2>/dev/null || true)"
  fi
  if [ -z "${rss_kib}" ]; then
    rss_kib="$(ps -o rss= -p "${PID}" 2>/dev/null | tr -d ' ' || true)"
  fi
  if [ -n "${rss_kib}" ]; then
    max_kib=$((MAX_RSS_MIB * 1024))
    rss_mib="$(python3 -c "print(f'{int(${rss_kib})/1024.0:.2f}')")"
    if [ "${rss_kib}" -gt "${max_kib}" ]; then
      fail "Process PID=${PID} RSS ${rss_mib} MiB exceeds limit ${MAX_RSS_MIB} MiB"
    fi
    pass "Process PID=${PID} RSS = ${rss_mib} MiB (<= ${MAX_RSS_MIB} MiB)"
  else
    echo "[WARN] Unable to read RSS for PID=${PID}"
  fi
else
  echo "[WARN] Running thingslink-edge PID not auto-detected; pass --pid <pid> to verify RSS"
fi

# 6. Optional zero-secret-leak log scan (never prints secret content)
if [ -n "${SECRET_FILE}" ] && [ -n "${LOG_FILE}" ]; then
  [ -r "${SECRET_FILE}" ] || fail "secret file not readable: ${SECRET_FILE}"
  [ -r "${LOG_FILE}" ] || fail "log file not readable: ${LOG_FILE}"
  python3 - "${SECRET_FILE}" "${LOG_FILE}" <<'PY' || fail "SECURITY FAILURE: secret material detected in log file!"
import pathlib, sys
secret = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip()
assert len(secret) >= 8, "secret file unexpectedly short"
log_text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
assert secret not in log_text, "plaintext secret leaked into logs"
PY
  pass "Zero plaintext secret leaks in ${LOG_FILE}"
fi

echo "=== ALL FIELD ACCEPTANCE CHECKS PASSED ==="

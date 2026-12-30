# ThingsLink Edge

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/thingslinkio/thingslink-edge/actions/workflows/ci.yml/badge.svg)](https://github.com/thingslinkio/thingslink-edge/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](go.mod)
[![Release](https://img.shields.io/badge/Release-v0.4.0-brightgreen.svg)](CHANGELOG.md)

**ThingsLink Edge** is the official open-source, single-binary autonomous edge runtime and multi-protocol industrial gateway for [ThingsLink](https://thingslink.io) — written in **100% pure Go (`CGO_ENABLED=0`)**, licensed under **Apache-2.0**, and compatible with both **ThingsLink Cloud (SaaS)** and **ThingsLink Self-Hosted** deployments (repository: [https://github.com/thingslinkio/thingslink-edge](https://github.com/thingslinkio/thingslink-edge)).

---

## Highlights & Resource Footprint (`v0.4.0`)

- **Single Static Binary, Zero External Database**: Pure Go (`CGO_ENABLED=0`) with embedded SQLite WAL (`synchronous=FULL`) store-and-forward engine; verified **<= 32 MiB** static binary (~24.8–26.4 MiB), **< 30 ms** local-first cold start, and **11–31 MiB RSS** live memory footprint (target `<= 72 MiB`) on `linux/amd64`, `linux/arm64`, and `linux/arm/v7`.
- **10 Built-In Industrial & IoT Southbound Protocols**: Protocol-agnostic `ConnectorHub` + declarative converter pipeline (`JSONPath`, `RegexNamedGroups`, `HexBitSlice`, `BCD`, exact `math/big.Rat` `ScaleOffset`, `EnumMap`, `StaticConst`) + atomic generation-barrier hot reload and southbound write-back (`PointRouter`).
- **Offline-First Local Autonomy**: Evaluates deterministic declarative local rules (`ALL`/`ANY`, debounce, cooldown, `MODBUS_RTU_WRITE` & `EMIT_LOCAL_ALARM`) on **unfiltered raw samples** in milliseconds, maintains deduplicated stateful local alarms (`ACTIVE` → `CLEARED`) in SQLite WAL, and buffers telemetry through power loss and multi-hour WAN outages.
- **Embedded Zero-CGO LAN Broker & LAN HTTP Proxy**: Optional Mochi-MQTT v2 broker and LAN HTTP proxy (disabled by default) authenticate direct LAN sub-devices (e.g., ESP32-S3) offline via PBKDF2-HMAC-SHA256 `tlelc1.*` credential hashes synced from cloud, enforce strict per-device topic ACL isolation, and immediately disconnect sessions on revocation, expiry, or unbinding.
- **`:8081` HTTPS `sync-manifest v3`, `ETag`/`304` Snapshots & Streaming Gzip Backfill**: Zero extra firewall ports — persistent **MQTTS (`:8883`) / WSS (`:443/mqtt`)** paired with **HTTPS (`:443`)** `ETag`/`304` read-only snapshots (topology/credentials, immutable Thing Models, pending desired shadows) and adaptive streaming `gzip` bulk backfill (up to 500 items/batch, automatic `404` fallback to MQTT).
- **Local Immutable TSL Validation & Offline 3-State Shadow**: Drops invalid/out-of-range telemetry locally against cached Thing Models before cloud upload, delivers `down/shadow/desired` deltas to LAN sub-devices during WAN outages, and converges cloud shadows automatically upon reconnect.
- **Safe Extension Sandbox (`wazero` WASM + Optional `goja` JS)**: Zero-WASI WebAssembly custom codec sandbox (`<= 4 MiB` module, `<= 16 MiB` linear memory, `50..500 ms` deadline interruption, ADR 0017 reserved-key blocking); optional `goja` JS disabled by default (`sandbox.js.enabled: false`).
- **X.509 mTLS Dual-Certificate Hot Rotation**: Shared `CertReloader` (`tls.Config.GetClientCertificate`) across northbound MQTTS and HTTPS with strict `0600` private-key checks, periodic `mtime`+SHA-256 inspection, `SIGHUP` hot reload, and Fail-Safe retention of the last valid certificate on mismatch or expiry.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Field["Field Devices & LAN Sub-Devices"]
        Industrial["Industrial Bus & Network Devices<br/>Modbus RTU/TCP · DL/T 645 · HJ 212<br/>OPC-UA · Siemens S7 · BACnet/IP · Raw Socket"]
        LanDevices["LAN IoT & Bridge Devices<br/>MQTT / HTTP / Direct LAN Sub-Devices (e.g. ESP32-S3)"]
    end

    subgraph Edge["thingslink-edge v0.4.0 (Single Static Go Binary, CGO_ENABLED=0)"]
        subgraph South["1. Southbound Collection & LAN Access"]
            Hub["ConnectorHub & 10 Protocol Drivers<br/>Generation-Barrier Hot Reload · PointRouter"]
            Lan["Embedded Mochi-MQTT Broker & LAN HTTP Proxy<br/>Offline PBKDF2 tlelc1.* Auth · Per-Device ACL"]
        end

        subgraph Core["2. Local Autonomy & Extension Sandbox"]
            Pipeline["Declarative Converter & Sandbox<br/>7 Built-In Ops · wazero WASM · Opt-In goja JS"]
            Rules["Local Rules, Alarms & Offline Shadow<br/>Unfiltered Raw Eval · ACTIVE/CLEARED · TSL Validation"]
            Filter["Selective Cloud Filter Policy<br/>Deadband · Throttle · Windowed Aggregation"]
        end

        subgraph Storage["3. Embedded Persistence & Observability"]
            SQLite[("SQLite WAL Store (synchronous=FULL)<br/>Configs · Snapshots · Shadow · Alarms · Outbox · DLQ")]
            Obs["Loopback Observability (127.0.0.1:9108)<br/>/healthz · /readyz · /metrics"]
        end

        subgraph North["4. Northbound Hybrid Sync v3"]
            Sync["SyncFSM, Downlink Router & P0/P1 Pacer<br/>MQTTS :8883 / WSS :443 · HTTPS Gzip & ETag/304"]
            MTLS["Shared X.509 mTLS CertReloader<br/>0600 Key Check · SIGHUP & Periodic Fail-Safe"]
        end
    end

    subgraph Cloud["ThingsLink Platform (Cloud SaaS / Self-Hosted)"]
        Platform["EMQX (MQTTS / WSS) & Device Access HTTPS (:8081)<br/>Sync Manifest v3 · Telemetry · Shadow · Rules · Console"]
    end

    Industrial <--> Hub
    LanDevices <--> Lan
    Hub --> Pipeline
    Lan --> Pipeline
    Pipeline --> Rules
    Rules --> Filter
    Rules <--> SQLite
    Filter --> SQLite
    SQLite <--> Sync
    Sync <--> MTLS
    MTLS <--> Platform
    Rules -.->|Local Linkage Write| Hub
    Sync -.->|Cloud Downlink & Write-Back| Hub
    Sync -.->|Desired Shadow & Revoke Kick| Lan
    Obs -.->|Health & Metrics| SQLite
```

---

## 10-Protocol Southbound Matrix

All southbound connectors are configured remotely via cloud `EDGE_CONNECTORS` snapshots (persisted in SQLite for offline boot) and never store plaintext field passwords in cloud configuration (use `secretRef` pointing to `0600` files under `/etc/thingslink-edge/secrets/` or `env:<VAR>`).

| Protocol (`connectorType`) | Transport & Mode | Read / Write | Key Capabilities |
| --- | --- | --- | --- |
| `MODBUS_RTU` | Pure Go POSIX `termios`/`poll` RS485/RS232 (zero CGO) | Read & Write | All 8 FCs (`01..04`, `05/06/0F/10`), per-bus mutex + `frame_delay_ms`, exact `big.Rat` scaling |
| `MODBUS_TCP` | TCP Client (MBAP) | Read & Write | All 8 FCs, auto-reconnect, explicit-allowlist discovery |
| `DLT645_2007` | RS485 Serial / TCP pass-through | Read | `0xFE` preamble strip, 6-byte BCD address, `±0x33`, mod-256 CS, 16 GB DI presets |
| `HJ212_2017` | TCP Server / TCP Client | Read | Bounded 32 KiB framer, ANSI CRC16, up to 256 factors, constant-time `PW`, auto `CN=9014` ACK |
| `MQTT_BRIDGE` | Isolated MQTT 3.1.1 client (TLS 1.2+ / opt-in LAN plaintext) | Read & Write | Wildcard topic subscribe, declarative converter, `writeTopic` write-back |
| `HTTP_REST` | HTTP/HTTPS Poller & bounded local Webhook (`<= 64 KiB`) | Read & Write | `GET`/`POST` poll, Bearer/HMAC webhook auth, `CheckRedirect` disabled, `writeUrl` write-back |
| `OPC_UA` | Pure Go `opc.tcp://` (`gopcua/opcua`, MIT) | Read & Write | `Basic256Sha256`/`Aes128Sha256RsaOaep` `Sign`/`SignAndEncrypt`, `ANONYMOUS`/`USERNAME`/`X509`, discovery |
| `SIEMENS_S7` | Pure Go RFC 1006 / COTP / S7comm (TCP `:102`) | Read & Write | `DB`/`I`/`Q`/`M` addressing, automatic `dataType` inference (e.g. `DB1.REAL4` → `FLOAT32`), discovery |
| `BACNET_IP` | Pure Go UDP (`:47808`, BVLC/NPDU/APDU) | Read & Write | `ReadProperty`, `WriteProperty` (priority `1..16`), `Who-Is`/`I-Am` explicit-allowlist discovery |
| `RAW_SOCKET` | `TCP_SERVER` (`<= 64` conns) / `TCP_CLIENT` / `UDP_SERVER` | Read & Write | 5 bounded framers (`DELIMITER`, `FIXED_LENGTH`, `LENGTH_PREFIX_BE/LE`, `DATAGRAM`, `<= 16 KiB`), `writePayloadHex` |

---

## Quick Start

### 1. Provision an Edge Gateway in ThingsLink

1. In ThingsLink Console, create a `GATEWAY` device type with access protocol **`THINGSLINK_EDGE`**, create a gateway device, bind your sub-devices, and issue a one-device-one-secret credential (or upload a CA and register X.509 client certificates for mTLS).
2. Open the gateway detail page → **Edge Autonomy** → **Install & Deploy** (`GET /api/v1/projects/{projectId}/edge-nodes/{gatewayId}/install-command`) to copy the pre-populated redacted `edge.yaml` or `x509_mtls` template.

### 2. Prepare `0600` Credential Files

Never place plaintext tokens, passwords, or private keys in CLI arguments, systemd unit files, or Git repositories.

```bash
sudo install -d -m 0750 /etc/thingslink-edge/secrets /var/lib/thingslink-edge

# Northbound gateway access token (0600 required)
sudo install -m 0600 /dev/null /etc/thingslink-edge/secrets/access.token
printf '%s' '<YOUR_DEVICE_ACCESS_TOKEN>' | sudo tee /etc/thingslink-edge/secrets/access.token >/dev/null

# Optional field secrets referenced via secretRef ("file:/etc/thingslink-edge/secrets/<name>"):
for f in hj212.pw http.token mqtt.pass opcua.pass; do
  sudo install -m 0600 /dev/null "/etc/thingslink-edge/secrets/${f}"
done
```

### 3. Validate & Run (Single Static Binary)

```bash
# Generate a starter configuration if needed
thingslink-edge init --output /etc/thingslink-edge/edge.yaml

# Offline preflight check: config schema, 0600 permissions, TLS CA/certs, SQLite integrity
thingslink-edge doctor --config /etc/thingslink-edge/edge.yaml

# Start the autonomous edge runtime
thingslink-edge run --config /etc/thingslink-edge/edge.yaml
```

### 4. Deploy via Docker (Non-Root Read-Only Container)

```bash
docker run -d --name thingslink-edge --restart unless-stopped \
  --read-only --security-opt no-new-privileges:true \
  -v /etc/thingslink-edge/edge.yaml:/etc/thingslink-edge/edge.yaml:ro \
  -v /etc/thingslink-edge/secrets:/etc/thingslink-edge/secrets:ro \
  -v /var/lib/thingslink-edge:/var/lib/thingslink-edge \
  --device /dev/ttyUSB0:/dev/ttyUSB0 \
  -p 127.0.0.1:9108:9108 \
  ghcr.io/thingslinkio/thingslink-edge:0.4.0 run --config /etc/thingslink-edge/edge.yaml
```

See also [deploy/docker-compose.yml](deploy/docker-compose.yml), [deploy/Dockerfile](deploy/Dockerfile), and the hardened systemd unit in [configs/systemd/thingslink-edge.service](configs/systemd/thingslink-edge.service).

---

## Configuration Recipes (`edge.yaml`)

Full annotated reference: [configs/edge.example.yaml](configs/edge.example.yaml).

### A. Embedded LAN Mochi-MQTT Broker & Optional LAN HTTP Proxy (Disabled by Default)

Allow direct LAN sub-devices (such as ESP32-S3 nodes) to connect offline to `thingslink-edge` using independent `tlelc1.*` credentials issued via `POST /api/v1/projects/{projectId}/edge-nodes/{gatewayId}/local-credentials` (physically rejected by cloud EMQX):

```yaml
lan:
  mqtt_broker:
    enabled: true
    listen_addr: "0.0.0.0:1883"   # Prefer tls_enabled: true on :8883 in production LANs
    tls_enabled: false
    allow_lan_plaintext: true     # Explicit opt-in required for non-loopback non-TLS binds
    max_clients: 256
    max_payload_bytes: 65536

  http_proxy:
    enabled: false
    listen_addr: "127.0.0.1:8090" # POST /lan/v1/sub-devices/{subDeviceKey}/properties
    max_body_bytes: 65536
```

- Sub-device MQTT credentials: `username = "{projectKey}/{subDeviceKey}"` (or `{subDeviceKey}`), `password = "tlelc1...."`.
- Topic ACL isolation: each sub-device may publish only to `tc/v1/{projectKey}/{subDeviceKey}/up/#` and subscribe only to `tc/v1/{projectKey}/{subDeviceKey}/down/#`.
- Revoking a credential, letting `expiresAt` pass, or unbinding the sub-device from the gateway immediately disconnects the active LAN session.

### B. X.509 mTLS Dual-Certificate Hot Rotation (`SIGHUP` + Periodic Reload)

```yaml
cloud:
  mqtt_broker_uri: "tls://api.thingslink.io:8883"
  https_base_url: "https://api.thingslink.io"
  project_key: "${THINGSLINK_PROJECT_KEY}"
  gateway_key: "${THINGSLINK_GATEWAY_KEY}"
  auth:
    mode: "x509_mtls"
    client_cert_file: "/etc/thingslink-edge/secrets/client.crt"
    client_key_file: "/etc/thingslink-edge/secrets/client.key" # MUST be 0600
    ca_cert_file: "/etc/thingslink-edge/ca.crt"
    reload_interval_seconds: 30
```

Zero-downtime rotation procedure:
1. Pre-register the new `v2` client certificate in ThingsLink Console while `v1` remains active.
2. Atomically replace `client.crt` and `client.key` (`0600`) via temp file + `mv`.
3. Trigger immediate reload with `sudo systemctl reload thingslink-edge` (sends `SIGHUP`) or wait `reload_interval_seconds`. Verify `thingslink_edge_mtls_cert_reloads_total{result="ok"}` increments before revoking `v1`.
4. **Fail-Safe**: if the replacement cert/key is mismatched, expired, or has unsafe file permissions, `thingslink-edge` keeps the last valid certificate active and increments `result="error"` without dropping connectivity.

### C. Local Immutable TSL Validation & HTTPS Gzip Backfill

```yaml
tsl:
  enabled: true
  mode: "drop_invalid_fields" # drop_invalid_fields | strict

backfill:
  http_gzip_enabled: true           # POST /device-access/v1/edge/backfill/batch (auto-fallback on 404)
  http_max_items_per_batch: 500
  http_max_raw_bytes: 1887436       # ~1.8 MiB (strictly below 2 MiB server decompression cap)
  http_max_compressed_bytes: 491520 # 480 KiB (strictly below 512 KiB server body cap)
```

### D. Controlled Low-Frequency Sub-Device Discovery (Disabled by Default)

Never performs unrestricted CIDR/subnet port scans; probes only explicit administrator allowlists with `scan_interval_sec >= 60`:

```yaml
discovery:
  enabled: true
  scan_interval_sec: 300
  probe_timeout_ms: 2000
  bacnet_targets: ["192.168.10.40:47808"]
  opcua_endpoints: ["opc.tcp://192.168.10.20:4840"]
  modbus_tcp_targets: ["192.168.10.50:502"]
  s7_targets:
    - address: "192.168.10.30:102"
      rack: 0
      slot: 1
      plc_model: "S7_1200"
```

### E. D11 Custom Codec Sandbox (`wazero` WASM Default / Optional `goja` JS)

```yaml
sandbox:
  wasm:
    enabled: true
    max_module_bytes: 4194304 # 4 MiB max .wasm binary size
    max_memory_pages: 256     # 16 MiB linear memory ceiling (256 * 64 KiB)
    timeout_ms: 100           # Hard deadline clamp: 50..500 ms
    max_output_bytes: 65536   # 64 KiB max decoded JSON output
  js:
    enabled: false            # Disabled by default; opt-in only for legacy JS codecs
    timeout_ms: 100           # 50..500 ms via atomic vm.Interrupt
    max_output_bytes: 65536
    max_call_stack_depth: 64
```

WASM codec ABI contract: export `memory`, `alloc(size i32) -> ptr i32`, and `decode(ptr i32, len i32) -> i64` (packed `(outPtr << 32) | outLen`, returning UTF-8 JSON property map; optional `encode`). **Zero host or WASI imports** (functions, memories, globals, and tables are all rejected at load time), and all decoded maps block `NaN`/`Inf` and the 12 ADR 0017 reserved envelope identity keys.

---

## CLI Reference & Troubleshooting

| Command | Description |
| --- | --- |
| `thingslink-edge run --config <path>` | Start the autonomous edge runtime (local-first SQLite boot, southbound drivers/connectors, local rules, LAN broker, northbound sync, loopback observability). |
| `thingslink-edge init --output <path>` | Write a documented starter `edge.yaml` configuration file. |
| `thingslink-edge doctor --config <path>` | Offline preflight check: config schema, `0600` secret permissions, TLS CA/cert loading, and SQLite `PRAGMA integrity_check`. |
| `thingslink-edge status --db <path>` | Print JSON summary of applied config versions/digests, queue watermarks, `filteredOutCount`, `clockSkewStatus`, DLQ count, and SQLite integrity. |
| `thingslink-edge dlq --db <path> [--list \| --purge]` | Inspect or purge permanently rejected uplink entries stored in local `dlq_uplink`. |
| `thingslink-edge version` | Print semantic version, Git commit, UTC build timestamp, Go toolchain version, and `os/arch`. |

### Turnkey Field Acceptance Script

Verify a running Linux edge node (process RSS, `/healthz`, `/readyz`, 29 Prometheus metric families, SQLite WAL integrity, and zero secret leaks in logs) in one command using [scripts/verify-field-acceptance.sh](scripts/verify-field-acceptance.sh):

```bash
sudo bash scripts/verify-field-acceptance.sh \
  --bin /usr/local/bin/thingslink-edge \
  --config /etc/thingslink-edge/edge.yaml \
  --db /var/lib/thingslink-edge/edge.db \
  --max-rss-mib 72 \
  --expect-http-backfill \
  --expect-lan-broker \
  --expect-mtls-reload \
  --log-file /var/log/thingslink-edge/edge.log
```

---

## Observability (`127.0.0.1:9108`)

Loopback-only by default (`Cache-Control: no-store`, read-only `GET`/`HEAD`):

- `GET /healthz` — Process liveness (`status`, `version`, `osArch`, `uptimeSeconds`).
- `GET /readyz` — Local readiness (`200` once SQLite WAL + local rules + scheduler are active, `503` if DB unhealthy) plus live `fsmState`, `online`, and `clockSkewStatus`.
- `GET /metrics` — Prometheus exposition format exporting all **29** core metric families:
  - Runtime & outbox: `thingslink_edge_online`, `thingslink_edge_queue_control_pending_{count,bytes}`, `thingslink_edge_queue_telemetry_pending_{count,bytes}`, `thingslink_edge_buffer_{pending_count,pending_bytes,capacity_bytes}`, `thingslink_edge_dropped_telemetry_count`, `thingslink_edge_dlq_entries`, `thingslink_edge_clock_skew_seconds`
  - Northbound sync & receipts: `thingslink_edge_mqtt_reconnects_total`, `thingslink_edge_receipt_queries_total`, `thingslink_edge_uplink_receipts_total{disposition}`, `thingslink_edge_backfill_http_batches_total{result}`, `thingslink_edge_config_drift{config_type}`, `thingslink_edge_mtls_cert_reloads_total{result}`
  - Southbound connectors & discovery: `thingslink_edge_bus_errors_total`, `thingslink_edge_modbus_polls_total{status}`, `thingslink_edge_connectors_active`, `thingslink_edge_connector_polls_total{type,status}`, `thingslink_edge_connector_errors_total{type,code}`, `thingslink_edge_telemetry_filtered_out_total`, `thingslink_edge_discovery_scans_total{protocol,status}`, `thingslink_edge_discovered_devices_reported_total{protocol}`
  - Local autonomy, LAN & sandbox: `thingslink_edge_local_rules_triggered_total`, `thingslink_edge_local_alarms_active`, `thingslink_edge_lan_broker_clients`, `thingslink_edge_lan_broker_auth_total{result}`, `thingslink_edge_sandbox_executions_total{engine,result}`

---

## Security Hardening

- **Strict TLS 1.2+**: Certificate chain and hostname verification are always enforced; there is no `insecure_skip_verify` knob.
- **Credential Hygiene**: Token and private key files reject group/world-readable permissions (`mode & 0077 == 0`); `secretRef` paths are confined against symlink escape; structured logs automatically redact sensitive keys (`accessToken`, `password`, `secret`, `privateKey`, `x-tc-device-secret`).
- **Closed-Set Execution & Bounded Sandbox**: Local rules and downlink actions are strictly validated against platform canonical `sha256:` digests; custom codecs run inside a zero-WASI `wazero` WASM sandbox (`<= 4 MiB` module, `<= 16 MiB` / 256-page linear memory, `50..500 ms` timeout, ADR 0017 reserved-key blocking), while optional `goja` JS stays disabled by default (`sandbox.js.enabled: false`).
- See [SECURITY.md](SECURITY.md) for vulnerability disclosure and hardening guidelines.

---

## Building, Verification & Multi-Arch Release Artifacts

```bash
# Format check, static analysis, race detector, and zero-CGO test suite
gofmt -l .
make vet
make test
make test-nocgo

# Audit all third-party runtime Go licenses (zero GPL/AGPL/LGPL/BUSL/SSPL)
make check-licenses

# Build v0.4.0 static Linux binaries (linux/amd64, linux/arm64, linux/arm/v7) + SHA256SUMS
make release-artifacts

# Optional: build hardened non-root Docker image (pass GOPROXY if behind a proxy/mirror)
docker build -f deploy/Dockerfile -t thingslink-edge:0.4.0 .
```

| Target Architecture | Binary Size (`v0.4.0`, limit `<= 32 MiB`) | Runtime Requirements |
| --- | --- | --- |
| `linux/amd64` | ~26.4 MiB | Static zero-CGO binary (no libc/SQLite runtime required) |
| `linux/arm64` | ~24.8 MiB | Static zero-CGO binary (Raspberry Pi 4/5, ARM64 IPCs) |
| `linux/arm/v7` | ~25.6 MiB | Static zero-CGO binary (32-bit ARM industrial gateways) |

---

## Roadmap

- **`v0.1.0` – `v0.4.0` (Released)**: Core SQLite WAL store-and-forward, 10 industrial connectors, selective filtering, controlled discovery, embedded LAN Mochi-MQTT Broker & LAN HTTP proxy, `:8081` `ETag`/`304` snapshots & streaming gzip backfill, local TSL/shadow/stateful alarms, `wazero` WASM / optional `goja` sandbox, and X.509 mTLS dual-cert hot rotation.
- **`v0.5.0` (Next — Wave L2-D)**: Local OTA firmware Range-206 cache proxy, Linux systemd A/B atomic self-upgrade with Ed25519 signature verification & automatic rollback, opt-in lightweight embedded local diagnostics UI (`<= 1.5 MiB gzip`), and `.deb`/`.rpm` packages.

---

## Contributing & License

- Contributions are welcome — please read [CONTRIBUTING.md](CONTRIBUTING.md) and review [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).

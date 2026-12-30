# Changelog

All notable changes to **ThingsLink Edge** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-30

Wave L2-C open-source release of **ThingsLink Edge** (Apache-2.0, pure Go zero-CGO; adds embedded LAN Mochi-MQTT Broker, `:8081` HTTPS v3 snapshots & streaming gzip backfill, local TSL/shadow/stateful alarms, `wazero` WASM / optional `goja` sandbox, and `ADR 0821` X.509 mTLS dual-cert hot rotation).

### Added

- **Embedded Zero-CGO LAN Mochi-MQTT Broker & Optional LAN HTTP Proxy (`internal/lan/{broker,httpproxy}`, `ADR 0830` / D10)**:
  - Powered by pure Go `github.com/mochi-mqtt/server/v2` (MIT) and `golang.org/x/crypto/pbkdf2` (BSD-3-Clause); disabled by default (`lan.mqtt_broker.enabled: false`, `lan.http_proxy.enabled: false`).
  - Zero-trust local PBKDF2-HMAC-SHA256 authentication against `tlelc1.*` sub-device credential hashes synced from `/snapshots/topology` (constant-time comparison, per-IP failure backoff, zero plaintext credential logging, explicit `allow_lan_plaintext` guard for non-loopback non-TLS binds).
  - Strict per-sub-device topic ACL isolation (`up/#` publish, `down/#` subscribe only within own namespace), atomic same-`clientID` session takeover & `MaxClients` guard, `OnSubscribed` immediate delivery of pending `down/shadow/desired` for clean-session LAN clients, and immediate disconnect kick on credential revocation, natural expiry, or topology unbinding.
  - Optional LAN HTTP proxy (`POST /lan/v1/sub-devices/{subDeviceKey}/properties`, `GET /lan/v1/sub-devices/{subDeviceKey}/shadow/desired`) sharing the same PBKDF2 verifier, `<= 64 KiB` body cap, and spoofed-path `403` protection.
- **Sync Protocol v3, `:8081` Read-Only Snapshots (`ETag`/`304`) & Streaming Gzip Backfill (`internal/cloud/{https,pacer,syncfsm}`, `internal/storage/sqlite`)**:
  - Extended SQLite WAL with 5 idempotent forward tables (`edge_topology_cache`, `edge_thing_models_cache`, `edge_shadow_desired_cache`, `edge_shadow_reported_cache`, `edge_local_alarms`) for `< 200 ms` power-loss cold recovery.
  - Reconciles `sync-manifest v3` (`localCredentialsRevision`, `desiredShadowRevision`, `thingModelsRevision`; backward-compatible with v1/v2 clouds) and pulls `GET /device-access/v1/edge/snapshots/{topology,thing-models,shadows}` with `If-None-Match` / `304 Not Modified` zero-write fast path.
  - Added HTTPS streaming `gzip` historical backfill (`POST /device-access/v1/edge/backfill/batch`, adaptive `<= 500` items / `<= 1.8 MiB` raw / `<= 480 KiB` gzip guard, per-item `PERSISTED` / `REJECTED(retryable)` handling, automatic `404` fallback to MQTT `up/batch/backfill`).
- **Local Immutable TSL Validation, D9 Offline 3-State Shadow & Stateful Local Alarms (`internal/runtime/{tsl,shadow,alarms}`)**:
  - Validates LAN sub-device properties locally against cached immutable Thing Models (`NUMBER`/`INT`/`BOOLEAN`/`STRING`/`ENUM`, `min`/`max`/enum/max-length) before forwarding northbound, dropping invalid frames locally.
  - Computes offline desired/reported delta (`D9`), delivers `down/shadow/desired` to LAN sub-devices during WAN outages, marks local convergence on matching reports, and relies on northbound backfill to converge cloud `ts_device_shadow_desired`.
  - Tracks deduplicated stateful local alarms (`ACTIVE` → `CLEARED`) across restarts in SQLite WAL and uploads throttled batches (`>= 10s`) over `up/edge/alarms`.
- **D11 `wazero` WASM & Optional `goja` JS Extension Sandbox (`internal/runtime/sandbox`)**:
  - Pure Go `github.com/tetratelabs/wazero` (Apache-2.0, zero-CGO) WASM sandbox enforcing `<= 4 MiB` module size, `<= 16 MiB` (256-page) linear memory cap, `50..500 ms` execution timeout, zero WASI/host imports (rejecting imported functions, memories, globals, and tables), `uint64` bounds checks safe on 32-bit `armv7`, and `ADR 0017` 12 reserved identity key filtering.
  - Optional `github.com/dop251/goja` (MIT) JS adapter disabled by default (`sandbox.js.enabled: false`) with atomic `vm.Interrupt` timeout enforcement and explicit documentation of no OS-level per-isolate heap limit.
- **`ADR 0821` X.509 mTLS Dual-Cert Hot Rotation (`internal/storage/secrets`, `internal/cloud/mqtt`, `internal/app`)**:
  - Thread-safe `CertReloader` powering `tls.Config.GetClientCertificate` for both northbound MQTTS and `:8081` HTTPS clients; enforces `0600` private key permissions, sends canonical `{projectKey}/{gatewayKey}` MQTT username with zero password downgrade, supports periodic `mtime`+SHA-256 checks & `SIGHUP` hot reload, and Fail-Safe retention of the last valid certificate when a rotated cert/key is mismatched or expired.
- **Observability, Acceptance & Packaging**:
  - Expanded Prometheus `/metrics` to **29** L1 + L2-A + L2-B + L2-C metric families (`thingslink_edge_lan_broker_clients`, `thingslink_edge_lan_broker_auth_total`, `thingslink_edge_backfill_http_batches_total`, `thingslink_edge_local_alarms_active`, `thingslink_edge_sandbox_executions_total`, `thingslink_edge_mtls_cert_reloads_total`).
  - Upgraded `scripts/verify-field-acceptance.sh` with `--expect-http-backfill`, `--expect-lan-broker`, and `--expect-mtls-reload` (default `--max-rss-mib 72`, 100% backward-compatible with `v0.1.0`～`v0.3.0`).
  - Verified multi-arch zero-CGO static artifacts (`linux/amd64`, `linux/arm64`, `linux/arm/v7`, `24.75～26.40 MiB <= 32 MiB`), `32/32` permissive runtime license audit, and live non-root read-only container footprint (`11.30～30.66 MiB VmRSS <= 72 MiB`).

## [0.3.0] - 2026-12-30

Wave L2-B open-source release of **ThingsLink Edge** (Apache-2.0, pure Go zero-CGO; expands protocol matrix to 10 southbound protocols and adds controlled explicit-allowlist sub-device discovery).

### Added

- **4 Heavy Industrial & Building Automation Connectors (`internal/driver/{opcua,s7,bacnet,socket}`, `ADR 0829`)**:
  - **OPC-UA (`OPC_UA`)**: Powered by pure Go `github.com/gopcua/opcua` (MIT, zero-CGO); supports `opc.tcp://` endpoints, `Basic256Sha256` / `Aes128Sha256RsaOaep` (`Sign` / `SignAndEncrypt`) and explicit LAN-only `None` (`allowLanPlaintext: true`), `ANONYMOUS` / `USERNAME` (`secretRef`) / `X509` (`clientCertFile` + `secretRef` 0600 confinement), batch `Read`, auto-reconnect, and southbound `Write` write-back.
  - **Siemens S7 (`SIEMENS_S7`)**: Pure Go zero-dependency RFC 1006 (TPKT) + COTP (CR/CC/DT) + S7comm (`SetupCommunication`, `ReadVar`, `WriteVar`) client with strict `context.Context` & socket deadlines; parses `DB`/`I`/`Q`/`M` addresses (`BOOL`, `BYTE`, `INT16`, `UINT16`, `INT32`, `UINT32`, `FLOAT32`), derives default `dataType` when omitted (e.g., `DB1.REAL4` → `FLOAT32`), and validates COTP DT header bounds against malformed PLC frames.
  - **BACnet/IP (`BACNET_IP`)**: Pure Go standard-library UDP subset (BVLC + NPDU + APDU) supporting `ReadProperty`, `WriteProperty` (with write priority `1..16`), and `Who-Is`/`I-Am` discovery codec with unsigned 32-bit extended tag bounds checks safe on 32-bit `linux/arm/v7`.
  - **Raw TCP/UDP Socket (`RAW_SOCKET`)**: Pure Go `net` `TCP_SERVER` (bounded `<= 64` concurrent connections + idle read timeouts against Slowloris), `TCP_CLIENT` (exponential backoff reconnect), and `UDP_SERVER` with 5 bounded framers (`DELIMITER`, `FIXED_LENGTH`, `LENGTH_PREFIX_BE`, `LENGTH_PREFIX_LE`, `DATAGRAM`; hard max `<= 16 KiB` per frame), declarative `converter.Pipeline` extraction, and `writePayloadHex` / value write-back.
- **Controlled Low-Frequency Sub-Device Discovery (`internal/runtime/discovery`, `internal/protocol/envelope/discovery.go`)**:
  - Disabled by default (`discovery.enabled: false`); enforces hard minimum `scan_interval_sec >= 60` and scans ONLY explicit administrator allowlists (`bacnet_targets`, `opcua_endpoints`, `modbus_tcp_targets`, `s7_targets` — zero CIDR/subnet sweeping).
  - Bounded local deduplication table (`<= 1,024` entries) preventing unbounded memory growth; reports batches (`<= 32` items, `<= 64 KiB`) over `up/edge/discovery` via P0 control queue.
- **Observability, Acceptance & Packaging**:
  - Extended Prometheus `/metrics` with all 10 connector type baselines plus `thingslink_edge_discovery_scans_total{protocol,status}` and `thingslink_edge_discovered_devices_reported_total{protocol}`.
  - Upgraded `scripts/verify-field-acceptance.sh` with `--expect-active-connectors` and `--expect-discovery-enabled` checks (100% backward-compatible with `v0.1.0` / `v0.2.0`).
  - Verified multi-arch zero-CGO static artifacts (`linux/amd64`, `linux/arm64`, `linux/arm/v7`, all ~15.5–16.6 MiB `<= 28 MiB`), `23/23` permissive third-party license audit, and live non-root read-only container footprint (`~24.2 MiB` `VmRSS <= 48 MiB`).

## [0.2.0] - 2026-12-30

Wave L2-A open-source release of **ThingsLink Edge** (Apache-2.0, pure Go zero-CGO, zero new third-party dependencies).

### Added

- **Protocol-Agnostic Southbound Kernel & Declarative Converter (`internal/driver/{api,converter}`)**:
  - Added `Connector`, `PointSample` (with generation barrier), `WriteCommand`, `ConnectorHealth`, and thread-safe `ConnectorHub` managing atomic generation-based hot reloads, stale-sample dropping, and southbound property write-back routing (`PointRouter`) across all connector types.
  - Added deterministic pure Go declarative converter pipeline (`JSONPath`, `RegexNamedGroups`, `HexBitSlice`, `BCD`, exact `math/big.Rat` `ScaleOffset`, `EnumMap`, `StaticConst`), rejecting `NaN`/`Inf` and ADR 0017 reserved identity keys.
- **4 High-Frequency Industrial & IoT Connectors (`internal/driver/{dlt645,hj212,mqttbridge,httprest}`)**:
  - **DL/T 645-2007**: Shared POSIX RS485 serial bus lock & TCP pass-through, `0xFE` preamble stripping, 6-byte little-endian BCD address, `±0x33` framing, CS mod-256 verification, and 16 built-in GB DI presets (byte-for-byte golden vector parity with ThingsLink Cloud).
  - **HJ 212-2017**: `TCP_SERVER` & `TCP_CLIENT` modes, bounded 32 KiB stream framer, ANSI CRC16 (`0xA001`/`0xFFFF`), up to 256 factors, constant-time `PW` verification via `crypto/subtle` with zero plaintext logging, and automatic `CN=9014` data ACK replies.
  - **External MQTT Broker Bridge (`MQTT_BRIDGE`)**: Isolated southbound MQTT session (TLS 1.2+ by default; explicit `allowLanPlaintext: true` restricted to RFC1918/loopback targets), wildcard topic subscriptions, declarative conversion, and downlink `writeTopic` write-back.
  - **HTTP/REST (`HTTP_REST`)**: Standard-library `net/http` polling (`GET`/`POST`) and bounded local webhook receiver (`<= 64 KiB`, Bearer/HMAC verification, rate limiting), TLS 1.2+ with `CheckRedirect` disabled against credential leakage, and southbound `writeUrl` write-back.
- **Selective Cloud Filtering & Downsampling Engine (`internal/runtime/filter`)**:
  - Supports `PASSTHROUGH`, `DEADBAND` (absolute/percentage + `maxSilenceIntervalMs` heartbeat floor), and `WINDOW_AGGREGATE` (`AVG`/`MIN`/`MAX`/`LAST`) with `bypassOnLocalAlarm: true` immediate raw pass-through (zero duplicate upload, zero false `filteredOutCount` increment).
  - Local rule engine always evaluates unfiltered raw samples first; `filteredOutCount` persists atomically in SQLite `edge_kv` across restarts.
- **Sync Protocol v2 & Zero-Plaintext `secretRef` Hardening (`internal/protocol/canonical`, `internal/storage/secrets`, `internal/cloud/syncfsm`)**:
  - Byte-exact canonical JSON & `sha256:` parity with ThingsLink Cloud for `EDGE_CONNECTORS` and `EDGE_FILTER_POLICY` (`ADR 0828`).
  - `sync-manifest` v2 (`edgeProtocolVersion: 2`) and `up/edge/status` backward-compatible L2 heartbeat fields (`appliedConnectorsVersion`, `appliedConnectorsDigest`, `appliedFilterPolicyVersion`, `appliedFilterPolicyDigest`, `activeConnectorCount`, `filteredOutCount`).
  - Hardened `ResolveSecretRef` (`file:/etc/thingslink-edge/secrets/<name>` with `0600` & `EvalSymlinks` anti-escape or `env:<VAR>`) and `LoadCACertPool` symlink confinement; rejects embedded URI userinfo and plaintext credentials.
- **Observability & Acceptance Tooling**:
  - Expanded Prometheus `/metrics` to 22 core checks (`thingslink_edge_connectors_active`, `thingslink_edge_connector_polls_total`, `thingslink_edge_connector_errors_total`, `thingslink_edge_telemetry_filtered_out_total`, and 4 `thingslink_edge_config_drift` labels: `modbus`, `rules`, `connectors`, `filter`).
  - Extended `thingslink-edge status --db` JSON output with L2 applied versions/digests and `filteredOutCount`, and upgraded `scripts/verify-field-acceptance.sh` for full L1 + L2-A verification.

## [0.1.0] - 2026-12-29

Initial L1 open-source release of **ThingsLink Edge** (Apache-2.0).

### Added

- **Pure Go Core & CLI (`cmd/thingslink-edge`)**:
  - Single static zero-CGO binary (`linux/amd64`, `linux/arm64`, `linux/arm/v7`, each ~14–15 MiB) with `run`, `init`, `doctor`, `status`, `dlq`, and `version` subcommands.
  - Strict YAML/environment configuration loader with closed-set validation, `0600` credential file permission checks, and automatic log redaction.
- **Power-Loss-Safe SQLite WAL Store (`internal/storage/sqlite`)**:
  - Pure Go embedded SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`) persisting `edge_config_snapshot`, `queue_control_uplink`, `queue_telemetry_uplink`, `dlq_uplink`, `downlink_dedup_ledger`, `local_device_shadow`, and `edge_kv`.
  - Crash recovery (`RecoverInFlight`) and bounded ring eviction on telemetry backlog while protecting control/audit queues and applied config snapshots.
- **Hybrid Northbound Sync & Backfill Pacer (`internal/cloud/{mqtt,https,pacer,syncfsm}`)**:
  - Local-first boot (`BOOT_LOCAL`) → encrypted MQTTS/WSS (`CONNECT` + `down/#` `SUBACK`) → MQTT `up/time/request` clock skew guard → HTTPS `GET /device-access/v1/edge/sync-manifest` reconciliation → `STEADY_ONLINE` / `OFFLINE_AUTONOMY` FSM.
  - Default `device_secret` (`{projectKey}/{gatewayKey}` + `accessToken`) and `v2_token` MQTT authentication modes plus X.509 mTLS support.
  - Dual-priority outbox pacer (`P0` control/audit & realtime preempts `P1` token-bucket backfill), strict `down/uplink/receipt` (`PERSISTED`) dequeue, `up/uplink/receipt/query` timeout recovery, retryable PAYG/quota backoff freeze (`PAYG_INSUFFICIENT_BALANCE`, `QUOTA_EXCEEDED`, `RATE_LIMITED`, `TRANSIENT_UNAVAILABLE`), and permanent rejection DLQ isolation.
  - Canonical JSON & `sha256:` digest parity with ThingsLink Cloud for both `EDGE_MODBUS_RTU_POLL_TASKS` and `EDGE_LOCAL_RULES`; clean non-DLQ rejection of legacy `MODBUS_POINT_MAPPING` pushes.
- **Pure Go Industrial Southbound Drivers & Local Autonomy (`internal/driver/*`, `internal/runtime/*`)**:
  - Pure Go zero-CGO POSIX `termios`/`poll` RS485/RS232 Modbus RTU master (all 8 function codes `01..04`, `05/06/0F/10`, per-bus mutex + `frame_delay_ms`) and Modbus TCP master.
  - Exact `math/big.Rat` point decoding (`BIT`/`INT16`/`UINT16`/`INT32`/`UINT32`/`FLOAT32`, `BIG_ENDIAN`/`LITTLE_ENDIAN`, NaN/Inf rejection).
  - ADR 0648 generation-barrier incremental hot-reload scheduler (`PERIODIC`, `PERIODIC_ON_CHANGE`, `REALTIME >= 200ms`, scheduled writes).
  - Pure Go deterministic declarative local rule engine (`ALL`/`ANY`, `NUMBER`/`BOOLEAN`/`STRING`, `durationSeconds` debounce, `cooldownSeconds` suppression, `MODBUS_RTU_WRITE` & `EMIT_LOCAL_ALARM` closed-set actions, offline execution audit upload).
  - Deduplicated `down/command/{commandId}` & `down/property/set` executor (`7-day` SQLite dedup ledger + local shadow persistence).
- **Observability, Packaging & Acceptance**:
  - Loopback-only `/healthz`, `/readyz`, and Prometheus `/metrics` (17 core runtime, queue, bus, local rule, and config-drift metrics).
  - Hardened multi-stage `Dockerfile` (non-root `thingslink` user, read-only rootfs compatible), `docker-compose.yml`, hardened `systemd` unit, license compliance check script, and turnkey Linux field acceptance script (`scripts/verify-field-acceptance.sh`).

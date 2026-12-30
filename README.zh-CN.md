# ThingsLink Edge

[English](README.md) | 简体中文

[![CI](https://github.com/thingslinkio/thingslink-edge/actions/workflows/ci.yml/badge.svg)](https://github.com/thingslinkio/thingslink-edge/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](go.mod)
[![Release](https://img.shields.io/badge/Release-v0.4.0-brightgreen.svg)](CHANGELOG.md)

**ThingsLink Edge** 是面向 [ThingsLink](https://thingslink.io) 物联网平台的官方开源、单二进制边缘自治运行时与多协议工业网关 —— 采用 **100% 纯 Go（`CGO_ENABLED=0`）** 编写，遵循 **Apache-2.0** 开源协议，同时兼容 **ThingsLink Cloud（公有云 SaaS）** 与 **ThingsLink 自部署版**（公开仓库：[https://github.com/thingslinkio/thingslink-edge](https://github.com/thingslinkio/thingslink-edge)）。

---

## 核心特性与资源基线（`v0.4.0`）

- **单静态二进制、零外置数据库**：纯 Go（`CGO_ENABLED=0`）内嵌 SQLite WAL（`synchronous=FULL`）存储转发引擎；实测单二进制 **`<= 32 MiB`**（约 24.8～26.4 MiB）、本地优先冷启动 **`< 30 ms`**、非 root 只读运行态常驻内存 **`11～31 MiB RSS`**（门限 `<= 72 MiB`），原生支持 `linux/amd64`、`linux/arm64` 与 `linux/arm/v7`。
- **内置 10 类工业与物联网南向协议**：协议无关的 `ConnectorHub` + 纯 Go 声明式转换管线（`JSONPath`、`RegexNamedGroups`、`HexBitSlice`、`BCD`、基于 `math/big.Rat` 精确十进制 `ScaleOffset`、`EnumMap`、`StaticConst`）+ 代际屏障原子热更新与跨协议下行写回（`PointRouter`）。
- **离线优先本地自治**：确定性声明式本地规则引擎（`ALL`/`ANY`、防抖、冷却、`MODBUS_RTU_WRITE` 与 `EMIT_LOCAL_ALARM`）始终在**全频未过滤原值**上毫秒级执行；本地有状态告警状态机（`ACTIVE` → `CLEARED`）持久化至 SQLite WAL，断电断网数小时不丢数据、不洪泛。
- **内嵌零 CGO 局域网 Broker 与 LAN HTTP 代理**：默认关闭的内嵌 Mochi-MQTT v2 Broker 与可选 LAN HTTP 代理，支持局域网直连子设备（如 ESP32-S3）使用云端签发的 `tlelc1.*` 独立凭据通过 PBKDF2-HMAC-SHA256 离线认证，严格隔离单设备 Topic 命名空间，凭据吊销、过期或解绑即秒级踢线。
- **`:8081` HTTPS `sync-manifest v3`、`ETag`/`304` 只读快照与流式 Gzip 补传**：零额外防火墙端口 —— 北向持久通道复用 **MQTTS（`:8883`）/ WSS（`:443/mqtt`）**，配合 **HTTPS（`:443`）** `ETag`/`304` 增量拉取拓扑/凭据哈希、不可变物模型与期望影子快照，并以流式 `gzip` 高效批量补传断网积压（单批最多 500 条，遇旧云端 `404` 自动回落 MQTT）。
- **本地不可变 TSL 校验与离线三态影子**：上报云端前在边缘本地按缓存物模型拦截越界或错类型属性；断网期间向接入本地 Broker 的子设备自动推送 `down/shadow/desired` 增量并跟踪本地收敛，复网补传后自动收敛云端三态影子。
- **安全扩展解析沙箱（`wazero` WASM + 可选 `goja` JS）**：零 WASI WebAssembly 自定义编解码沙箱（模块 `<= 4 MiB`、线性内存 `<= 16 MiB` / 256 页、`50..500 ms` 死循环硬中断、拦截 ADR 0017 保留身份键）；可选 `goja` JS 引擎默认关闭（`sandbox.js.enabled: false`）。
- **X.509 mTLS 双证无中断热轮换**：北向 MQTTS 与 HTTPS 共享线程安全 `CertReloader`（`tls.Config.GetClientCertificate`），强检 `0600` 私钥权限，支持周期 `mtime`+SHA-256 巡检与 `SIGHUP` 热重载；新证书不匹配或已过期时自动 Fail-Safe 保留旧有效证书不断连。

---

## 整体架构

```mermaid
flowchart TB
    subgraph Field["现场设备与局域网子设备"]
        Industrial["工业总线与以太网设备<br/>Modbus RTU/TCP · DL/T 645 · HJ 212<br/>OPC-UA · Siemens S7 · BACnet/IP · Raw Socket"]
        LanDevices["局域网物联网与桥接设备<br/>MQTT / HTTP / 局域网直连子设备（如 ESP32-S3）"]
    end

    subgraph Edge["thingslink-edge v0.4.0（单静态 Go 二进制，CGO_ENABLED=0）"]
        subgraph South["1. 南向协议采集与局域网接入"]
            Hub["ConnectorHub 与 10 类协议驱动<br/>代际屏障热更新 · PointRouter 写回路由"]
            Lan["内嵌 Mochi-MQTT Broker 与 LAN HTTP 代理<br/>离线 PBKDF2 tlelc1.* 认证 · 单设备 ACL 隔离"]
        end

        subgraph Core["2. 本地自治与安全扩展沙箱"]
            Pipeline["声明式转换管线与扩展沙箱<br/>7 类内置算子 · wazero WASM · 可选 goja JS"]
            Rules["本地规则、有状态告警与离线影子<br/>全频原值评估 · ACTIVE/CLEARED · 本地 TSL 校验"]
            Filter["选择性上云过滤策略<br/>死区过滤 · 节流 · 窗口聚合降采样"]
        end

        subgraph Storage["3. 内嵌持久化与可观测端点"]
            SQLite[("SQLite WAL 存储引擎（synchronous=FULL）<br/>配置快照 · 拓扑/物模型 · 影子 · 告警 · 队列 · 死信")]
            Obs["本机回环可观测端点（127.0.0.1:9108）<br/>/healthz · /readyz · /metrics"]
        end

        subgraph North["4. 北向混合同步 v3"]
            Sync["SyncFSM、下行路由与 P0/P1 调度器<br/>MQTTS :8883 / WSS :443 · HTTPS Gzip 与 ETag/304"]
            MTLS["共享 X.509 mTLS 证书热轮换器<br/>0600 私钥检查 · SIGHUP 与周期 Fail-Safe 重载"]
        end
    end

    subgraph Cloud["ThingsLink 中心平台（公有云 SaaS / 自部署版）"]
        Platform["EMQX（MQTTS / WSS）与设备接入 HTTPS（:8081）<br/>Sync Manifest v3 · 遥测 · 影子 · 规则 · 控制台"]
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
    Rules -.->|本地联动写回| Hub
    Sync -.->|云端下行控制与写回| Hub
    Sync -.->|期望影子下发与吊销踢线| Lan
    Obs -.->|健康探针与指标| SQLite
```

---

## 10 类南向工业与物联网协议矩阵

全部连接器均支持通过云端 `EDGE_CONNECTORS` 远程下发与代际原子热更新（落盘 SQLite 支持断电冷启）。所有现场敏感口令均严禁明文保存在云端配置中，统一通过 `secretRef` 引用边缘主机 `/etc/thingslink-edge/secrets/` 下的 `0600` 文件或受控环境变量。

| 协议类型（`connectorType`） | 传输方式与角色 | 读 / 写 | 核心特性 |
| --- | --- | --- | --- |
| `MODBUS_RTU` | 纯 Go POSIX `termios`/`poll` RS485/RS232（零 CGO） | 读 & 写 | 完整 8 功能码（`01..04`、`05/06/0F/10`）、总线互斥锁 + `frame_delay_ms`、精确 `big.Rat` 缩放 |
| `MODBUS_TCP` | TCP 客户端（标准 MBAP） | 读 & 写 | 完整 8 功能码、断线自动重连、支持显式白名单发现 |
| `DLT645_2007` | RS485 串口 / TCP 透传 | 读 | 剥离 `0xFE` 前导、6 字节小端 BCD 表址、`±0x33`、模 256 校验与 16 项国标 DI 预设 |
| `HJ212_2017` | TCP Server / TCP Client | 读 | 32 KiB 有界拆帧、ANSI CRC16、最多 256 因子、常量时间 `PW` 校验与自动回发 `CN=9014` 应答 |
| `MQTT_BRIDGE` | 独立 MQTT 3.1.1 会话（默认 TLS 1.2+ / 可显式声明局域网明文） | 读 & 写 | 通配符主题订阅、声明式转换管线、`writeTopic` 下行写回 |
| `HTTP_REST` | HTTP/HTTPS 轮询 & 有界本地 Webhook（`<= 64 KiB`） | 读 & 写 | `GET`/`POST` 轮询、Bearer/HMAC 鉴权、禁用重定向防泄露、`writeUrl` 写回 |
| `OPC_UA` | 纯 Go `opc.tcp://`（`gopcua/opcua`，MIT） | 读 & 写 | `Basic256Sha256`/`Aes128Sha256RsaOaep`（`Sign`/`SignAndEncrypt`）、`ANONYMOUS`/`USERNAME`/`X509`、发现 |
| `SIEMENS_S7` | 纯 Go RFC 1006 / COTP / S7comm（TCP `:102`） | 读 & 写 | `DB`/`I`/`Q`/`M` 寻址、缺省 `dataType` 自动推导（如 `DB1.REAL4` → `FLOAT32`）、发现 |
| `BACNET_IP` | 纯 Go UDP（`:47808`，BVLC/NPDU/APDU） | 读 & 写 | `ReadProperty`、`WriteProperty`（优先级 `1..16`）、`Who-Is`/`I-Am` 显式白名单发现 |
| `RAW_SOCKET` | `TCP_SERVER`（上限 64 连接）/ `TCP_CLIENT` / `UDP_SERVER` | 读 & 写 | 5 种有界拆帧（分隔符/定长/大端长头/小端长头/数据报，上限 `16 KiB`）、`writePayloadHex` 写回 |

---

## 5 分钟快速上手

### 步骤 1：在 ThingsLink 控制台创建边缘网关

1. 在 ThingsLink 控制台新建设备类型：设备形态选择 **`GATEWAY`**，接入协议选择 **`THINGSLINK_EDGE`**；创建网关设备、绑定子设备，并签发一机一密凭据（或上传客户 CA 并注册设备 X.509 证书用于 mTLS）。
2. 进入网关详情页 → **「边缘自治」** → **「安装与部署」**（`GET /api/v1/projects/{projectId}/edge-nodes/{gatewayId}/install-command`），一键复制已预填脱敏的 `edge.yaml` 或 `x509_mtls` 配置模板。

### 步骤 2：以 `0600` 权限写入凭据文件

严禁将明文密钥、口令或私钥写入命令行参数、systemd 单元文件或 Git 仓库。

```bash
sudo install -d -m 0750 /etc/thingslink-edge/secrets /var/lib/thingslink-edge

# 北向网关接入密钥（强制要求 0600 权限）
sudo install -m 0600 /dev/null /etc/thingslink-edge/secrets/access.token
printf '%s' '<YOUR_DEVICE_ACCESS_TOKEN>' | sudo tee /etc/thingslink-edge/secrets/access.token >/dev/null

# 可选：按需准备供连接器 secretRef ("file:/etc/thingslink-edge/secrets/<name>") 引用的现场密钥
for f in hj212.pw http.token mqtt.pass opcua.pass; do
  sudo install -m 0600 /dev/null "/etc/thingslink-edge/secrets/${f}"
done
```

### 步骤 3：离线自检并启动（单二进制）

```bash
# 如需生成空白示例配置
thingslink-edge init --output /etc/thingslink-edge/edge.yaml

# 启动前离线预检：校验配置格式、0600 凭据权限、TLS 证书与 SQLite 完整性
thingslink-edge doctor --config /etc/thingslink-edge/edge.yaml

# 启动边缘自治运行时
thingslink-edge run --config /etc/thingslink-edge/edge.yaml
```

### 步骤 4：Docker 非 root 只读容器部署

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

另可参考 [deploy/docker-compose.yml](deploy/docker-compose.yml)、[deploy/Dockerfile](deploy/Dockerfile) 及加固版 systemd 服务文件 [configs/systemd/thingslink-edge.service](configs/systemd/thingslink-edge.service)。

---

## 典型场景配置示例（`edge.yaml`）

完整带注释配置模板见 [configs/edge.example.yaml](configs/edge.example.yaml)。

### 场景 A：开启内嵌局域网 Mochi-MQTT Broker 与可选 LAN HTTP 代理（默认关闭）

让局域网直连子设备（如 ESP32-S3）在断外网时也能稳定连入 `thingslink-edge`。凭据在云端通过 `POST /api/v1/projects/{projectId}/edge-nodes/{gatewayId}/local-credentials` 签发（`tlelc1.*` 前缀，物理隔离于云端 EMQX）：

```yaml
lan:
  mqtt_broker:
    enabled: true
    listen_addr: "0.0.0.0:1883"   # 生产局域网强烈推荐启用 tls_enabled: true 监听 :8883
    tls_enabled: false
    allow_lan_plaintext: true     # 绑定非环回明文地址时必须显式声明
    max_clients: 256
    max_payload_bytes: 65536

  http_proxy:
    enabled: false
    listen_addr: "127.0.0.1:8090" # POST /lan/v1/sub-devices/{subDeviceKey}/properties
    max_body_bytes: 65536
```

- 子设备 MQTT 认证：`username = "{projectKey}/{subDeviceKey}"`（或 `{subDeviceKey}`），`password = "tlelc1...."`。
- Topic ACL 隔离：每台子设备仅允许发布自身 `tc/v1/{projectKey}/{subDeviceKey}/up/#` 与订阅自身 `tc/v1/{projectKey}/{subDeviceKey}/down/#`，严禁跨设备读写。
- 吊销/过期/解绑即踢线：云端吊销凭据、凭据到达 `expiresAt` 或子设备解绑拓扑时，边缘 Broker 立即强制断开该子设备会话并拒收重连。

### 场景 B：X.509 mTLS 双证无中断热轮换（`SIGHUP` + 周期重载）

```yaml
cloud:
  mqtt_broker_uri: "tls://api.thingslink.io:8883"
  https_base_url: "https://api.thingslink.io"
  project_key: "${THINGSLINK_PROJECT_KEY}"
  gateway_key: "${THINGSLINK_GATEWAY_KEY}"
  auth:
    mode: "x509_mtls"
    client_cert_file: "/etc/thingslink-edge/secrets/client.crt"
    client_key_file: "/etc/thingslink-edge/secrets/client.key" # 严格要求 0600 权限
    ca_cert_file: "/etc/thingslink-edge/ca.crt"
    reload_interval_seconds: 30
```

无中断轮换步骤：
1. 保持旧 `v1` 证书有效的同时，在 ThingsLink 控制台为该网关预注册新 `v2` 客户端证书；
2. 采用同目录临时文件 + `mv` 原子替换 `client.crt` 与 `client.key`（`0600`）；
3. 执行 `sudo systemctl reload thingslink-edge`（发送 `SIGHUP`）或等待 `reload_interval_seconds` 自动生效，核验 `thingslink_edge_mtls_cert_reloads_total{result="ok"}` 递增后再吊销旧 `v1` 证书；
4. **Fail-Safe 保护**：若新证书与私钥不匹配、已过期或权限过宽，运行时自动拒载新证并保留原有效证书持续在线，同时累加 `result="error"` 指标。

### 场景 C：本地不可变 TSL 校验与 HTTPS 流式 Gzip 历史补传

```yaml
tsl:
  enabled: true
  mode: "drop_invalid_fields" # drop_invalid_fields | strict

backfill:
  http_gzip_enabled: true           # POST /device-access/v1/edge/backfill/batch（遇旧云端 404 自动回落 MQTT）
  http_max_items_per_batch: 500
  http_max_raw_bytes: 1887436       # 约 1.8 MiB（严格低于服务端 2 MiB 解压硬限）
  http_max_compressed_bytes: 491520 # 480 KiB（严格低于服务端 512 KiB 原始包硬限）
```

### 场景 D：受控低频子设备发现（默认关闭）

严禁无边界网段/CIDR 扫端口，仅按管理员显式填写的白名单目标低频探测（硬底线 `scan_interval_sec >= 60`）：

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

### 场景 E：D11 自定义协议编解码沙箱（默认 `wazero` WASM / 可选 `goja` JS）

```yaml
sandbox:
  wasm:
    enabled: true
    max_module_bytes: 4194304 # .wasm 模块最大 4 MiB
    max_memory_pages: 256     # 线性内存硬上限 16 MiB（256 * 64 KiB）
    timeout_ms: 100           # 单次执行超时硬限 50..500 ms
    max_output_bytes: 65536   # 解码输出最大 64 KiB
  js:
    enabled: false            # 默认关闭；仅确需兼容旧 JS 编解码脚本时显式开启
    timeout_ms: 100           # 50..500 ms 经原子 vm.Interrupt 硬中断
    max_output_bytes: 65536
    max_call_stack_depth: 64
```

WASM 编解码 ABI 契约：模块导出 `memory`、`alloc(size i32) -> ptr i32` 及 `decode(ptr i32, len i32) -> i64`（高 32 位为输出偏移、低 32 位为输出长度，返回 UTF-8 JSON 属性对象；可选导出 `encode`）。加载时**零容忍拒绝全部宿主/WASI 导入**（函数/内存/全局变量/表），输出统一拦截 `NaN`/`Inf` 与 ADR 0017 12 个保留身份键。

---

## 命令行参考与现场验收

| 命令 | 说明 |
| --- | --- |
| `thingslink-edge run --config <path>` | 启动边缘自治运行时（本地优先冷启、南向采集、本地规则、局域网 Broker、北向同步与本机可观测）。 |
| `thingslink-edge init --output <path>` | 生成带注释的初始 `edge.yaml` 配置模板。 |
| `thingslink-edge doctor --config <path>` | 离线自检：校验配置契约、`0600` 凭据权限、TLS 证书链加载与 SQLite `PRAGMA integrity_check`。 |
| `thingslink-edge status --db <path>` | 查看已生效配置版本/摘要、队列水位、`filteredOutCount`、`clockSkewStatus`、死信数与库完整性。 |
| `thingslink-edge dlq --db <path> [--list \| --purge]` | 查看或清理本地 `dlq_uplink` 中永久拒收记录。 |
| `thingslink-edge version` | 打印语义化版本、Git 提交哈希、UTC 构建时间、Go 版本与目标架构。 |

### 一键现场验收脚本

在目标 Linux 主机上执行 [scripts/verify-field-acceptance.sh](scripts/verify-field-acceptance.sh)，一键校验进程 RSS、`/healthz`、`/readyz`、29 项 Prometheus 指标族、SQLite 完整性与日志零明文泄露：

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

## 本机可观测端点（`127.0.0.1:9108`）

默认仅绑定本机回环地址（强制 `Cache-Control: no-store`，仅允许只读 `GET`/`HEAD`）：

- `GET /healthz` — 进程存活探针（`status`、`version`、`osArch`、`uptimeSeconds`）。
- `GET /readyz` — 本地就绪探针（SQLite WAL + 本地规则 + 调度器就绪即返 `200`，数据库异常返 `503`），同步输出 `fsmState`、`online` 与 `clockSkewStatus`。
- `GET /metrics` — Prometheus 指标端点，完整暴露全部 **29** 个核心指标族：
  - 运行态与队列：`thingslink_edge_online`、`thingslink_edge_queue_control_pending_{count,bytes}`、`thingslink_edge_queue_telemetry_pending_{count,bytes}`、`thingslink_edge_buffer_{pending_count,pending_bytes,capacity_bytes}`、`thingslink_edge_dropped_telemetry_count`、`thingslink_edge_dlq_entries`、`thingslink_edge_clock_skew_seconds`
  - 北向同步与回执：`thingslink_edge_mqtt_reconnects_total`、`thingslink_edge_receipt_queries_total`、`thingslink_edge_uplink_receipts_total{disposition}`、`thingslink_edge_backfill_http_batches_total{result}`、`thingslink_edge_config_drift{config_type}`、`thingslink_edge_mtls_cert_reloads_total{result}`
  - 南向连接器与发现：`thingslink_edge_bus_errors_total`、`thingslink_edge_modbus_polls_total{status}`、`thingslink_edge_connectors_active`、`thingslink_edge_connector_polls_total{type,status}`、`thingslink_edge_connector_errors_total{type,code}`、`thingslink_edge_telemetry_filtered_out_total`、`thingslink_edge_discovery_scans_total{protocol,status}`、`thingslink_edge_discovered_devices_reported_total{protocol}`
  - 本地自治、局域网与沙箱：`thingslink_edge_local_rules_triggered_total`、`thingslink_edge_local_alarms_active`、`thingslink_edge_lan_broker_clients`、`thingslink_edge_lan_broker_auth_total{result}`、`thingslink_edge_sandbox_executions_total{engine,result}`

---

## 安全加固基线

- **强制 TLS 1.2+**：始终校验服务端证书链与主机名，不提供 `insecure_skip_verify` 绕过开关。
- **凭据最小权限与脱敏**：加载令牌与私钥文件时强校验 `mode & 0077 == 0`；`secretRef` 与 CA 路径防软链目录逃逸；结构化日志自动屏蔽 `accessToken`、`password`、`secret`、`privateKey`、`x-tc-device-secret` 等敏感键。
- **闭集执行与受限沙箱**：本地规则与下行动作严格校验云端规范 `sha256:` 摘要；自定义编解码运行于零 WASI `wazero` WASM 沙箱（`<= 4 MiB` 模块、`<= 16 MiB` / 256 页内存、`50..500 ms` 超时、拦截 ADR 0017 保留身份键），可选 `goja` JS 默认关闭（`sandbox.js.enabled: false`）。
- 漏洞披露与安全加固详情请见 [SECURITY.md](SECURITY.md)。

---

## 源码构建、验证与多架构静态发布件

```bash
# 格式检查、静态检查、竞态检测与零 CGO 全量测试
gofmt -l .
make vet
make test
make test-nocgo

# 第三方 Go 运行时依赖开源许可证合规审计（零 GPL/AGPL/LGPL/BUSL/SSPL）
make check-licenses

# 构建 v0.4.0 三架构 Linux 静态二进制（linux/amd64、linux/arm64、linux/arm/v7）并产出 SHA256SUMS
make release-artifacts

# 可选：构建非 root 只读 Docker 镜像（国内网络可附 --build-arg GOPROXY=https://goproxy.cn,direct）
docker build -f deploy/Dockerfile -t thingslink-edge:0.4.0 .
```

| 目标架构 | `v0.4.0` 静态体积（门限 `<= 32 MiB`） | 适用硬件与环境 |
| --- | --- | --- |
| `linux/amd64` | 约 26.4 MiB | x86_64 工控机、边缘服务器（零 libc/SQLite 运行时依赖） |
| `linux/arm64` | 约 24.8 MiB | ARM64 工业网关、树莓派 4/5、Jetson 等 |
| `linux/arm/v7` | 约 25.6 MiB | 32 位 ARM 工业嵌入式网关 |

---

## 演进路线

- **`v0.1.0` ～ `v0.4.0`（已发布）**：SQLite WAL 抗断电存储转发、10 类工业南向连接器、选择性上云过滤、受控白名单发现、内嵌 Mochi-MQTT 局域网 Broker 与 LAN HTTP 代理、`:8081` `ETag`/`304` 快照与流式 gzip 补传、本地 TSL/三态影子/有状态离线告警、`wazero` WASM 与可选 `goja` 沙箱、X.509 mTLS 双证热轮换。
- **`v0.5.0`（下一阶段 · Wave L2-D）**：子设备 OTA 固件 Range-206 本地缓存代理、Linux systemd A/B 原子自升级（Ed25519 验签 + 失败自动回滚）、默认关闭的轻量嵌入式本地诊断 UI（`<= 1.5 MiB gzip`）及 `.deb`/`.rpm` 发行包。

---

## 参与贡献与开源协议

- 欢迎提交 Issue 与 Pull Request，参与前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 并查阅 [CHANGELOG.md](CHANGELOG.md)。
- 本项目基于 [Apache License, Version 2.0](LICENSE) 协议开源，版权声明详见 [NOTICE](NOTICE)。

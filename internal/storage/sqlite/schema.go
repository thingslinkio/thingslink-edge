package sqlite

const (
	// KV key constants stored in edge_kv_state.
	KVKeyDroppedTelemetryCount    = "dropped_telemetry_count"
	KVKeyFilteredOutCount         = "filtered_out_count"
	KVKeyClockSkewStatus          = "clock_skew_status"
	KVKeyTopologyRevision         = "topology_revision"
	KVKeyLastSyncAtMs             = "last_sync_at_ms"
	KVKeyLocalCredentialsRevision = "local_credentials_revision"
	KVKeyDesiredShadowRevision    = "desired_shadow_revision"
	KVKeyThingModelsRevision      = "thing_models_revision"
	KVKeyTopologySnapshotETag     = "topology_snapshot_etag"
	KVKeyThingModelsSnapshotETag  = "thing_models_snapshot_etag"
	KVKeyShadowsSnapshotETag      = "shadows_snapshot_etag"
	KVKeyLastAlarmPublishAtMs     = "last_alarm_publish_at_ms"

	// Local alarm sync states.
	AlarmSyncPending = "PENDING"
	AlarmSyncSynced  = "SYNCED"

	// Queue states.
	QueueStatePending  = "PENDING"
	QueueStateInFlight = "IN_FLIGHT"

	// Downlink dedup states.
	DedupStatusReceived = "RECEIVED"
	DedupStatusSuccess  = "SUCCESS"
	DedupStatusFailed   = "FAILED"

	// Source queue names recorded in dlq_uplink.
	SourceQueueTelemetry = "queue_telemetry_uplink"
	SourceQueueControl   = "queue_control_uplink"
)

// startupPragmas must execute BEFORE schema creation so auto_vacuum=INCREMENTAL and WAL take effect.
var startupPragmas = []string{
	`PRAGMA auto_vacuum = INCREMENTAL;`,
	`PRAGMA journal_mode = WAL;`,
	`PRAGMA synchronous = NORMAL;`,
	`PRAGMA busy_timeout = 5000;`,
	`PRAGMA foreign_keys = ON;`,
	`PRAGMA wal_autocheckpoint = 1000;`,
}

// schemaDDL defines all 7 authoritative SQLite tables from ARCHITECTURE_AND_DEVELOPMENT_PLAN.md §6.1.
const schemaDDL = `
-- 1. 云边同步元数据与已生效配置快照（全量原子替换，淘汰优先级最低：永不自动淘汰）
CREATE TABLE IF NOT EXISTS edge_config_snapshot (
    config_type      TEXT PRIMARY KEY,
    version          INTEGER NOT NULL,
    digest           TEXT NOT NULL,
    payload_json     BLOB NOT NULL,
    applied_at_ms    INTEGER NOT NULL
);

-- 2. 边缘本地键值元数据（同步游标、丢弃计数、设备凭据索引、时钟偏移状态）
CREATE TABLE IF NOT EXISTS edge_kv_state (
    k                TEXT PRIMARY KEY,
    v                TEXT NOT NULL,
    updated_at_ms    INTEGER NOT NULL
);

-- 3. 高优控制与审计上行队列（Config ACK、命令回复、本地规则执行审计、本地告警）
CREATE TABLE IF NOT EXISTS queue_control_uplink (
    seq_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id       TEXT NOT NULL UNIQUE,
    topic_suffix     TEXT NOT NULL,
    payload_bytes    BLOB NOT NULL,
    created_at_ms    INTEGER NOT NULL,
    next_retry_at_ms INTEGER NOT NULL DEFAULT 0,
    retry_count      INTEGER NOT NULL DEFAULT 0,
    state            TEXT NOT NULL DEFAULT 'PENDING'
);
CREATE INDEX IF NOT EXISTS idx_ctrl_ready ON queue_control_uplink(state, next_retry_at_ms, seq_id);

-- 4. 遥测与断网补传队列（超配额时按最旧 seq_id 环形淘汰并累加 droppedTelemetryCount）
CREATE TABLE IF NOT EXISTS queue_telemetry_uplink (
    seq_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id       TEXT NOT NULL UNIQUE,
    sub_device_key   TEXT NOT NULL,
    model_version    TEXT NOT NULL,
    occurred_at_ms   INTEGER NOT NULL,
    delivery_mode    TEXT NOT NULL,
    payload_bytes    BLOB NOT NULL,
    byte_size        INTEGER NOT NULL,
    next_retry_at_ms INTEGER NOT NULL DEFAULT 0,
    retry_count      INTEGER NOT NULL DEFAULT 0,
    state            TEXT NOT NULL DEFAULT 'PENDING'
);
CREATE INDEX IF NOT EXISTS idx_tele_mode_seq ON queue_telemetry_uplink(delivery_mode, state, next_retry_at_ms, seq_id);
CREATE INDEX IF NOT EXISTS idx_tele_evict ON queue_telemetry_uplink(seq_id);

-- 5. 本地死信队列（永久被云端拒绝的毒丸消息，有界上限，供本地排障）
CREATE TABLE IF NOT EXISTS dlq_uplink (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    source_queue     TEXT NOT NULL,
    message_id       TEXT NOT NULL,
    topic_suffix     TEXT NOT NULL,
    error_code       TEXT NOT NULL,
    error_message    TEXT NOT NULL,
    payload_bytes    BLOB NOT NULL,
    failed_at_ms     INTEGER NOT NULL
);

-- 6. 下行命令与属性设置持久去重台账（防 QoS 1 重投重复触发物理继电器，TTL 滚动清理）
CREATE TABLE IF NOT EXISTS downlink_dedup_ledger (
    dedup_key        TEXT PRIMARY KEY,
    target_device    TEXT NOT NULL,
    status           TEXT NOT NULL,
    reply_payload    BLOB,
    created_at_ms    INTEGER NOT NULL,
    expires_at_ms    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dedup_exp ON downlink_dedup_ledger(expires_at_ms);

-- 7. 子设备本地最新影子与本地规则持续状态（支持重启恢复与断网期状态查询）
CREATE TABLE IF NOT EXISTS local_device_shadow (
    sub_device_key   TEXT NOT NULL,
    property_key     TEXT NOT NULL,
    reported_json    TEXT,
    reported_at_ms   INTEGER,
    desired_json     TEXT,
    desired_version  INTEGER,
    PRIMARY KEY (sub_device_key, property_key)
);

-- 8. Wave L2-C 局域网受管子设备拓扑缓存（来自 /snapshots/topology，原子替换）
CREATE TABLE IF NOT EXISTS edge_topology_cache (
    sub_device_key   TEXT PRIMARY KEY,
    sub_device_id    TEXT NOT NULL,
    device_type_id   TEXT NOT NULL DEFAULT '',
    model_version    TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    updated_at_ms    INTEGER NOT NULL
);

-- 8b. Wave L2-C 局域网子设备 PBKDF2 凭据哈希缓存（绝不存明文，来自 /snapshots/topology）
CREATE TABLE IF NOT EXISTS edge_local_credential_cache (
    credential_id     TEXT PRIMARY KEY,
    sub_device_key    TEXT NOT NULL,
    credential_prefix TEXT NOT NULL,
    hash_algorithm    TEXT NOT NULL,
    hash_iterations   INTEGER NOT NULL,
    salt_b64          TEXT NOT NULL,
    secret_hash_b64   TEXT NOT NULL,
    expires_at_ms     INTEGER,
    updated_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_local_cred_sub ON edge_local_credential_cache(sub_device_key);

-- 9. Wave L2-C 已发布不可变物模型精简 Schema 缓存（来自 /snapshots/thing-models，原子替换）
CREATE TABLE IF NOT EXISTS edge_thing_models_cache (
    device_type_id   TEXT NOT NULL,
    type_key         TEXT NOT NULL,
    model_version    TEXT NOT NULL,
    schema_digest    TEXT NOT NULL,
    schema_json      TEXT NOT NULL,
    updated_at_ms    INTEGER NOT NULL,
    PRIMARY KEY (device_type_id, model_version)
);

-- 10. Wave L2-C 云端未收敛期望影子缓存（来自 /snapshots/shadows，原子替换）
CREATE TABLE IF NOT EXISTS edge_shadow_desired_cache (
    sub_device_key   TEXT PRIMARY KEY,
    sub_device_id    TEXT NOT NULL,
    desired_version  INTEGER NOT NULL,
    desired_json     TEXT NOT NULL,
    expires_at_ms    INTEGER,
    updated_at_ms    INTEGER NOT NULL,
    local_converged  INTEGER NOT NULL DEFAULT 0
);

-- 11. Wave L2-C 子设备本地最新已上报属性快照（供离线三态影子增量计算与快速对账）
CREATE TABLE IF NOT EXISTS edge_shadow_reported_cache (
    sub_device_key   TEXT PRIMARY KEY,
    reported_json    TEXT NOT NULL,
    updated_at_ms    INTEGER NOT NULL
);

-- 12. Wave L2-C 边缘离线有状态告警持久化表（支持重启恢复与 up/edge/alarms 增量同步）
CREATE TABLE IF NOT EXISTS edge_local_alarms (
    edge_alarm_id    TEXT PRIMARY KEY,
    sub_device_key   TEXT NOT NULL,
    alarm_code       TEXT NOT NULL,
    severity         TEXT NOT NULL,
    condition_state  TEXT NOT NULL,
    edge_rule_id     TEXT NOT NULL DEFAULT '',
    message          TEXT NOT NULL,
    detail_json      TEXT NOT NULL DEFAULT '{}',
    triggered_at_ms  INTEGER NOT NULL,
    cleared_at_ms    INTEGER,
    sync_state       TEXT NOT NULL DEFAULT 'PENDING',
    updated_at_ms    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_local_alarms_state ON edge_local_alarms(condition_state);
CREATE INDEX IF NOT EXISTS idx_local_alarms_sync ON edge_local_alarms(sync_state, updated_at_ms);
`

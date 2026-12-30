package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"

	_ "modernc.org/sqlite"
)

// ErrItemTooLargeForQuota indicates a single telemetry payload exceeds max_buffer_bytes.
var ErrItemTooLargeForQuota = errors.New("telemetry item byte_size exceeds max_buffer_bytes quota")

// Options configures the SQLite WAL store.
type Options struct {
	Path           string
	MaxBufferBytes int64
	MaxDLQEntries  int
	ReadOnly       bool
}

// ConfigSnapshot mirrors a row in edge_config_snapshot.
type ConfigSnapshot struct {
	ConfigType  string
	Version     int64
	Digest      string
	PayloadJSON []byte
	AppliedAtMs int64
}

// ControlMessage mirrors a row in queue_control_uplink.
type ControlMessage struct {
	SeqID         int64
	MessageID     string
	TopicSuffix   string
	PayloadBytes  []byte
	CreatedAtMs   int64
	NextRetryAtMs int64
	RetryCount    int
	State         string
}

// TelemetryMessage mirrors a row in queue_telemetry_uplink.
type TelemetryMessage struct {
	SeqID         int64
	MessageID     string
	SubDeviceKey  string
	ModelVersion  string
	OccurredAtMs  int64
	DeliveryMode  string
	PayloadBytes  []byte
	ByteSize      int64
	NextRetryAtMs int64
	RetryCount    int
	State         string
}

// DLQEntry mirrors a row in dlq_uplink.
type DLQEntry struct {
	ID           int64  `json:"id"`
	SourceQueue  string `json:"sourceQueue"`
	MessageID    string `json:"messageId"`
	TopicSuffix  string `json:"topicSuffix"`
	ErrorCode    string `json:"errorCode"`
	ErrorMessage string `json:"errorMessage"`
	PayloadBytes []byte `json:"payloadBytes,omitempty"`
	PayloadSize  int    `json:"payloadSize"`
	FailedAtMs   int64  `json:"failedAtMs"`
}

// DedupEntry mirrors a row in downlink_dedup_ledger.
type DedupEntry struct {
	DedupKey     string
	TargetDevice string
	Status       string
	ReplyPayload []byte
	CreatedAtMs  int64
	ExpiresAtMs  int64
}

// ShadowProperty mirrors a row in local_device_shadow.
type ShadowProperty struct {
	SubDeviceKey   string
	PropertyKey    string
	ReportedJSON   *string
	ReportedAtMs   *int64
	DesiredJSON    *string
	DesiredVersion *int64
}

// QueueStats summarizes live SQLite queue watermarks and applied configuration versions.
type QueueStats struct {
	ControlPendingCount        uint64  `json:"controlPendingCount"`
	ControlPendingBytes        uint64  `json:"controlPendingBytes"`
	TelemetryPendingCount      uint64  `json:"telemetryPendingCount"`
	TelemetryPendingBytes      uint64  `json:"telemetryPendingBytes"`
	RealtimePendingCount       uint64  `json:"realtimePendingCount"`
	BackfillPendingCount       uint64  `json:"backfillPendingCount"`
	OldestPendingAtMs          *int64  `json:"oldestPendingAtMs,omitempty"`
	DroppedTelemetryCount      uint64  `json:"droppedTelemetryCount"`
	FilteredOutCount           uint64  `json:"filteredOutCount"`
	DLQCount                   uint64  `json:"dlqCount"`
	AppliedModbusVersion       int64   `json:"appliedModbusVersion"`
	AppliedModbusDigest        *string `json:"appliedModbusDigest"`
	AppliedRulesVersion        int64   `json:"appliedRulesVersion"`
	AppliedRulesDigest         *string `json:"appliedRulesDigest"`
	AppliedConnectorsVersion   int64   `json:"appliedConnectorsVersion"`
	AppliedConnectorsDigest    *string `json:"appliedConnectorsDigest"`
	AppliedFilterPolicyVersion int64   `json:"appliedFilterPolicyVersion"`
	AppliedFilterPolicyDigest  *string `json:"appliedFilterPolicyDigest"`
	ClockSkewStatus            string  `json:"clockSkewStatus,omitempty"`
	TopologyRevision           string  `json:"topologyRevision,omitempty"`
}

// Store provides power-loss-safe SQLite WAL storage with separate write serialization
// and concurrent WAL read connections.
type Store struct {
	path           string
	maxBufferBytes int64
	maxDLQEntries  int
	readOnly       bool

	writeMu sync.Mutex
	writer  *sql.DB
	reader  *sql.DB
}

// Open opens (or creates) a writable SQLite WAL store, applies all startup PRAGMAs and
// the 7-table schema, and performs crash recovery resetting IN_FLIGHT rows back to PENDING.
func Open(ctx context.Context, opts Options) (*Store, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, fmt.Errorf("sqlite path is required")
	}
	if opts.ReadOnly {
		return OpenReadOnly(ctx, opts.Path)
	}
	if opts.MaxBufferBytes <= 0 {
		opts.MaxBufferBytes = 256 * 1024 * 1024
	}
	if opts.MaxDLQEntries <= 0 {
		opts.MaxDLQEntries = 2000
	}

	absPath, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		return nil, fmt.Errorf("create sqlite directory: %w", err)
	}

	writerDSN := buildFileDSN(absPath, "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	writer, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	for _, pragma := range startupPragmas {
		if _, err := writer.ExecContext(ctx, pragma); err != nil {
			_ = writer.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", pragma, err)
		}
	}
	if _, err := writer.ExecContext(ctx, schemaDDL); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("initialize sqlite schema: %w", err)
	}

	readerDSN := buildFileDSN(absPath, "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=query_only(1)")
	reader, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open sqlite reader: %w", err)
	}
	reader.SetMaxOpenConns(4)
	reader.SetMaxIdleConns(4)
	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("ping sqlite reader: %w", err)
	}

	s := &Store{
		path:           absPath,
		maxBufferBytes: opts.MaxBufferBytes,
		maxDLQEntries:  opts.MaxDLQEntries,
		readOnly:       false,
		writer:         writer,
		reader:         reader,
	}

	if _, _, err := s.recoverInFlight(ctx); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("recover in-flight queues: %w", err)
	}
	return s, nil
}

// OpenReadOnly opens an existing SQLite database strictly in query_only mode without creating files.
func OpenReadOnly(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("sqlite path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path: %w", err)
	}
	if _, err := os.Stat(absPath); err != nil {
		return nil, fmt.Errorf("stat sqlite db %q: %w", absPath, err)
	}

	readerDSN := buildFileDSN(absPath, "_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	reader, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only: %w", err)
	}
	reader.SetMaxOpenConns(4)
	reader.SetMaxIdleConns(2)
	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		return nil, fmt.Errorf("ping sqlite read-only: %w", err)
	}
	return &Store{
		path:     absPath,
		readOnly: true,
		reader:   reader,
	}, nil
}

func buildFileDSN(absPath, rawQuery string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: rawQuery,
	}
	return u.String()
}

// Close flushes WAL via PRAGMA wal_checkpoint(TRUNCATE) on writable stores and closes all connections.
func (s *Store) Close() error {
	var errs []error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.writer != nil {
		s.writeMu.Lock()
		// Best-effort WAL checkpoint on graceful shutdown.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = s.writer.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
		cancel()
		if err := s.writer.Close(); err != nil {
			errs = append(errs, err)
		}
		s.writeMu.Unlock()
	}
	return errors.Join(errs...)
}

// CloseWithoutCheckpoint closes handles without forcing a WAL checkpoint (useful for crash/recovery tests).
func (s *Store) CloseWithoutCheckpoint() error {
	var errs []error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.writer != nil {
		s.writeMu.Lock()
		if err := s.writer.Close(); err != nil {
			errs = append(errs, err)
		}
		s.writeMu.Unlock()
	}
	return errors.Join(errs...)
}

// MaxBufferBytes returns the configured telemetry buffer byte quota.
func (s *Store) MaxBufferBytes() int64 { return s.maxBufferBytes }

// IntegrityCheck executes PRAGMA integrity_check and returns nil iff result is "ok".
func (s *Store) IntegrityCheck(ctx context.Context) error {
	rows, err := s.reader.QueryContext(ctx, `PRAGMA integrity_check;`)
	if err != nil {
		return fmt.Errorf("pragma integrity_check: %w", err)
	}
	defer rows.Close()

	var results []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		results = append(results, line)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(results) != 1 || results[0] != "ok" {
		return fmt.Errorf("sqlite integrity_check failed: %v", results)
	}
	return nil
}

// RecoverInFlight resets any IN_FLIGHT control or telemetry rows back to PENDING while
// preserving original message_id, seq_id, delivery_mode, and raw payload_bytes.
func (s *Store) RecoverInFlight(ctx context.Context) (ctrlReset int64, teleReset int64, err error) {
	return s.recoverInFlight(ctx)
}

// recoverInFlight resets any IN_FLIGHT control or telemetry rows back to PENDING while
// preserving original message_id, seq_id, delivery_mode, and raw payload_bytes.
func (s *Store) recoverInFlight(ctx context.Context) (ctrlReset int64, teleReset int64, err error) {
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res1, err := tx.ExecContext(ctx, `UPDATE queue_control_uplink SET state = ? WHERE state = ?`,
			QueueStatePending, QueueStateInFlight)
		if err != nil {
			return err
		}
		ctrlReset, _ = res1.RowsAffected()

		res2, err := tx.ExecContext(ctx, `UPDATE queue_telemetry_uplink SET state = ? WHERE state = ?`,
			QueueStatePending, QueueStateInFlight)
		if err != nil {
			return err
		}
		teleReset, _ = res2.RowsAffected()
		return nil
	})
	return ctrlReset, teleReset, err
}

func (s *Store) withWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.readOnly || s.writer == nil {
		return fmt.Errorf("store is opened read-only")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// --- 1. edge_config_snapshot ---

// UpsertConfigSnapshot atomically replaces a config snapshot by config_type.
func (s *Store) UpsertConfigSnapshot(ctx context.Context, snap ConfigSnapshot) error {
	if snap.ConfigType == "" || snap.Version < 1 || snap.Digest == "" || len(snap.PayloadJSON) == 0 {
		return fmt.Errorf("invalid config snapshot")
	}
	if snap.AppliedAtMs == 0 {
		snap.AppliedAtMs = time.Now().UTC().UnixMilli()
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO edge_config_snapshot (config_type, version, digest, payload_json, applied_at_ms)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(config_type) DO UPDATE SET
    version = excluded.version,
    digest = excluded.digest,
    payload_json = excluded.payload_json,
    applied_at_ms = excluded.applied_at_ms`,
			snap.ConfigType, snap.Version, snap.Digest, snap.PayloadJSON, snap.AppliedAtMs)
		return err
	})
}

// GetConfigSnapshot fetches a persisted config snapshot by config_type, returning (nil, nil) if absent.
func (s *Store) GetConfigSnapshot(ctx context.Context, configType string) (*ConfigSnapshot, error) {
	var snap ConfigSnapshot
	err := s.reader.QueryRowContext(ctx, `
SELECT config_type, version, digest, payload_json, applied_at_ms
FROM edge_config_snapshot WHERE config_type = ?`, configType).
		Scan(&snap.ConfigType, &snap.Version, &snap.Digest, &snap.PayloadJSON, &snap.AppliedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

// ListConfigSnapshots lists all applied config snapshots ordered by config_type.
func (s *Store) ListConfigSnapshots(ctx context.Context) ([]ConfigSnapshot, error) {
	rows, err := s.reader.QueryContext(ctx, `
SELECT config_type, version, digest, payload_json, applied_at_ms
FROM edge_config_snapshot ORDER BY config_type ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ConfigSnapshot
	for rows.Next() {
		var snap ConfigSnapshot
		if err := rows.Scan(&snap.ConfigType, &snap.Version, &snap.Digest, &snap.PayloadJSON, &snap.AppliedAtMs); err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

// --- 2. edge_kv_state ---

// SetKV atomically writes a key-value entry to edge_kv_state.
func (s *Store) SetKV(ctx context.Context, key, value string) error {
	nowMs := time.Now().UTC().UnixMilli()
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO edge_kv_state (k, v, updated_at_ms) VALUES (?, ?, ?)
ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at_ms = excluded.updated_at_ms`,
			key, value, nowMs)
		return err
	})
}

// GetKV reads a key from edge_kv_state, returning ("", false, nil) if not found.
func (s *Store) GetKV(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.reader.QueryRowContext(ctx, `SELECT v FROM edge_kv_state WHERE k = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// DroppedTelemetryCount returns the exact persisted droppedTelemetryCount from edge_kv_state.
func (s *Store) DroppedTelemetryCount(ctx context.Context) (uint64, error) {
	raw, ok, err := s.GetKV(ctx, KVKeyDroppedTelemetryCount)
	if err != nil || !ok {
		return 0, err
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse dropped_telemetry_count %q: %w", raw, err)
	}
	return n, nil
}

// FilteredOutCount returns the cumulative telemetry samples filtered out before cloud upload.
func (s *Store) FilteredOutCount(ctx context.Context) (uint64, error) {
	raw, ok, err := s.GetKV(ctx, KVKeyFilteredOutCount)
	if err != nil || !ok {
		return 0, err
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse filtered_out_count %q: %w", raw, err)
	}
	return n, nil
}

// AddFilteredOutCount atomically increments filtered_out_count in edge_kv_state and returns the new total.
func (s *Store) AddFilteredOutCount(ctx context.Context, delta uint64) (uint64, error) {
	if delta == 0 {
		return s.FilteredOutCount(ctx)
	}
	var next uint64
	nowMs := time.Now().UTC().UnixMilli()
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var err error
		next, err = incrementCounterTx(ctx, tx, KVKeyFilteredOutCount, delta, nowMs)
		return err
	})
	return next, err
}

func incrementCounterTx(ctx context.Context, tx *sql.Tx, key string, delta uint64, nowMs int64) (uint64, error) {
	var cur uint64
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT v FROM edge_kv_state WHERE k = ?`, key).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if err == nil {
		parsed, pErr := strconv.ParseUint(raw, 10, 64)
		if pErr != nil {
			return 0, pErr
		}
		cur = parsed
	}
	next := cur + delta
	_, err = tx.ExecContext(ctx, `
INSERT INTO edge_kv_state (k, v, updated_at_ms) VALUES (?, ?, ?)
ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at_ms = excluded.updated_at_ms`,
		key, strconv.FormatUint(next, 10), nowMs)
	return next, err
}

// --- 3. queue_control_uplink ---

// EnqueueControl inserts a high-priority P0 control/audit message (never evicted by telemetry quota).
func (s *Store) EnqueueControl(ctx context.Context, msg ControlMessage) (int64, error) {
	if err := envelope.ValidateUUIDv7(msg.MessageID); err != nil {
		return 0, fmt.Errorf("control message_id: %w", err)
	}
	if msg.TopicSuffix == "" || len(msg.PayloadBytes) == 0 {
		return 0, fmt.Errorf("control topic_suffix and payload_bytes are required")
	}
	if msg.CreatedAtMs == 0 {
		msg.CreatedAtMs = time.Now().UTC().UnixMilli()
	}

	var seqID int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
INSERT INTO queue_control_uplink
    (message_id, topic_suffix, payload_bytes, created_at_ms, next_retry_at_ms, retry_count, state)
VALUES (?, ?, ?, ?, ?, 0, ?)`,
			msg.MessageID, msg.TopicSuffix, msg.PayloadBytes, msg.CreatedAtMs, msg.NextRetryAtMs, QueueStatePending)
		if err != nil {
			return err
		}
		seqID, err = res.LastInsertId()
		return err
	})
	return seqID, err
}

// ClaimReadyControl atomically marks up to limit ready P0 control messages as IN_FLIGHT and returns them.
func (s *Store) ClaimReadyControl(ctx context.Context, limit int, nowMs int64) ([]ControlMessage, error) {
	if limit <= 0 {
		limit = 10
	}
	var claimed []ControlMessage
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT seq_id, message_id, topic_suffix, payload_bytes, created_at_ms, next_retry_at_ms, retry_count, state
FROM queue_control_uplink
WHERE state = ? AND next_retry_at_ms <= ?
ORDER BY seq_id ASC
LIMIT ?`, QueueStatePending, nowMs, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var m ControlMessage
			if err := rows.Scan(&m.SeqID, &m.MessageID, &m.TopicSuffix, &m.PayloadBytes,
				&m.CreatedAtMs, &m.NextRetryAtMs, &m.RetryCount, &m.State); err != nil {
				return err
			}
			m.State = QueueStateInFlight
			claimed = append(claimed, m)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, m := range claimed {
			if _, err := tx.ExecContext(ctx, `UPDATE queue_control_uplink SET state = ? WHERE seq_id = ?`,
				QueueStateInFlight, m.SeqID); err != nil {
				return err
			}
		}
		return nil
	})
	return claimed, err
}

// AckControl physically removes a delivered control message by message_id.
func (s *Store) AckControl(ctx context.Context, messageID string) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM queue_control_uplink WHERE message_id = ?`, messageID)
		return err
	})
}

// RequeueControlRetry resets an IN_FLIGHT control message to PENDING with updated next_retry_at_ms.
func (s *Store) RequeueControlRetry(ctx context.Context, messageID string, nextRetryAtMs int64) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE queue_control_uplink
SET state = ?, retry_count = retry_count + 1, next_retry_at_ms = ?
WHERE message_id = ?`, QueueStatePending, nextRetryAtMs, messageID)
		return err
	})
}

// --- 4. queue_telemetry_uplink ---

// EnqueueTelemetry persists a telemetry frame with bounded disk quota enforcement.
// If pending telemetry bytes + new item > max_buffer_bytes, oldest seq_id rows in
// queue_telemetry_uplink are evicted atomically and droppedTelemetryCount is incremented
// in edge_kv_state. Config snapshots, control queue, and DLQ are NEVER evicted.
func (s *Store) EnqueueTelemetry(ctx context.Context, msg TelemetryMessage) (seqID int64, evicted uint64, err error) {
	if err := envelope.ValidateUUIDv7(msg.MessageID); err != nil {
		return 0, 0, fmt.Errorf("telemetry message_id: %w", err)
	}
	if msg.SubDeviceKey == "" || msg.ModelVersion == "" || len(msg.PayloadBytes) == 0 {
		return 0, 0, fmt.Errorf("telemetry sub_device_key, model_version, and payload_bytes are required")
	}
	if msg.DeliveryMode != envelope.DeliveryModeRealtime && msg.DeliveryMode != envelope.DeliveryModeBackfill {
		return 0, 0, fmt.Errorf("invalid delivery_mode %q", msg.DeliveryMode)
	}
	byteSize := int64(len(msg.PayloadBytes))
	if byteSize > s.maxBufferBytes {
		return 0, 0, fmt.Errorf("%w: item=%d quota=%d", ErrItemTooLargeForQuota, byteSize, s.maxBufferBytes)
	}
	if msg.OccurredAtMs == 0 {
		msg.OccurredAtMs = time.Now().UTC().UnixMilli()
	}

	nowMs := time.Now().UTC().UnixMilli()
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var pendingBytes int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(byte_size), 0) FROM queue_telemetry_uplink`).
			Scan(&pendingBytes); err != nil {
			return err
		}

		for pendingBytes+byteSize > s.maxBufferBytes {
			var oldestSeq int64
			var oldestSize int64
			err := tx.QueryRowContext(ctx, `
SELECT seq_id, byte_size FROM queue_telemetry_uplink ORDER BY seq_id ASC LIMIT 1`).
				Scan(&oldestSeq, &oldestSize)
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM queue_telemetry_uplink WHERE seq_id = ?`, oldestSeq); err != nil {
				return err
			}
			pendingBytes -= oldestSize
			evicted++
		}

		if evicted > 0 {
			if _, err := incrementCounterTx(ctx, tx, KVKeyDroppedTelemetryCount, evicted, nowMs); err != nil {
				return err
			}
		}

		res, err := tx.ExecContext(ctx, `
INSERT INTO queue_telemetry_uplink
    (message_id, sub_device_key, model_version, occurred_at_ms, delivery_mode, payload_bytes, byte_size, next_retry_at_ms, retry_count, state)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
			msg.MessageID, msg.SubDeviceKey, msg.ModelVersion, msg.OccurredAtMs, msg.DeliveryMode,
			msg.PayloadBytes, byteSize, msg.NextRetryAtMs, QueueStatePending)
		if err != nil {
			return err
		}
		seqID, err = res.LastInsertId()
		return err
	})
	return seqID, evicted, err
}

// ClaimReadyTelemetry atomically marks up to maxItems ready telemetry rows of the given deliveryMode
// as IN_FLIGHT while respecting maxBatchBytes (accounting for JSON envelope overhead).
func (s *Store) ClaimReadyTelemetry(ctx context.Context, deliveryMode string, maxItems int, maxBatchBytes int, nowMs int64) ([]TelemetryMessage, error) {
	if maxItems <= 0 {
		maxItems = envelope.MaxBatchItems
	}
	if maxBatchBytes <= 0 {
		maxBatchBytes = envelope.MaxBatchBytes
	}

	var claimed []TelemetryMessage
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT seq_id, message_id, sub_device_key, model_version, occurred_at_ms, delivery_mode,
       payload_bytes, byte_size, next_retry_at_ms, retry_count, state
FROM queue_telemetry_uplink
WHERE delivery_mode = ? AND state = ? AND next_retry_at_ms <= ?
ORDER BY seq_id ASC
LIMIT ?`, deliveryMode, QueueStatePending, nowMs, maxItems)
		if err != nil {
			return err
		}
		defer rows.Close()

		// Reserve space for {"devices":[...]} wrapper plus per-item metadata envelope.
		runningBytes := 16
		for rows.Next() {
			var m TelemetryMessage
			if err := rows.Scan(&m.SeqID, &m.MessageID, &m.SubDeviceKey, &m.ModelVersion,
				&m.OccurredAtMs, &m.DeliveryMode, &m.PayloadBytes, &m.ByteSize,
				&m.NextRetryAtMs, &m.RetryCount, &m.State); err != nil {
				return err
			}
			itemWireEst := len(m.PayloadBytes) + len(m.SubDeviceKey) + len(m.ModelVersion) + 140
			if len(claimed) > 0 && runningBytes+itemWireEst > maxBatchBytes {
				break
			}
			runningBytes += itemWireEst
			m.State = QueueStateInFlight
			claimed = append(claimed, m)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, m := range claimed {
			if _, err := tx.ExecContext(ctx, `UPDATE queue_telemetry_uplink SET state = ? WHERE seq_id = ?`,
				QueueStateInFlight, m.SeqID); err != nil {
				return err
			}
		}
		return nil
	})
	return claimed, err
}

// AckTelemetryPersisted physically deletes a telemetry row ONLY after receiving PERSISTED receipt.
func (s *Store) AckTelemetryPersisted(ctx context.Context, messageID string) (bool, error) {
	var deleted bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM queue_telemetry_uplink WHERE message_id = ?`, messageID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		deleted = n > 0
		return nil
	})
	return deleted, err
}

// RequeueTelemetryRetry resets a telemetry row back to PENDING preserving original message_id & payload_bytes.
func (s *Store) RequeueTelemetryRetry(ctx context.Context, messageID string, nextRetryAtMs int64) (bool, error) {
	var updated bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE queue_telemetry_uplink
SET state = ?, retry_count = retry_count + 1, next_retry_at_ms = ?
WHERE message_id = ?`, QueueStatePending, nextRetryAtMs, messageID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		updated = n > 0
		return nil
	})
	return updated, err
}

// RequeueTelemetryBatch resets multiple telemetry rows back to PENDING with a shared nextRetryAtMs.
func (s *Store) RequeueTelemetryBatch(ctx context.Context, messageIDs []string, nextRetryAtMs int64) error {
	if len(messageIDs) == 0 {
		return nil
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		for _, id := range messageIDs {
			if _, err := tx.ExecContext(ctx, `
UPDATE queue_telemetry_uplink
SET state = ?, retry_count = retry_count + 1, next_retry_at_ms = ?
WHERE message_id = ?`, QueueStatePending, nextRetryAtMs, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetTelemetryByMessageID fetches a telemetry row by message_id, returning (nil, nil) if absent.
func (s *Store) GetTelemetryByMessageID(ctx context.Context, messageID string) (*TelemetryMessage, error) {
	var m TelemetryMessage
	err := s.reader.QueryRowContext(ctx, `
SELECT seq_id, message_id, sub_device_key, model_version, occurred_at_ms, delivery_mode,
       payload_bytes, byte_size, next_retry_at_ms, retry_count, state
FROM queue_telemetry_uplink WHERE message_id = ?`, messageID).
		Scan(&m.SeqID, &m.MessageID, &m.SubDeviceKey, &m.ModelVersion,
			&m.OccurredAtMs, &m.DeliveryMode, &m.PayloadBytes, &m.ByteSize,
			&m.NextRetryAtMs, &m.RetryCount, &m.State)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// DemoteRealtimeToBackfill converts older unsent REALTIME telemetry rows into BACKFILL mode
// (e.g., after entering OFFLINE_AUTONOMY). Preserves original message_id and payload_bytes.
func (s *Store) DemoteRealtimeToBackfill(ctx context.Context, olderThanMs int64) (int64, error) {
	var count int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE queue_telemetry_uplink
SET delivery_mode = ?
WHERE delivery_mode = ? AND state = ? AND occurred_at_ms <= ?`,
			envelope.DeliveryModeBackfill, envelope.DeliveryModeRealtime, QueueStatePending, olderThanMs)
		if err != nil {
			return err
		}
		count, _ = res.RowsAffected()
		return nil
	})
	return count, err
}

// --- 5. dlq_uplink ---

// MoveTelemetryToDLQ atomically moves a permanently rejected telemetry row into bounded dlq_uplink
// and deletes it from queue_telemetry_uplink so poison pills never block the queue.
func (s *Store) MoveTelemetryToDLQ(ctx context.Context, messageID, topicSuffix, errorCode, errorMessage string) (bool, error) {
	var moved bool
	nowMs := time.Now().UTC().UnixMilli()
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var payload []byte
		var mode string
		err := tx.QueryRowContext(ctx, `
SELECT payload_bytes, delivery_mode FROM queue_telemetry_uplink WHERE message_id = ?`, messageID).
			Scan(&payload, &mode)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if topicSuffix == "" {
			if mode == envelope.DeliveryModeBackfill {
				topicSuffix = envelope.TopicUpBatchBackfill
			} else {
				topicSuffix = envelope.TopicUpBatchReport
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM queue_telemetry_uplink WHERE message_id = ?`, messageID); err != nil {
			return err
		}
		if err := insertBoundedDLQTx(ctx, tx, s.maxDLQEntries, SourceQueueTelemetry, messageID, topicSuffix, errorCode, errorMessage, payload, nowMs); err != nil {
			return err
		}
		moved = true
		return nil
	})
	return moved, err
}

// MoveControlToDLQ atomically moves a permanently rejected control row into bounded dlq_uplink.
func (s *Store) MoveControlToDLQ(ctx context.Context, messageID, errorCode, errorMessage string) (bool, error) {
	var moved bool
	nowMs := time.Now().UTC().UnixMilli()
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var payload []byte
		var topicSuffix string
		err := tx.QueryRowContext(ctx, `
SELECT payload_bytes, topic_suffix FROM queue_control_uplink WHERE message_id = ?`, messageID).
			Scan(&payload, &topicSuffix)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM queue_control_uplink WHERE message_id = ?`, messageID); err != nil {
			return err
		}
		if err := insertBoundedDLQTx(ctx, tx, s.maxDLQEntries, SourceQueueControl, messageID, topicSuffix, errorCode, errorMessage, payload, nowMs); err != nil {
			return err
		}
		moved = true
		return nil
	})
	return moved, err
}

func insertBoundedDLQTx(ctx context.Context, tx *sql.Tx, maxEntries int, sourceQueue, messageID, topicSuffix, errorCode, errorMessage string, payload []byte, failedAtMs int64) error {
	if _, err := tx.ExecContext(ctx, `
INSERT INTO dlq_uplink (source_queue, message_id, topic_suffix, error_code, error_message, payload_bytes, failed_at_ms)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sourceQueue, messageID, topicSuffix, errorCode, errorMessage, payload, failedAtMs); err != nil {
		return err
	}
	if maxEntries <= 0 {
		return nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dlq_uplink`).Scan(&count); err != nil {
		return err
	}
	if excess := count - maxEntries; excess > 0 {
		_, err := tx.ExecContext(ctx, `
DELETE FROM dlq_uplink WHERE id IN (SELECT id FROM dlq_uplink ORDER BY id ASC LIMIT ?)`, excess)
		return err
	}
	return nil
}

// ListDLQ returns up to limit DLQ entries ordered newest-first (id DESC).
func (s *Store) ListDLQ(ctx context.Context, limit int) ([]DLQEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.reader.QueryContext(ctx, `
SELECT id, source_queue, message_id, topic_suffix, error_code, error_message, payload_bytes, failed_at_ms
FROM dlq_uplink ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DLQEntry
	for rows.Next() {
		var e DLQEntry
		if err := rows.Scan(&e.ID, &e.SourceQueue, &e.MessageID, &e.TopicSuffix,
			&e.ErrorCode, &e.ErrorMessage, &e.PayloadBytes, &e.FailedAtMs); err != nil {
			return nil, err
		}
		e.PayloadSize = len(e.PayloadBytes)
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountDLQ returns the current number of entries in dlq_uplink.
func (s *Store) CountDLQ(ctx context.Context) (int64, error) {
	var n int64
	err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM dlq_uplink`).Scan(&n)
	return n, err
}

// PurgeDLQ removes all rows from dlq_uplink and returns the number of deleted rows.
func (s *Store) PurgeDLQ(ctx context.Context) (int64, error) {
	var n int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dlq_uplink`)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// --- 6. downlink_dedup_ledger ---

// RecordDownlinkIfNew checks whether dedupKey ('cmd:<commandId>' | 'pset:<requestId>') is already
// active (not expired). If duplicate, returns (true, existingEntry, nil). Otherwise inserts RECEIVED
// with TTL and returns (false, nil, nil).
func (s *Store) RecordDownlinkIfNew(ctx context.Context, dedupKey, targetDevice string, nowMs, ttlMs int64) (bool, *DedupEntry, error) {
	if dedupKey == "" || targetDevice == "" || ttlMs <= 0 {
		return false, nil, fmt.Errorf("invalid downlink dedup parameters")
	}
	if nowMs == 0 {
		nowMs = time.Now().UTC().UnixMilli()
	}
	var duplicate bool
	var existing *DedupEntry
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var e DedupEntry
		err := tx.QueryRowContext(ctx, `
SELECT dedup_key, target_device, status, reply_payload, created_at_ms, expires_at_ms
FROM downlink_dedup_ledger WHERE dedup_key = ?`, dedupKey).
			Scan(&e.DedupKey, &e.TargetDevice, &e.Status, &e.ReplyPayload, &e.CreatedAtMs, &e.ExpiresAtMs)
		if err == nil {
			if e.ExpiresAtMs > nowMs {
				duplicate = true
				existing = &e
				return nil
			}
			// Expired: replace cleanly.
			if _, err := tx.ExecContext(ctx, `DELETE FROM downlink_dedup_ledger WHERE dedup_key = ?`, dedupKey); err != nil {
				return err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO downlink_dedup_ledger (dedup_key, target_device, status, reply_payload, created_at_ms, expires_at_ms)
VALUES (?, ?, ?, NULL, ?, ?)`,
			dedupKey, targetDevice, DedupStatusReceived, nowMs, nowMs+ttlMs)
		return err
	})
	return duplicate, existing, err
}

// UpdateDownlinkResult updates the execution outcome and cached reply payload in downlink_dedup_ledger.
func (s *Store) UpdateDownlinkResult(ctx context.Context, dedupKey, status string, replyPayload []byte) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE downlink_dedup_ledger SET status = ?, reply_payload = ? WHERE dedup_key = ?`,
			status, replyPayload, dedupKey)
		return err
	})
}

// PurgeExpiredDedup removes expired entries from downlink_dedup_ledger.
func (s *Store) PurgeExpiredDedup(ctx context.Context, nowMs int64) (int64, error) {
	var deleted int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM downlink_dedup_ledger WHERE expires_at_ms <= ?`, nowMs)
		if err != nil {
			return err
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	return deleted, err
}

// --- 7. local_device_shadow ---

// UpsertReportedShadow atomically updates the reported property value if reportedAtMs is monotonic.
func (s *Store) UpsertReportedShadow(ctx context.Context, subDeviceKey, propertyKey, reportedJSON string, reportedAtMs int64) error {
	if subDeviceKey == "" || propertyKey == "" {
		return fmt.Errorf("subDeviceKey and propertyKey are required")
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO local_device_shadow (sub_device_key, property_key, reported_json, reported_at_ms)
VALUES (?, ?, ?, ?)
ON CONFLICT(sub_device_key, property_key) DO UPDATE SET
    reported_json = CASE
        WHEN local_device_shadow.reported_at_ms IS NULL OR excluded.reported_at_ms >= local_device_shadow.reported_at_ms
        THEN excluded.reported_json
        ELSE local_device_shadow.reported_json
    END,
    reported_at_ms = CASE
        WHEN local_device_shadow.reported_at_ms IS NULL OR excluded.reported_at_ms >= local_device_shadow.reported_at_ms
        THEN excluded.reported_at_ms
        ELSE local_device_shadow.reported_at_ms
    END`,
			subDeviceKey, propertyKey, reportedJSON, reportedAtMs)
		return err
	})
}

// UpsertDesiredShadow atomically updates the desired property value if desiredVersion is monotonic.
func (s *Store) UpsertDesiredShadow(ctx context.Context, subDeviceKey, propertyKey, desiredJSON string, desiredVersion int64) error {
	if subDeviceKey == "" || propertyKey == "" {
		return fmt.Errorf("subDeviceKey and propertyKey are required")
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO local_device_shadow (sub_device_key, property_key, desired_json, desired_version)
VALUES (?, ?, ?, ?)
ON CONFLICT(sub_device_key, property_key) DO UPDATE SET
    desired_json = CASE
        WHEN local_device_shadow.desired_version IS NULL OR excluded.desired_version >= local_device_shadow.desired_version
        THEN excluded.desired_json
        ELSE local_device_shadow.desired_json
    END,
    desired_version = CASE
        WHEN local_device_shadow.desired_version IS NULL OR excluded.desired_version >= local_device_shadow.desired_version
        THEN excluded.desired_version
        ELSE local_device_shadow.desired_version
    END`,
			subDeviceKey, propertyKey, desiredJSON, desiredVersion)
		return err
	})
}

// GetDeviceShadow reads all shadow properties for a sub-device.
func (s *Store) GetDeviceShadow(ctx context.Context, subDeviceKey string) ([]ShadowProperty, error) {
	rows, err := s.reader.QueryContext(ctx, `
SELECT sub_device_key, property_key, reported_json, reported_at_ms, desired_json, desired_version
FROM local_device_shadow WHERE sub_device_key = ? ORDER BY property_key ASC`, subDeviceKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ShadowProperty
	for rows.Next() {
		var sp ShadowProperty
		var repJSON, desJSON sql.NullString
		var repAt, desVer sql.NullInt64
		if err := rows.Scan(&sp.SubDeviceKey, &sp.PropertyKey, &repJSON, &repAt, &desJSON, &desVer); err != nil {
			return nil, err
		}
		if repJSON.Valid {
			v := repJSON.String
			sp.ReportedJSON = &v
		}
		if repAt.Valid {
			v := repAt.Int64
			sp.ReportedAtMs = &v
		}
		if desJSON.Valid {
			v := desJSON.String
			sp.DesiredJSON = &v
		}
		if desVer.Valid {
			v := desVer.Int64
			sp.DesiredVersion = &v
		}
		out = append(out, sp)
	}
	return out, rows.Err()
}

// --- Aggregate Watermarks & Diagnostics ---

// Stats returns a consistent read-only snapshot of queue watermarks, dropped counts, DLQ, and config versions.
func (s *Store) Stats(ctx context.Context) (QueueStats, error) {
	var st QueueStats

	if err := s.reader.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(SUM(LENGTH(payload_bytes)), 0) FROM queue_control_uplink`).
		Scan(&st.ControlPendingCount, &st.ControlPendingBytes); err != nil {
		return st, err
	}

	var oldest sql.NullInt64
	if err := s.reader.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(SUM(byte_size), 0), MIN(occurred_at_ms) FROM queue_telemetry_uplink`).
		Scan(&st.TelemetryPendingCount, &st.TelemetryPendingBytes, &oldest); err != nil {
		return st, err
	}
	if oldest.Valid {
		v := oldest.Int64
		st.OldestPendingAtMs = &v
	}

	if err := s.reader.QueryRowContext(ctx, `
SELECT
    COALESCE(SUM(CASE WHEN delivery_mode = 'REALTIME' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN delivery_mode = 'BACKFILL' THEN 1 ELSE 0 END), 0)
FROM queue_telemetry_uplink`).
		Scan(&st.RealtimePendingCount, &st.BackfillPendingCount); err != nil {
		return st, err
	}

	if err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM dlq_uplink`).Scan(&st.DLQCount); err != nil {
		return st, err
	}

	dropped, err := s.DroppedTelemetryCount(ctx)
	if err != nil {
		return st, err
	}
	st.DroppedTelemetryCount = dropped

	filtered, err := s.FilteredOutCount(ctx)
	if err != nil {
		return st, err
	}
	st.FilteredOutCount = filtered

	if cs, ok, err := s.GetKV(ctx, KVKeyClockSkewStatus); err == nil && ok {
		st.ClockSkewStatus = cs
	}
	if tr, ok, err := s.GetKV(ctx, KVKeyTopologyRevision); err == nil && ok {
		st.TopologyRevision = tr
	}

	if modbusSnap, err := s.GetConfigSnapshot(ctx, canonical.ModbusConfigType); err == nil && modbusSnap != nil {
		st.AppliedModbusVersion = modbusSnap.Version
		d := modbusSnap.Digest
		st.AppliedModbusDigest = &d
	}
	if rulesSnap, err := s.GetConfigSnapshot(ctx, canonical.LocalRulesConfigType); err == nil && rulesSnap != nil {
		st.AppliedRulesVersion = rulesSnap.Version
		d := rulesSnap.Digest
		st.AppliedRulesDigest = &d
	}
	if connSnap, err := s.GetConfigSnapshot(ctx, canonical.ConnectorsConfigType); err == nil && connSnap != nil {
		st.AppliedConnectorsVersion = connSnap.Version
		d := connSnap.Digest
		st.AppliedConnectorsDigest = &d
	}
	if filterSnap, err := s.GetConfigSnapshot(ctx, canonical.FilterPolicyConfigType); err == nil && filterSnap != nil {
		st.AppliedFilterPolicyVersion = filterSnap.Version
		d := filterSnap.Digest
		st.AppliedFilterPolicyDigest = &d
	}

	return st, nil
}

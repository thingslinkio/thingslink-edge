package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// TopologySubDeviceRow mirrors edge_topology_cache.
type TopologySubDeviceRow struct {
	SubDeviceKey string
	SubDeviceID  string
	DeviceTypeID string
	ModelVersion string
	Enabled      bool
	UpdatedAtMs  int64
}

// LocalCredentialHashRow mirrors edge_local_credential_cache (PBKDF2 hashes only, zero plaintext).
type LocalCredentialHashRow struct {
	CredentialID     string
	SubDeviceKey     string
	CredentialPrefix string
	HashAlgorithm    string
	HashIterations   int
	SaltB64          string
	SecretHashB64    string
	ExpiresAtMs      *int64
	UpdatedAtMs      int64
}

// ThingModelCacheRow mirrors edge_thing_models_cache.
type ThingModelCacheRow struct {
	DeviceTypeID string
	TypeKey      string
	ModelVersion string
	SchemaDigest string
	SchemaJSON   string
	UpdatedAtMs  int64
}

// ShadowDesiredCacheRow mirrors edge_shadow_desired_cache.
type ShadowDesiredCacheRow struct {
	SubDeviceKey   string
	SubDeviceID    string
	DesiredVersion int64
	DesiredJSON    string
	ExpiresAtMs    *int64
	UpdatedAtMs    int64
	LocalConverged bool
}

// ShadowReportedCacheRow mirrors edge_shadow_reported_cache.
type ShadowReportedCacheRow struct {
	SubDeviceKey string
	ReportedJSON string
	UpdatedAtMs  int64
}

// LocalAlarmRow mirrors edge_local_alarms.
type LocalAlarmRow struct {
	EdgeAlarmID    string
	SubDeviceKey   string
	AlarmCode      string
	Severity       string
	ConditionState string
	EdgeRuleID     string
	Message        string
	DetailJSON     string
	TriggeredAtMs  int64
	ClearedAtMs    *int64
	SyncState      string
	UpdatedAtMs    int64
}

// ReplaceTopologyCache atomically replaces edge_topology_cache, edge_local_credential_cache,
// and records the topology snapshot ETag and revision inside one SQLite WAL transaction.
func (s *Store) ReplaceTopologyCache(
	ctx context.Context,
	topologyRevision string,
	etag string,
	subDevices []TopologySubDeviceRow,
	credentials []LocalCredentialHashRow,
) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	nowMs := time.Now().UTC().UnixMilli()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM edge_local_credential_cache`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM edge_topology_cache`); err != nil {
		return err
	}

	subStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO edge_topology_cache(sub_device_key, sub_device_id, device_type_id, model_version, enabled, updated_at_ms)
		VALUES(?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer subStmt.Close()
	for _, sd := range subDevices {
		en := 0
		if sd.Enabled {
			en = 1
		}
		upd := sd.UpdatedAtMs
		if upd == 0 {
			upd = nowMs
		}
		if _, err := subStmt.ExecContext(ctx, sd.SubDeviceKey, sd.SubDeviceID, sd.DeviceTypeID, sd.ModelVersion, en, upd); err != nil {
			return err
		}
	}

	credStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO edge_local_credential_cache(
			credential_id, sub_device_key, credential_prefix, hash_algorithm,
			hash_iterations, salt_b64, secret_hash_b64, expires_at_ms, updated_at_ms)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer credStmt.Close()
	for _, c := range credentials {
		upd := c.UpdatedAtMs
		if upd == 0 {
			upd = nowMs
		}
		var exp any
		if c.ExpiresAtMs != nil {
			exp = *c.ExpiresAtMs
		}
		if _, err := credStmt.ExecContext(ctx,
			c.CredentialID, c.SubDeviceKey, c.CredentialPrefix, c.HashAlgorithm,
			c.HashIterations, c.SaltB64, c.SecretHashB64, exp, upd); err != nil {
			return err
		}
	}

	if topologyRevision != "" {
		if err := setKVTx(ctx, tx, KVKeyTopologyRevision, topologyRevision, nowMs); err != nil {
			return err
		}
	}
	if etag != "" {
		if err := setKVTx(ctx, tx, KVKeyTopologySnapshotETag, etag, nowMs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTopologySubDevices returns all cached managed sub-devices ordered by sub_device_key.
func (s *Store) ListTopologySubDevices(ctx context.Context) ([]TopologySubDeviceRow, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT sub_device_key, sub_device_id, device_type_id, model_version, enabled, updated_at_ms
		  FROM edge_topology_cache
		 ORDER BY sub_device_key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TopologySubDeviceRow
	for rows.Next() {
		var r TopologySubDeviceRow
		var en int
		if err := rows.Scan(&r.SubDeviceKey, &r.SubDeviceID, &r.DeviceTypeID, &r.ModelVersion, &en, &r.UpdatedAtMs); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllLocalCredentials returns all cached PBKDF2 local credential hashes ordered deterministically.
func (s *Store) ListAllLocalCredentials(ctx context.Context) ([]LocalCredentialHashRow, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT credential_id, sub_device_key, credential_prefix, hash_algorithm,
		       hash_iterations, salt_b64, secret_hash_b64, expires_at_ms, updated_at_ms
		  FROM edge_local_credential_cache
		 ORDER BY sub_device_key ASC, credential_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLocalCredentials(rows)
}

// ListLocalCredentialsBySubDevice returns cached PBKDF2 hashes for a single sub_device_key.
func (s *Store) ListLocalCredentialsBySubDevice(ctx context.Context, subDeviceKey string) ([]LocalCredentialHashRow, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT credential_id, sub_device_key, credential_prefix, hash_algorithm,
		       hash_iterations, salt_b64, secret_hash_b64, expires_at_ms, updated_at_ms
		  FROM edge_local_credential_cache
		 WHERE sub_device_key = ?
		 ORDER BY credential_id ASC`, subDeviceKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLocalCredentials(rows)
}

func scanLocalCredentials(rows *sql.Rows) ([]LocalCredentialHashRow, error) {
	var out []LocalCredentialHashRow
	for rows.Next() {
		var r LocalCredentialHashRow
		var exp sql.NullInt64
		if err := rows.Scan(
			&r.CredentialID, &r.SubDeviceKey, &r.CredentialPrefix, &r.HashAlgorithm,
			&r.HashIterations, &r.SaltB64, &r.SecretHashB64, &exp, &r.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		if exp.Valid {
			v := exp.Int64
			r.ExpiresAtMs = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceThingModelsCache atomically replaces edge_thing_models_cache and records the snapshot ETag.
func (s *Store) ReplaceThingModelsCache(ctx context.Context, etag string, models []ThingModelCacheRow) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	nowMs := time.Now().UTC().UnixMilli()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM edge_thing_models_cache`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO edge_thing_models_cache(device_type_id, type_key, model_version, schema_digest, schema_json, updated_at_ms)
		VALUES(?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, m := range models {
		upd := m.UpdatedAtMs
		if upd == 0 {
			upd = nowMs
		}
		if _, err := stmt.ExecContext(ctx, m.DeviceTypeID, m.TypeKey, m.ModelVersion, m.SchemaDigest, m.SchemaJSON, upd); err != nil {
			return err
		}
	}
	if etag != "" {
		if err := setKVTx(ctx, tx, KVKeyThingModelsSnapshotETag, etag, nowMs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListThingModelsCache returns all cached immutable thing model schemas.
func (s *Store) ListThingModelsCache(ctx context.Context) ([]ThingModelCacheRow, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT device_type_id, type_key, model_version, schema_digest, schema_json, updated_at_ms
		  FROM edge_thing_models_cache
		 ORDER BY device_type_id ASC, model_version ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ThingModelCacheRow
	for rows.Next() {
		var r ThingModelCacheRow
		if err := rows.Scan(&r.DeviceTypeID, &r.TypeKey, &r.ModelVersion, &r.SchemaDigest, &r.SchemaJSON, &r.UpdatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceShadowDesiredCache atomically replaces edge_shadow_desired_cache while preserving
// local_converged=1 when the same (sub_device_key, desired_version) already converged locally.
func (s *Store) ReplaceShadowDesiredCache(ctx context.Context, etag string, items []ShadowDesiredCacheRow) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	nowMs := time.Now().UTC().UnixMilli()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Preserve locally converged desired versions to avoid re-dispatching before cloud converges.
	prevConverged := make(map[string]int64)
	prevRows, err := tx.QueryContext(ctx, `SELECT sub_device_key, desired_version FROM edge_shadow_desired_cache WHERE local_converged = 1`)
	if err == nil {
		for prevRows.Next() {
			var k string
			var ver int64
			if prevRows.Scan(&k, &ver) == nil {
				prevConverged[k] = ver
			}
		}
		_ = prevRows.Close()
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM edge_shadow_desired_cache`); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO edge_shadow_desired_cache(
			sub_device_key, sub_device_id, desired_version, desired_json, expires_at_ms, updated_at_ms, local_converged)
		VALUES(?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, it := range items {
		conv := 0
		if it.LocalConverged || prevConverged[it.SubDeviceKey] == it.DesiredVersion {
			conv = 1
		}
		upd := it.UpdatedAtMs
		if upd == 0 {
			upd = nowMs
		}
		var exp any
		if it.ExpiresAtMs != nil {
			exp = *it.ExpiresAtMs
		}
		if _, err := stmt.ExecContext(ctx,
			it.SubDeviceKey, it.SubDeviceID, it.DesiredVersion, it.DesiredJSON, exp, upd, conv); err != nil {
			return err
		}
	}
	if etag != "" {
		if err := setKVTx(ctx, tx, KVKeyShadowsSnapshotETag, etag, nowMs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetShadowDesiredCache retrieves the cached desired shadow for one sub-device (nil if absent).
func (s *Store) GetShadowDesiredCache(ctx context.Context, subDeviceKey string) (*ShadowDesiredCacheRow, error) {
	var r ShadowDesiredCacheRow
	var exp sql.NullInt64
	var conv int
	err := s.reader.QueryRowContext(ctx, `
		SELECT sub_device_key, sub_device_id, desired_version, desired_json, expires_at_ms, updated_at_ms, local_converged
		  FROM edge_shadow_desired_cache
		 WHERE sub_device_key = ?`, subDeviceKey).Scan(
		&r.SubDeviceKey, &r.SubDeviceID, &r.DesiredVersion, &r.DesiredJSON, &exp, &r.UpdatedAtMs, &conv,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		v := exp.Int64
		r.ExpiresAtMs = &v
	}
	r.LocalConverged = conv != 0
	return &r, nil
}

// ListShadowDesiredCache returns all cached desired shadows ordered by sub_device_key.
func (s *Store) ListShadowDesiredCache(ctx context.Context) ([]ShadowDesiredCacheRow, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT sub_device_key, sub_device_id, desired_version, desired_json, expires_at_ms, updated_at_ms, local_converged
		  FROM edge_shadow_desired_cache
		 ORDER BY sub_device_key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShadowDesiredCacheRow
	for rows.Next() {
		var r ShadowDesiredCacheRow
		var exp sql.NullInt64
		var conv int
		if err := rows.Scan(&r.SubDeviceKey, &r.SubDeviceID, &r.DesiredVersion, &r.DesiredJSON, &exp, &r.UpdatedAtMs, &conv); err != nil {
			return nil, err
		}
		if exp.Valid {
			v := exp.Int64
			r.ExpiresAtMs = &v
		}
		r.LocalConverged = conv != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// MarkShadowDesiredConverged marks the cached desired version for subDeviceKey as locally converged.
func (s *Store) MarkShadowDesiredConverged(ctx context.Context, subDeviceKey string, desiredVersion int64) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.writer.ExecContext(ctx, `
		UPDATE edge_shadow_desired_cache
		   SET local_converged = 1
		 WHERE sub_device_key = ? AND desired_version = ?`, subDeviceKey, desiredVersion)
	return err
}

// UpsertShadowReportedCache stores the latest reported property JSON object for a sub-device.
func (s *Store) UpsertShadowReportedCache(ctx context.Context, subDeviceKey, reportedJSON string, updatedAtMs int64) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	if updatedAtMs == 0 {
		updatedAtMs = time.Now().UTC().UnixMilli()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO edge_shadow_reported_cache(sub_device_key, reported_json, updated_at_ms)
		VALUES(?, ?, ?)
		ON CONFLICT(sub_device_key) DO UPDATE SET
			reported_json = excluded.reported_json,
			updated_at_ms = excluded.updated_at_ms`, subDeviceKey, reportedJSON, updatedAtMs)
	return err
}

// GetShadowReportedCache retrieves the latest reported property JSON snapshot for a sub-device.
func (s *Store) GetShadowReportedCache(ctx context.Context, subDeviceKey string) (*ShadowReportedCacheRow, error) {
	var r ShadowReportedCacheRow
	err := s.reader.QueryRowContext(ctx, `
		SELECT sub_device_key, reported_json, updated_at_ms
		  FROM edge_shadow_reported_cache
		 WHERE sub_device_key = ?`, subDeviceKey).Scan(&r.SubDeviceKey, &r.ReportedJSON, &r.UpdatedAtMs)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// UpsertLocalAlarm persists or updates a stateful edge local alarm in edge_local_alarms.
func (s *Store) UpsertLocalAlarm(ctx context.Context, row LocalAlarmRow) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	if row.DetailJSON == "" {
		row.DetailJSON = "{}"
	}
	if row.SyncState == "" {
		row.SyncState = AlarmSyncPending
	}
	var cleared any
	if row.ClearedAtMs != nil {
		cleared = *row.ClearedAtMs
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO edge_local_alarms(
			edge_alarm_id, sub_device_key, alarm_code, severity, condition_state,
			edge_rule_id, message, detail_json, triggered_at_ms, cleared_at_ms, sync_state, updated_at_ms)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(edge_alarm_id) DO UPDATE SET
			severity        = excluded.severity,
			condition_state = excluded.condition_state,
			message         = excluded.message,
			detail_json     = excluded.detail_json,
			cleared_at_ms   = excluded.cleared_at_ms,
			sync_state      = excluded.sync_state,
			updated_at_ms   = excluded.updated_at_ms`,
		row.EdgeAlarmID, row.SubDeviceKey, row.AlarmCode, row.Severity, row.ConditionState,
		row.EdgeRuleID, row.Message, row.DetailJSON, row.TriggeredAtMs, cleared, row.SyncState, row.UpdatedAtMs)
	return err
}

// ListActiveLocalAlarms returns all currently ACTIVE stateful local alarms (for cold-start hydration).
func (s *Store) ListActiveLocalAlarms(ctx context.Context) ([]LocalAlarmRow, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT edge_alarm_id, sub_device_key, alarm_code, severity, condition_state,
		       edge_rule_id, message, detail_json, triggered_at_ms, cleared_at_ms, sync_state, updated_at_ms
		  FROM edge_local_alarms
		 WHERE condition_state = 'ACTIVE'
		 ORDER BY triggered_at_ms ASC, edge_alarm_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLocalAlarms(rows)
}

// ListUnsyncedLocalAlarms returns up to limit local alarms waiting to be published on up/edge/alarms.
func (s *Store) ListUnsyncedLocalAlarms(ctx context.Context, limit int) ([]LocalAlarmRow, error) {
	if limit <= 0 || limit > 32 {
		limit = 32
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT edge_alarm_id, sub_device_key, alarm_code, severity, condition_state,
		       edge_rule_id, message, detail_json, triggered_at_ms, cleared_at_ms, sync_state, updated_at_ms
		  FROM edge_local_alarms
		 WHERE sync_state = 'PENDING'
		 ORDER BY updated_at_ms ASC, edge_alarm_id ASC
		 LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLocalAlarms(rows)
}

// MarkLocalAlarmsSynced marks the given edge_alarm_ids as SYNCED if their updated_at_ms has not advanced.
func (s *Store) MarkLocalAlarmsSynced(ctx context.Context, synced map[string]int64) error {
	if s.readOnly {
		return fmt.Errorf("store is read-only")
	}
	if len(synced) == 0 {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
		UPDATE edge_local_alarms
		   SET sync_state = 'SYNCED'
		 WHERE edge_alarm_id = ? AND updated_at_ms <= ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for id, upd := range synced {
		if _, err := stmt.ExecContext(ctx, id, upd); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CountActiveLocalAlarms returns the current count of ACTIVE rows in edge_local_alarms.
func (s *Store) CountActiveLocalAlarms(ctx context.Context) (int, error) {
	var count int
	if err := s.reader.QueryRowContext(ctx, `SELECT count(*) FROM edge_local_alarms WHERE condition_state = 'ACTIVE'`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func scanLocalAlarms(rows *sql.Rows) ([]LocalAlarmRow, error) {
	var out []LocalAlarmRow
	for rows.Next() {
		var r LocalAlarmRow
		var cleared sql.NullInt64
		if err := rows.Scan(
			&r.EdgeAlarmID, &r.SubDeviceKey, &r.AlarmCode, &r.Severity, &r.ConditionState,
			&r.EdgeRuleID, &r.Message, &r.DetailJSON, &r.TriggeredAtMs, &cleared, &r.SyncState, &r.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		if cleared.Valid {
			v := cleared.Int64
			r.ClearedAtMs = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func setKVTx(ctx context.Context, tx *sql.Tx, key, val string, nowMs int64) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO edge_kv_state(k, v, updated_at_ms) VALUES(?, ?, ?)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at_ms = excluded.updated_at_ms`,
		key, val, nowMs)
	return err
}

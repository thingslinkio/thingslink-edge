package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestL2CSchemaTablesPersistenceAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "edge-l2c.db")

	st, err := Open(ctx, Options{Path: dbPath})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	nowMs := time.Now().UTC().UnixMilli()
	expMs := nowMs + 3600_000

	// 1. Topology + local credentials cache
	if err := st.ReplaceTopologyCache(ctx, "topo-rev-1", `"sha256:t1"`,
		[]TopologySubDeviceRow{{
			SubDeviceKey: "esp32-01", SubDeviceID: "sd-1", DeviceTypeID: "dt-1", ModelVersion: "1.0.0", Enabled: true, UpdatedAtMs: nowMs,
		}},
		[]LocalCredentialHashRow{{
			CredentialID: "cred-1", SubDeviceKey: "esp32-01", CredentialPrefix: "tlelc1.Ab12",
			HashAlgorithm: "PBKDF2_HMAC_SHA256", HashIterations: 100000,
			SaltB64: "c2FsdA==", SecretHashB64: "aGFzaA==", ExpiresAtMs: &expMs, UpdatedAtMs: nowMs,
		}},
	); err != nil {
		t.Fatalf("ReplaceTopologyCache: %v", err)
	}

	// 2. Thing models cache
	if err := st.ReplaceThingModelsCache(ctx, `"sha256:m1"`, []ThingModelCacheRow{{
		DeviceTypeID: "dt-1", TypeKey: "sensor", ModelVersion: "1.0.0", SchemaDigest: "sha256:abc", SchemaJSON: `{"properties":[]}`, UpdatedAtMs: nowMs,
	}}); err != nil {
		t.Fatalf("ReplaceThingModelsCache: %v", err)
	}

	// 3. Shadow desired + reported caches
	if err := st.ReplaceShadowDesiredCache(ctx, `"sha256:s1"`, []ShadowDesiredCacheRow{{
		SubDeviceKey: "esp32-01", SubDeviceID: "sd-1", DesiredVersion: 2, DesiredJSON: `{"target":25}`, ExpiresAtMs: &expMs, UpdatedAtMs: nowMs,
	}}); err != nil {
		t.Fatalf("ReplaceShadowDesiredCache: %v", err)
	}
	if err := st.UpsertShadowReportedCache(ctx, "esp32-01", `{"target":21}`, nowMs); err != nil {
		t.Fatalf("UpsertShadowReportedCache: %v", err)
	}

	// 4. Local alarms table
	if err := st.UpsertLocalAlarm(ctx, LocalAlarmRow{
		EdgeAlarmID: "ea-1", SubDeviceKey: "esp32-01", AlarmCode: "HIGH_TEMP", Severity: "CRITICAL",
		ConditionState: "ACTIVE", EdgeRuleID: "rule-1", Message: "temp high", DetailJSON: `{"temp":90}`,
		TriggeredAtMs: nowMs, SyncState: AlarmSyncPending, UpdatedAtMs: nowMs,
	}); err != nil {
		t.Fatalf("UpsertLocalAlarm: %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen and verify every L2-C table & ETag survived cold restart!
	st2, err := Open(ctx, Options{Path: dbPath})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()

	if err := st2.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}
	subs, err := st2.ListTopologySubDevices(ctx)
	if err != nil || len(subs) != 1 || subs[0].SubDeviceKey != "esp32-01" {
		t.Fatalf("ListTopologySubDevices: %+v err=%v", subs, err)
	}
	creds, err := st2.ListLocalCredentialsBySubDevice(ctx, "esp32-01")
	if err != nil || len(creds) != 1 || creds[0].CredentialID != "cred-1" {
		t.Fatalf("ListLocalCredentialsBySubDevice: %+v err=%v", creds, err)
	}
	models, err := st2.ListThingModelsCache(ctx)
	if err != nil || len(models) != 1 || models[0].DeviceTypeID != "dt-1" {
		t.Fatalf("ListThingModelsCache: %+v err=%v", models, err)
	}
	des, err := st2.GetShadowDesiredCache(ctx, "esp32-01")
	if err != nil || des == nil || des.DesiredVersion != 2 || des.LocalConverged {
		t.Fatalf("GetShadowDesiredCache: %+v err=%v", des, err)
	}
	rep, err := st2.GetShadowReportedCache(ctx, "esp32-01")
	if err != nil || rep == nil || rep.ReportedJSON != `{"target":21}` {
		t.Fatalf("GetShadowReportedCache: %+v err=%v", rep, err)
	}
	activeCount, err := st2.CountActiveLocalAlarms(ctx)
	if err != nil || activeCount != 1 {
		t.Fatalf("CountActiveLocalAlarms: %d err=%v", activeCount, err)
	}
	unsynced, err := st2.ListUnsyncedLocalAlarms(ctx, 32)
	if err != nil || len(unsynced) != 1 || unsynced[0].EdgeAlarmID != "ea-1" {
		t.Fatalf("ListUnsyncedLocalAlarms: %+v err=%v", unsynced, err)
	}
	if err := st2.MarkLocalAlarmsSynced(ctx, map[string]int64{"ea-1": nowMs}); err != nil {
		t.Fatalf("MarkLocalAlarmsSynced: %v", err)
	}
	unsynced2, _ := st2.ListUnsyncedLocalAlarms(ctx, 32)
	if len(unsynced2) != 0 {
		t.Fatalf("expected 0 unsynced after MarkLocalAlarmsSynced, got %d", len(unsynced2))
	}
}

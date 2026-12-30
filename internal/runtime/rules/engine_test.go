package rules

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func strPtr(s string) *string { return &s }
func intPtr(v int) *int       { return &v }

type mockWriteDriver struct {
	mu       sync.Mutex
	writes   []api.WriteRequest
	failNext bool
}

func (m *mockWriteDriver) Read(_ context.Context, _ api.ReadRequest) (api.ReadResult, error) {
	return api.ReadResult{}, nil
}

func (m *mockWriteDriver) Write(_ context.Context, req api.WriteRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext {
		m.failNext = false
		return &api.ModbusError{Code: api.ErrCodeTimeout, Message: "relay timeout"}
	}
	m.writes = append(m.writes, req)
	return nil
}

func (m *mockWriteDriver) Close() error { return nil }

func (m *mockWriteDriver) Writes() []api.WriteRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]api.WriteRequest(nil), m.writes...)
}

func TestRuleEngineDurationDebounceCooldownAndOfflineAudit(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "rules.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	drv := &mockWriteDriver{}
	metrics := observability.NewMetrics()
	eng := New(st, drv, envelope.NewClockGuard(nowFn), Options{
		OnlineFn: func() bool { return false }, // OFFLINE
		NowFn:    nowFn,
		Metrics:  metrics,
	})

	rule := canonical.LocalRule{
		RuleID:            "01920000-0000-7000-8000-000000000101",
		DefinitionVersion: 2,
		Name:              "高温紧急排风",
		Enabled:           true,
		ConditionLogic:    "ALL",
		Conditions: []canonical.LocalRuleCondition{
			{SourceSubDeviceKey: "sensor-01", PropertyKey: "temperature", Operator: "GT", ValueType: "NUMBER", Threshold: "38.50"},
		},
		DurationSeconds: 10,
		CooldownSeconds: 60,
		Actions: []canonical.LocalRuleAction{
			{
				ActionType:         "MODBUS_RTU_WRITE",
				TargetSubDeviceKey: strPtr("relay-01"),
				SlaveAddress:       intPtr(2),
				FunctionCode:       strPtr("05"),
				RegisterAddress:    intPtr(0),
				Quantity:           intPtr(1),
				RegisterValue:      intPtr(65280),
			},
			{
				ActionType:      "EMIT_LOCAL_ALARM",
				Severity:        strPtr("CRITICAL"),
				AlarmCode:       strPtr("LOCAL_OVER_TEMP"),
				MessageTemplate: strPtr("温度={{temperature}}超限"),
			},
		},
	}
	if err := eng.ApplyRules([]canonical.LocalRule{rule}); err != nil {
		t.Fatalf("ApplyRules: %v", err)
	}

	// t=0s: 39.0 > 38.5 starts duration timer (does NOT trigger yet).
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{
		"temperature": json.RawMessage(`39.0`),
		"unrelated":   json.RawMessage(`123`),
	})
	if len(drv.Writes()) != 0 {
		t.Fatal("rule triggered before durationSeconds elapsed")
	}

	// t=6s: condition drops to 38.5 (NOT > 38.5) -> duration timer MUST reset!
	advance(6 * time.Second)
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"temperature": json.RawMessage(`38.5`)})
	if len(drv.Writes()) != 0 {
		t.Fatal("rule triggered when equal to threshold with GT")
	}

	// t=7s: 40.1 > 38.5 restarts duration timer.
	advance(1 * time.Second)
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"temperature": json.RawMessage(`40.1`)})

	// t=16s (9s elapsed < 10s): still MUST NOT trigger!
	advance(9 * time.Second)
	eng.EvaluateAll(ctx)
	if len(drv.Writes()) != 0 {
		t.Fatal("rule triggered at 9s < 10s durationSeconds")
	}

	// t=17s (10s elapsed == durationSeconds): MUST trigger!
	advance(1 * time.Second)
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{
		"temperature": json.RawMessage(`41.2`),
		"unrelated":   json.RawMessage(`999`),
	})
	writes := drv.Writes()
	if len(writes) != 1 || writes[0].SlaveAddress != 2 || writes[0].FunctionCode != "05" || writes[0].RegisterValue != 0xFF00 {
		t.Fatalf("unexpected modbus write after durationSeconds: %+v", writes)
	}

	// Verify P0 queue_control_uplink contains valid RuleExecutionsBatchPayload with OFFLINE & bounded matchedSnapshot!
	ctrlMsgs, err := st.ClaimReadyControl(ctx, 10, nowFn().UnixMilli())
	if err != nil || len(ctrlMsgs) != 1 {
		t.Fatalf("expected 1 P0 rule execution audit message, got %d err=%v", len(ctrlMsgs), err)
	}
	if ctrlMsgs[0].TopicSuffix != envelope.TopicUpEdgeRuleExecutions {
		t.Fatalf("unexpected topic suffix: %s", ctrlMsgs[0].TopicSuffix)
	}
	var batch envelope.RuleExecutionsBatchPayload
	if err := json.Unmarshal(ctrlMsgs[0].PayloadBytes, &batch); err != nil {
		t.Fatalf("unmarshal audit batch: %v", err)
	}
	if err := batch.Validate(); err != nil {
		t.Fatalf("audit batch invalid: %v", err)
	}
	ex := batch.Executions[0]
	if ex.NetworkState != envelope.NetworkStateOffline || ex.RuleID != rule.RuleID || ex.RuleDefinitionVersion != 2 {
		t.Fatalf("unexpected execution record metadata: %+v", ex)
	}
	if strings.Contains(string(ex.MatchedSnapshot), "unrelated") || !strings.Contains(string(ex.MatchedSnapshot), `"temperature":41.2`) {
		t.Fatalf("matchedSnapshot not bounded to condition keys: %s", string(ex.MatchedSnapshot))
	}
	if len(ex.ActionResults) != 2 || ex.ActionResults[0].Status != envelope.ActionStatusSuccess || ex.ActionResults[1].Status != envelope.ActionStatusSuccess {
		t.Fatalf("unexpected action results: %+v", ex.ActionResults)
	}
	if ex.ActionResults[1].Message == nil || !strings.Contains(*ex.ActionResults[1].Message, "LOCAL_OVER_TEMP") || !strings.Contains(*ex.ActionResults[1].Message, "41.2") {
		t.Fatalf("unexpected rendered alarm message: %+v", ex.ActionResults[1].Message)
	}

	// t=47s (30s into 60s cooldown): MUST remain suppressed!
	advance(30 * time.Second)
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"temperature": json.RawMessage(`45.0`)})
	if len(drv.Writes()) != 1 {
		t.Fatalf("cooldown suppression violated at +30s: writes=%d", len(drv.Writes()))
	}

	// Hot-reload unchanged rule (same DefinitionVersion=2) MUST retain cooldown state!
	if err := eng.ApplyRules([]canonical.LocalRule{rule}); err != nil {
		t.Fatalf("reapply unchanged rule: %v", err)
	}
	advance(10 * time.Second) // still +40s < 60s cooldown
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"temperature": json.RawMessage(`46.0`)})
	if len(drv.Writes()) != 1 {
		t.Fatalf("reapply of unchanged rule lost cooldown state: writes=%d", len(drv.Writes()))
	}

	// t=77s (+60s cooldown expired and continuous duration >= 10s): triggers second time!
	advance(20 * time.Second)
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"temperature": json.RawMessage(`47.0`)})
	if len(drv.Writes()) != 2 {
		t.Fatalf("expected second trigger after cooldown expired, got writes=%d", len(drv.Writes()))
	}
}

func TestRuleEngineTypesPartialFailureColdStartShadowAndHotReloadReset(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "rules2.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	// Pre-populate SQLite local_device_shadow for cold-start hydration!
	_ = st.UpsertReportedShadow(ctx, "door-01", "opened", "true", 1000)
	_ = st.UpsertReportedShadow(ctx, "mode-01", "mode", `"AUTO"`, 1000)

	drv := &mockWriteDriver{failNext: true} // First Modbus write fails -> second action MUST STILL RUN!
	var executions []envelope.RuleExecutionRecord
	eng := New(st, drv, envelope.NewClockGuard(time.Now), Options{
		OnlineFn: func() bool { return true },
		OnExecution: func(rec envelope.RuleExecutionRecord) {
			executions = append(executions, rec)
		},
	})

	rule := canonical.LocalRule{
		RuleID:            "01920000-0000-7000-8000-000000000202",
		DefinitionVersion: 1,
		Name:              "复合条件部分失败继续",
		Enabled:           true,
		ConditionLogic:    "ALL",
		Conditions: []canonical.LocalRuleCondition{
			{SourceSubDeviceKey: "door-01", PropertyKey: "opened", Operator: "EQ", ValueType: "BOOLEAN", Threshold: "true"},
			{SourceSubDeviceKey: "mode-01", PropertyKey: "mode", Operator: "EQ", ValueType: "STRING", Threshold: "AUTO"},
			{SourceSubDeviceKey: "sensor-01", PropertyKey: "pressure", Operator: "LTE", ValueType: "NUMBER", Threshold: "0.3"},
		},
		DurationSeconds: 0,
		CooldownSeconds: 0,
		Actions: []canonical.LocalRuleAction{
			{
				ActionType:         "MODBUS_RTU_WRITE",
				TargetSubDeviceKey: strPtr("relay-01"),
				SlaveAddress:       intPtr(1),
				FunctionCode:       strPtr("06"),
				RegisterAddress:    intPtr(10),
				Quantity:           intPtr(1),
				RegisterValue:      intPtr(55),
			},
			{
				ActionType:      "EMIT_LOCAL_ALARM",
				Severity:        strPtr("WARN"),
				AlarmCode:       strPtr("PRESSURE_LOW"),
				MessageTemplate: strPtr("低压告警"),
			},
		},
	}
	if err := eng.ApplyRules([]canonical.LocalRule{rule}); err != nil {
		t.Fatalf("ApplyRules: %v", err)
	}

	// Type mismatch ("0.2" string for NUMBER) MUST evaluate false without panic.
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"pressure": json.RawMessage(`"0.2"`)})
	if len(executions) != 0 {
		t.Fatal("string value should not match NUMBER condition")
	}

	// Exact decimal 0.300 == 0.3 -> triggers ALL using cold-start hydrated door-01 & mode-01!
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"pressure": json.RawMessage(`0.300`)})
	if len(executions) != 1 {
		t.Fatalf("expected 1 execution using hydrated shadow + exact decimal, got %d", len(executions))
	}
	ex := executions[0]
	if ex.NetworkState != envelope.NetworkStateOnline {
		t.Fatalf("expected ONLINE state, got %s", ex.NetworkState)
	}
	// First action FAILED with MODBUS_TIMEOUT, second action SUCCEEDED!
	if len(ex.ActionResults) != 2 ||
		ex.ActionResults[0].Status != envelope.ActionStatusFailed ||
		ex.ActionResults[0].ErrorCode == nil || *ex.ActionResults[0].ErrorCode != api.ErrCodeTimeout ||
		ex.ActionResults[1].Status != envelope.ActionStatusSuccess {
		t.Fatalf("expected action[0]=FAILED(MODBUS_TIMEOUT) and action[1]=SUCCESS, got %+v", ex.ActionResults)
	}

	// Disabled rule MUST NOT trigger.
	ruleDisabled := rule
	ruleDisabled.DefinitionVersion = 2
	ruleDisabled.Enabled = false
	if err := eng.ApplyRules([]canonical.LocalRule{ruleDisabled}); err != nil {
		t.Fatalf("ApplyRules disabled: %v", err)
	}
	eng.OnDeviceSnapshot(ctx, "sensor-01", map[string]json.RawMessage{"pressure": json.RawMessage(`0.1`)})
	if len(executions) != 1 {
		t.Fatal("disabled rule must not trigger")
	}

	// DefinitionVersion change MUST reset an in-progress durationSeconds timer, and FC 0F/10 actions work.
	var clockMu sync.Mutex
	simNow := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	simNowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return simNow
	}
	simAdvance := func(d time.Duration) {
		clockMu.Lock()
		simNow = simNow.Add(d)
		clockMu.Unlock()
	}

	drv2 := &mockWriteDriver{}
	eng2 := New(st, drv2, envelope.NewClockGuard(simNowFn), Options{NowFn: simNowFn})
	rV1 := canonical.LocalRule{
		RuleID:            "01920000-0000-7000-8000-000000000203",
		DefinitionVersion: 1,
		Name:              "multi-write-reset",
		Enabled:           true,
		ConditionLogic:    "ANY",
		Conditions: []canonical.LocalRuleCondition{
			{SourceSubDeviceKey: "missing-dev", PropertyKey: "x", Operator: "GT", ValueType: "NUMBER", Threshold: "1"},
			{SourceSubDeviceKey: "s-any", PropertyKey: "temp", Operator: "GTE", ValueType: "NUMBER", Threshold: "50"},
		},
		DurationSeconds: 10,
		CooldownSeconds: 0,
		Actions: []canonical.LocalRuleAction{
			{
				ActionType:         "MODBUS_RTU_WRITE",
				TargetSubDeviceKey: strPtr("relay-multi"),
				SlaveAddress:       intPtr(3),
				FunctionCode:       strPtr("0F"),
				RegisterAddress:    intPtr(0),
				Quantity:           intPtr(2),
				CoilValues:         []int{1, 0},
			},
			{
				ActionType:         "MODBUS_RTU_WRITE",
				TargetSubDeviceKey: strPtr("plc-multi"),
				SlaveAddress:       intPtr(4),
				FunctionCode:       strPtr("10"),
				RegisterAddress:    intPtr(10),
				Quantity:           intPtr(2),
				RegisterValues:     []int{100, 200},
			},
		},
	}
	if err := eng2.ApplyRules([]canonical.LocalRule{rV1}); err != nil {
		t.Fatalf("ApplyRules rV1: %v", err)
	}
	eng2.OnDeviceSnapshot(ctx, "s-any", map[string]json.RawMessage{"temp": json.RawMessage(`55`)})
	simAdvance(7 * time.Second) // 7s of 10s elapsed

	// Hot-reload DefinitionVersion=2 -> MUST reset duration timer to 0!
	rV2 := rV1
	rV2.DefinitionVersion = 2
	if err := eng2.ApplyRules([]canonical.LocalRule{rV2}); err != nil {
		t.Fatalf("ApplyRules rV2: %v", err)
	}
	simAdvance(5 * time.Second) // Only 5s since v2; would be 12s if timer wasn't reset!
	eng2.EvaluateAll(ctx)
	if len(drv2.Writes()) != 0 {
		t.Fatalf("DefinitionVersion bump did not reset durationSeconds timer: writes=%d", len(drv2.Writes()))
	}
	// Advance another 10s -> now triggers both FC 0F and FC 10 actions!
	simAdvance(10 * time.Second)
	eng2.EvaluateAll(ctx)
	gotWrites := drv2.Writes()
	if len(gotWrites) != 2 || gotWrites[0].FunctionCode != "0F" || gotWrites[1].FunctionCode != "10" {
		t.Fatalf("expected FC 0F and FC 10 writes after v2 duration, got %+v", gotWrites)
	}
}

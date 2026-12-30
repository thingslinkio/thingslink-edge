package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	defaultRecheckInterval = 200 * time.Millisecond
	maxAuditErrorCodeRunes = 64
	maxAuditMessageRunes   = 256
)

// Options configures the deterministic declarative local rule engine.
type Options struct {
	OnlineFn        func() bool
	NowFn           func() time.Time // Injectable monotonic/wall clock for durationSeconds & cooldownSeconds tests.
	RecheckInterval time.Duration
	Metrics         *observability.Metrics
	Logger          *slog.Logger
	OnExecution     func(rec envelope.RuleExecutionRecord)
	OnTriggerBypass func(ctx context.Context, subDeviceKey string, matchedProps map[string]json.RawMessage)
	OnAlarmRaised   func(ctx context.Context, ruleID, subDeviceKey, alarmCode, severity, message string, detail map[string]any, now time.Time)
	OnAlarmCleared  func(ctx context.Context, ruleID, subDeviceKey, alarmCode string, now time.Time)
}

type ruleState struct {
	definitionVersion int64
	satisfiedSince    time.Time
	lastTriggeredAt   time.Time
	alarmActive       bool
}

type pendingClear struct {
	ruleID       string
	subDeviceKey string
	alarmCode    string
	clearedAt    time.Time
}

type pendingTrigger struct {
	rule            canonical.LocalRule
	matchedSnapshot json.RawMessage
}

// Engine executes ADR 0827 deterministic declarative local rules (EDGE_LOCAL_RULES)
// in pure Go without any script interpreter, supporting durationSeconds debounce,
// cooldownSeconds suppression, closed-set Modbus write / local alarm actions, and
// P0 offline audit persistence to queue_control_uplink.
type Engine struct {
	store           *sqlite.Store
	driver          api.ModbusClient
	clock           *envelope.ClockGuard
	onlineFn        func() bool
	nowFn           func() time.Time
	recheckInterval time.Duration
	metrics         *observability.Metrics
	logger          *slog.Logger
	onExecution     func(rec envelope.RuleExecutionRecord)
	onTriggerBypass func(ctx context.Context, subDeviceKey string, matchedProps map[string]json.RawMessage)
	onAlarmRaised   func(ctx context.Context, ruleID, subDeviceKey, alarmCode, severity, message string, detail map[string]any, now time.Time)
	onAlarmCleared  func(ctx context.Context, ruleID, subDeviceKey, alarmCode string, now time.Time)

	mu          sync.Mutex
	rules       map[string]canonical.LocalRule
	ruleOrder   []string
	states      map[string]*ruleState
	latestProps map[string]map[string]json.RawMessage
	hydrated    map[string]bool

	runMu     sync.Mutex
	running   bool
	runCancel context.CancelFunc
	wg        sync.WaitGroup
}

// New constructs a deterministic declarative local rule Engine.
func New(store *sqlite.Store, driver api.ModbusClient, clock *envelope.ClockGuard, opts Options) *Engine {
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	recheck := opts.RecheckInterval
	if recheck <= 0 {
		recheck = defaultRecheckInterval
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		store:           store,
		driver:          driver,
		clock:           clock,
		onlineFn:        opts.OnlineFn,
		nowFn:           nowFn,
		recheckInterval: recheck,
		metrics:         opts.Metrics,
		logger:          logger,
		onExecution:     opts.OnExecution,
		onTriggerBypass: opts.OnTriggerBypass,
		onAlarmRaised:   opts.OnAlarmRaised,
		onAlarmCleared:  opts.OnAlarmCleared,
		rules:           make(map[string]canonical.LocalRule),
		states:          make(map[string]*ruleState),
		latestProps:     make(map[string]map[string]json.RawMessage),
		hydrated:        make(map[string]bool),
	}
}

// Start launches the background periodic recheck loop for rules with durationSeconds > 0.
func (e *Engine) Start(ctx context.Context) {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	if e.running {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.runCancel = cancel
	e.running = true
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(e.recheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				e.EvaluateAll(runCtx)
			}
		}
	}()
}

// Stop stops the background recheck loop and waits for any in-flight rule action executions to exit.
func (e *Engine) Stop(ctx context.Context) {
	e.runMu.Lock()
	cancel := e.runCancel
	e.runCancel = nil
	e.running = false
	e.runMu.Unlock()

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// RuleCount returns the number of currently loaded local rules.
func (e *Engine) RuleCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.rules)
}

// ApplySnapshot parses an EDGE_LOCAL_RULES SQLite snapshot and atomically hot-reloads rules.
// Passing nil clears all active local rules.
func (e *Engine) ApplySnapshot(snap *sqlite.ConfigSnapshot) error {
	if snap == nil || len(snap.PayloadJSON) == 0 {
		return e.ApplyRules(nil)
	}
	var body struct {
		Rules []canonical.LocalRule `json:"rules"`
	}
	if err := json.Unmarshal(snap.PayloadJSON, &body); err != nil {
		return fmt.Errorf("parse local rules snapshot: %w", err)
	}
	return e.ApplyRules(body.Rules)
}

// ApplyRules validates and atomically replaces the active rule set:
//   - Removed or modified rules (DefinitionVersion changed) reset their duration/cooldown state.
//   - Unchanged rules (same RuleID & DefinitionVersion) retain their cooldown state.
//   - Referenced sub-devices are cold-start hydrated from SQLite local_device_shadow.
func (e *Engine) ApplyRules(rawRules []canonical.LocalRule) error {
	if len(rawRules) > canonical.MaxEdgeLocalRules {
		return fmt.Errorf("RULE_LIMIT_EXCEEDED: max %d rules, got %d", canonical.MaxEdgeLocalRules, len(rawRules))
	}
	nextRules := make(map[string]canonical.LocalRule, len(rawRules))
	nextOrder := make([]string, 0, len(rawRules))
	referencedDevices := make(map[string]struct{})

	for i, r := range rawRules {
		valid, err := r.ValidateAndNormalize()
		if err != nil {
			return fmt.Errorf("rule[%d]: %w", i, err)
		}
		if _, dup := nextRules[valid.RuleID]; dup {
			return fmt.Errorf("duplicate ruleId %q", valid.RuleID)
		}
		nextRules[valid.RuleID] = valid
		nextOrder = append(nextOrder, valid.RuleID)
		for _, c := range valid.Conditions {
			referencedDevices[c.SourceSubDeviceKey] = struct{}{}
		}
	}
	sort.Strings(nextOrder)

	// Cold-start hydrate latest shadow values from SQLite outside engine mutex.
	shadowCache := make(map[string][]sqlite.ShadowProperty, len(referencedDevices))
	if e.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		for devKey := range referencedDevices {
			if props, err := e.store.GetDeviceShadow(ctx, devKey); err == nil && len(props) > 0 {
				shadowCache[devKey] = props
			}
		}
		cancel()
	}

	e.mu.Lock()
	nextStates := make(map[string]*ruleState, len(nextRules))
	for id, rule := range nextRules {
		if old, ok := e.states[id]; ok && old.definitionVersion == rule.DefinitionVersion {
			cp := *old
			if !rule.Enabled {
				cp.satisfiedSince = time.Time{}
				cp.alarmActive = false
			}
			nextStates[id] = &cp
		} else {
			nextStates[id] = &ruleState{definitionVersion: rule.DefinitionVersion}
		}
	}
	e.rules = nextRules
	e.ruleOrder = nextOrder
	e.states = nextStates

	for devKey, props := range shadowCache {
		e.mergeShadowLocked(devKey, props)
	}
	e.mu.Unlock()

	e.logger.Info("local rule engine config applied", "ruleCount", len(nextRules))
	return nil
}

// OnDeviceSnapshot updates the in-memory property snapshot for subDeviceKey and evaluates
// all enabled local rules referencing that sub-device.
func (e *Engine) OnDeviceSnapshot(ctx context.Context, subDeviceKey string, props map[string]json.RawMessage) {
	if subDeviceKey == "" || len(props) == 0 {
		return
	}
	e.hydrateDeviceIfNeeded(ctx, subDeviceKey)

	e.mu.Lock()
	devMap, ok := e.latestProps[subDeviceKey]
	if !ok {
		devMap = make(map[string]json.RawMessage, len(props))
		e.latestProps[subDeviceKey] = devMap
	}
	for k, v := range props {
		devMap[k] = append(json.RawMessage(nil), v...)
	}

	// Find enabled rules that reference subDeviceKey.
	var candidateIDs []string
	for _, id := range e.ruleOrder {
		rule := e.rules[id]
		if !rule.Enabled {
			continue
		}
		for _, c := range rule.Conditions {
			if c.SourceSubDeviceKey == subDeviceKey {
				candidateIDs = append(candidateIDs, id)
				break
			}
		}
	}
	triggers, clears := e.evaluateRuleIDsLocked(candidateIDs)
	e.mu.Unlock()

	e.executeClears(ctx, clears)
	e.executeTriggers(ctx, triggers)
}

// EvaluateAll evaluates all enabled rules against the latest property snapshots and current clock.
// Used both by the periodic durationSeconds recheck ticker and deterministic unit tests.
func (e *Engine) EvaluateAll(ctx context.Context) {
	e.mu.Lock()
	ids := append([]string(nil), e.ruleOrder...)
	triggers, clears := e.evaluateRuleIDsLocked(ids)
	e.mu.Unlock()

	e.executeClears(ctx, clears)
	e.executeTriggers(ctx, triggers)
}

func (e *Engine) hydrateDeviceIfNeeded(ctx context.Context, subDeviceKey string) {
	if e.store == nil {
		return
	}
	e.mu.Lock()
	already := e.hydrated[subDeviceKey]
	e.mu.Unlock()
	if already {
		return
	}
	props, err := e.store.GetDeviceShadow(ctx, subDeviceKey)
	if err != nil {
		return
	}
	e.mu.Lock()
	e.mergeShadowLocked(subDeviceKey, props)
	e.mu.Unlock()
}

func (e *Engine) mergeShadowLocked(subDeviceKey string, props []sqlite.ShadowProperty) {
	e.hydrated[subDeviceKey] = true
	if len(props) == 0 {
		return
	}
	devMap, ok := e.latestProps[subDeviceKey]
	if !ok {
		devMap = make(map[string]json.RawMessage, len(props))
		e.latestProps[subDeviceKey] = devMap
	}
	for _, sp := range props {
		if _, exists := devMap[sp.PropertyKey]; exists {
			continue // Never overwrite fresher in-memory snapshot with older SQLite shadow.
		}
		if sp.ReportedJSON != nil && strings.TrimSpace(*sp.ReportedJSON) != "" {
			devMap[sp.PropertyKey] = json.RawMessage(strings.TrimSpace(*sp.ReportedJSON))
		}
	}
}

func (e *Engine) evaluateRuleIDsLocked(ids []string) ([]pendingTrigger, []pendingClear) {
	now := e.nowFn()
	var triggers []pendingTrigger
	var clears []pendingClear

	for _, id := range ids {
		rule, ok := e.rules[id]
		if !ok || !rule.Enabled {
			continue
		}
		st, ok := e.states[id]
		if !ok {
			st = &ruleState{definitionVersion: rule.DefinitionVersion}
			e.states[id] = st
		}

		matched := e.evalRuleConditionsLocked(rule)
		if !matched {
			// Any interruption immediately clears the continuous duration timer and active local alarm state.
			st.satisfiedSince = time.Time{}
			if st.alarmActive {
				st.alarmActive = false
				subDev := primaryRuleSubDeviceKey(rule)
				for _, action := range rule.Actions {
					if action.ActionType == "EMIT_LOCAL_ALARM" && subDev != "" {
						clears = append(clears, pendingClear{
							ruleID:       rule.RuleID,
							subDeviceKey: subDev,
							alarmCode:    derefStr(action.AlarmCode),
							clearedAt:    now,
						})
					}
				}
			}
			continue
		}

		if st.satisfiedSince.IsZero() {
			st.satisfiedSince = now
		}

		if rule.DurationSeconds > 0 {
			required := time.Duration(rule.DurationSeconds) * time.Second
			if now.Sub(st.satisfiedSince) < required {
				continue
			}
		}

		if rule.CooldownSeconds > 0 && !st.lastTriggeredAt.IsZero() {
			cooldownEnd := st.lastTriggeredAt.Add(time.Duration(rule.CooldownSeconds) * time.Second)
			if now.Before(cooldownEnd) {
				continue
			}
		}

		st.lastTriggeredAt = now
		if rule.DurationSeconds > 0 {
			// Reset satisfiedSince after firing so cooldownSeconds==0 cannot busy-loop.
			st.satisfiedSince = now
		}
		for _, action := range rule.Actions {
			if action.ActionType == "EMIT_LOCAL_ALARM" {
				st.alarmActive = true
				break
			}
		}
		snapBytes := e.buildMatchedSnapshotLocked(rule)
		triggers = append(triggers, pendingTrigger{
			rule:            rule,
			matchedSnapshot: snapBytes,
		})
	}
	return triggers, clears
}

func (e *Engine) executeClears(ctx context.Context, clears []pendingClear) {
	if len(clears) == 0 || e.onAlarmCleared == nil {
		return
	}
	for _, cl := range clears {
		e.onAlarmCleared(ctx, cl.ruleID, cl.subDeviceKey, cl.alarmCode, e.clock.NowUTC())
	}
}

func primaryRuleSubDeviceKey(rule canonical.LocalRule) string {
	for _, c := range rule.Conditions {
		if strings.TrimSpace(c.SourceSubDeviceKey) != "" {
			return strings.TrimSpace(c.SourceSubDeviceKey)
		}
	}
	return ""
}

func (e *Engine) evalRuleConditionsLocked(rule canonical.LocalRule) bool {
	if len(rule.Conditions) == 0 {
		return false
	}
	switch rule.ConditionLogic {
	case "ALL":
		for _, c := range rule.Conditions {
			if !e.evalSingleConditionLocked(c) {
				return false
			}
		}
		return true
	case "ANY":
		for _, c := range rule.Conditions {
			if e.evalSingleConditionLocked(c) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (e *Engine) evalSingleConditionLocked(c canonical.LocalRuleCondition) bool {
	devMap, ok := e.latestProps[c.SourceSubDeviceKey]
	if !ok {
		return false
	}
	raw, ok := devMap[c.PropertyKey]
	if !ok || len(raw) == 0 {
		return false
	}
	return compareConditionValue(c, raw)
}

func compareConditionValue(c canonical.LocalRuleCondition, raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}

	switch c.ValueType {
	case "NUMBER":
		// Strictly require JSON number literal (reject strings, booleans, objects, arrays).
		if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
			return false
		}
		actualRat, ok := new(big.Rat).SetString(trimmed)
		if !ok {
			return false
		}
		threshRat, ok := new(big.Rat).SetString(strings.TrimSpace(c.Threshold))
		if !ok {
			return false
		}
		cmp := actualRat.Cmp(threshRat)
		switch c.Operator {
		case "EQ":
			return cmp == 0
		case "NEQ":
			return cmp != 0
		case "GT":
			return cmp > 0
		case "GTE":
			return cmp >= 0
		case "LT":
			return cmp < 0
		case "LTE":
			return cmp <= 0
		default:
			return false
		}

	case "BOOLEAN":
		var actual bool
		if err := json.Unmarshal(raw, &actual); err != nil {
			return false
		}
		var want bool
		switch c.Threshold {
		case "true":
			want = true
		case "false":
			want = false
		default:
			return false
		}
		switch c.Operator {
		case "EQ":
			return actual == want
		case "NEQ":
			return actual != want
		default:
			return false
		}

	case "STRING":
		var actual string
		if err := json.Unmarshal(raw, &actual); err != nil {
			return false
		}
		switch c.Operator {
		case "EQ":
			return actual == c.Threshold
		case "NEQ":
			return actual != c.Threshold
		default:
			return false
		}

	default:
		return false
	}
}

func (e *Engine) buildMatchedSnapshotLocked(rule canonical.LocalRule) json.RawMessage {
	snap := make(map[string]map[string]json.RawMessage)
	for _, c := range rule.Conditions {
		devProps, ok := e.latestProps[c.SourceSubDeviceKey]
		if !ok {
			continue
		}
		val, ok := devProps[c.PropertyKey]
		if !ok {
			continue
		}
		bucket, exists := snap[c.SourceSubDeviceKey]
		if !exists {
			bucket = make(map[string]json.RawMessage)
			snap[c.SourceSubDeviceKey] = bucket
		}
		bucket[c.PropertyKey] = append(json.RawMessage(nil), val...)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

func (e *Engine) executeTriggers(ctx context.Context, triggers []pendingTrigger) {
	if len(triggers) == 0 {
		return
	}
	e.wg.Add(1)
	defer e.wg.Done()

	for _, tr := range triggers {
		e.executeSingleRule(ctx, tr)
	}
}

func (e *Engine) executeSingleRule(ctx context.Context, tr pendingTrigger) {
	rule := tr.rule
	triggeredAt := e.clock.NowUTC()
	execID, err := envelope.NewUUIDv7At(triggeredAt)
	if err != nil {
		e.logger.Error("generate uuidv7 for local rule execution failed", "ruleId", rule.RuleID, "error", err)
		return
	}

	netState := envelope.NetworkStateOffline
	if e.onlineFn != nil && e.onlineFn() {
		netState = envelope.NetworkStateOnline
	}

	results := make([]envelope.RuleActionResult, 0, len(rule.Actions))
	for _, action := range rule.Actions {
		// Each action runs independently; a single failure MUST NOT abort subsequent actions.
		results = append(results, e.executeAction(ctx, rule, action, tr.matchedSnapshot))
	}

	rec := envelope.RuleExecutionRecord{
		ExecutionID:           execID,
		RuleID:                rule.RuleID,
		RuleDefinitionVersion: rule.DefinitionVersion,
		TriggeredAt:           envelope.FormatRFC3339UTC(triggeredAt),
		NetworkState:          netState,
		MatchedSnapshot:       tr.matchedSnapshot,
		ActionResults:         results,
	}

	batch := envelope.RuleExecutionsBatchPayload{
		Executions: []envelope.RuleExecutionRecord{rec},
	}
	encoded, err := batch.Encode()
	if err != nil {
		e.logger.Error("encode local rule execution audit batch failed", "ruleId", rule.RuleID, "error", err)
		return
	}

	if e.store != nil {
		// Use background-derived timeout if caller ctx is near cancel so offline audit is never lost.
		persistCtx := ctx
		if persistCtx == nil || persistCtx.Err() != nil {
			var cancel context.CancelFunc
			persistCtx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
		}
		if _, err := e.store.EnqueueControl(persistCtx, sqlite.ControlMessage{
			MessageID:    execID,
			TopicSuffix:  envelope.TopicUpEdgeRuleExecutions,
			PayloadBytes: encoded,
			CreatedAtMs:  triggeredAt.UnixMilli(),
		}); err != nil {
			e.logger.Error("enqueue local rule execution audit to P0 control queue failed",
				"ruleId", rule.RuleID, "executionId", execID, "error", err)
		}
	}

	if e.metrics != nil && e.metrics.LocalRulesTriggeredTotal != nil {
		e.metrics.LocalRulesTriggeredTotal.Inc()
	}
	if e.onTriggerBypass != nil {
		var matchedByDevice map[string]map[string]json.RawMessage
		if json.Unmarshal(tr.matchedSnapshot, &matchedByDevice) == nil {
			for devKey, devProps := range matchedByDevice {
				if len(devProps) > 0 {
					e.onTriggerBypass(ctx, devKey, devProps)
				}
			}
		}
	}
	if e.onExecution != nil {
		e.onExecution(rec)
	}
}

func (e *Engine) executeAction(ctx context.Context, rule canonical.LocalRule, action canonical.LocalRuleAction, matchedSnap json.RawMessage) envelope.RuleActionResult {
	switch action.ActionType {
	case "MODBUS_RTU_WRITE":
		target := copyStrPtr(action.TargetSubDeviceKey)
		if e.driver == nil {
			code := api.ErrCodeDriverNotConfigured
			msg := sanitizeBounded("southbound modbus driver not configured", maxAuditMessageRunes)
			return envelope.RuleActionResult{
				ActionType:         action.ActionType,
				TargetSubDeviceKey: target,
				Status:             envelope.ActionStatusFailed,
				ErrorCode:          &code,
				Message:            &msg,
			}
		}
		req, err := buildWriteReqFromRuleAction(action)
		if err != nil {
			code := sanitizeBounded(api.ErrorCode(err), maxAuditErrorCodeRunes)
			msg := sanitizeBounded(err.Error(), maxAuditMessageRunes)
			return envelope.RuleActionResult{
				ActionType:         action.ActionType,
				TargetSubDeviceKey: target,
				Status:             envelope.ActionStatusFailed,
				ErrorCode:          &code,
				Message:            &msg,
			}
		}
		if err := e.driver.Write(ctx, req); err != nil {
			code := sanitizeBounded(api.ErrorCode(err), maxAuditErrorCodeRunes)
			msg := sanitizeBounded(err.Error(), maxAuditMessageRunes)
			e.logger.Warn("local rule modbus write failed",
				"ruleId", rule.RuleID,
				"targetSubDeviceKey", req.TargetSubDeviceKey,
				"slaveAddress", req.SlaveAddress,
				"functionCode", req.FunctionCode,
				"registerAddress", req.RegisterAddress,
				"errorCode", code,
				"error", err,
			)
			return envelope.RuleActionResult{
				ActionType:         action.ActionType,
				TargetSubDeviceKey: target,
				Status:             envelope.ActionStatusFailed,
				ErrorCode:          &code,
				Message:            &msg,
			}
		}
		okMsg := sanitizeBounded(fmt.Sprintf("slave=%d fc=%s addr=%d qty=%d ok",
			req.SlaveAddress, req.FunctionCode, req.RegisterAddress, req.Quantity), maxAuditMessageRunes)
		return envelope.RuleActionResult{
			ActionType:         action.ActionType,
			TargetSubDeviceKey: target,
			Status:             envelope.ActionStatusSuccess,
			Message:            &okMsg,
		}

	case "EMIT_LOCAL_ALARM":
		sev := derefStr(action.Severity)
		code := derefStr(action.AlarmCode)
		rendered := renderAlarmMessage(sev, code, derefStr(action.MessageTemplate), matchedSnap)
		e.logger.Warn("local rule emitted local alarm",
			"ruleId", rule.RuleID,
			"ruleName", rule.Name,
			"severity", sev,
			"alarmCode", code,
			"message", rendered,
		)
		if e.onAlarmRaised != nil {
			subDev := primaryRuleSubDeviceKey(rule)
			if subDev != "" {
				detail := flattenMatchedSnapshot(matchedSnap)
				e.onAlarmRaised(ctx, rule.RuleID, subDev, code, sev, rendered, detail, e.clock.NowUTC())
			}
		}
		return envelope.RuleActionResult{
			ActionType: action.ActionType,
			Status:     envelope.ActionStatusSuccess,
			Message:    &rendered,
		}

	default:
		code := "UNSUPPORTED_ACTION"
		msg := sanitizeBounded(fmt.Sprintf("unsupported actionType %q", action.ActionType), maxAuditMessageRunes)
		return envelope.RuleActionResult{
			ActionType: action.ActionType,
			Status:     envelope.ActionStatusFailed,
			ErrorCode:  &code,
			Message:    &msg,
		}
	}
}

func buildWriteReqFromRuleAction(a canonical.LocalRuleAction) (api.WriteRequest, error) {
	if a.TargetSubDeviceKey == nil || a.SlaveAddress == nil || a.FunctionCode == nil ||
		a.RegisterAddress == nil || a.Quantity == nil {
		return api.WriteRequest{}, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			Message: "incomplete MODBUS_RTU_WRITE action fields",
		}
	}
	req := api.WriteRequest{
		TargetSubDeviceKey: *a.TargetSubDeviceKey,
		SlaveAddress:       byte(*a.SlaveAddress),
		FunctionCode:       *a.FunctionCode,
		RegisterAddress:    uint16(*a.RegisterAddress),
		Quantity:           uint16(*a.Quantity),
	}
	switch *a.FunctionCode {
	case "05", "06":
		if a.RegisterValue == nil {
			return api.WriteRequest{}, &api.ModbusError{
				Code:    api.ErrCodeInvalidRequest,
				Message: fmt.Sprintf("FC %s missing registerValue", *a.FunctionCode),
			}
		}
		req.RegisterValue = uint16(*a.RegisterValue)
	case "0F":
		coils := make([]bool, len(a.CoilValues))
		for i, v := range a.CoilValues {
			coils[i] = v != 0
		}
		req.CoilValues = coils
	case "10":
		regs := make([]uint16, len(a.RegisterValues))
		for i, v := range a.RegisterValues {
			regs[i] = uint16(v)
		}
		req.RegisterValues = regs
	default:
		return api.WriteRequest{}, &api.ModbusError{
			Code:    api.ErrCodeInvalidRequest,
			Message: fmt.Sprintf("unsupported write functionCode %q", *a.FunctionCode),
		}
	}
	return req, nil
}

func renderAlarmMessage(severity, alarmCode, tmpl string, matchedSnap json.RawMessage) string {
	rendered := tmpl
	var snap map[string]map[string]json.RawMessage
	if json.Unmarshal(matchedSnap, &snap) == nil {
		for devKey, props := range snap {
			for propKey, rawVal := range props {
				valStr := strings.Trim(strings.TrimSpace(string(rawVal)), `"`)
				rendered = strings.ReplaceAll(rendered, "{{"+devKey+"."+propKey+"}}", valStr)
				rendered = strings.ReplaceAll(rendered, "{{"+propKey+"}}", valStr)
			}
		}
	}
	full := fmt.Sprintf("[%s/%s] %s", severity, alarmCode, rendered)
	return sanitizeBounded(full, maxAuditMessageRunes)
}

func sanitizeBounded(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func copyStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func flattenMatchedSnapshot(matchedSnap json.RawMessage) map[string]any {
	var snap map[string]map[string]json.RawMessage
	if json.Unmarshal(matchedSnap, &snap) != nil {
		return nil
	}
	out := make(map[string]any)
	for devKey, props := range snap {
		for propKey, rawVal := range props {
			var v any
			if json.Unmarshal(rawVal, &v) == nil {
				out[devKey+"."+propKey] = v
			}
		}
	}
	return out
}

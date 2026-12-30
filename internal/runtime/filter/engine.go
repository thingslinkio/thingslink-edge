package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// EmittedBatch represents filtered or aggregated properties ready for cloud telemetry enqueue.
type EmittedBatch struct {
	SubDeviceKey string
	ModelVersion string
	Properties   map[string]json.RawMessage
	ObservedAt   time.Time
}

// Options configures the edge selective cloud telemetry filter & downsampling engine.
type Options struct {
	NowFn         func() time.Time
	FlushInterval time.Duration
	OnFilteredOut func(delta uint64)
	OnEmit        func(ctx context.Context, batch EmittedBatch)
	Logger        *slog.Logger
}

type propertyState struct {
	hasLast         bool
	lastSentAt      time.Time
	lastSentRaw     json.RawMessage
	lastSentRat     *big.Rat // nil when last value is non-numeric
	windowStart     time.Time
	windowCount     int64
	windowSum       *big.Rat
	windowMin       *big.Rat
	windowMax       *big.Rat
	windowLastRaw   json.RawMessage
	windowLastAt    time.Time
	windowModelVer  string
	windowSubDevice string
	windowPropKey   string
	windowPolicyID  string
	windowPolicyVer int64
}

type compiledPolicy struct {
	policy          canonical.FilterPolicy
	deadbandAbs     *big.Rat
	deadbandPercent *big.Rat
}

// Engine applies EDGE_FILTER_POLICY (PASSTHROUGH / DEADBAND / WINDOW_AGGREGATE + bypassOnLocalAlarm)
// ONLY right before cloud upload enqueueing, while keeping local rules fed with full-frequency raw samples.
type Engine struct {
	store         *sqlite.Store
	nowFn         func() time.Time
	flushInterval time.Duration
	onFilteredOut func(delta uint64)
	onEmit        func(ctx context.Context, batch EmittedBatch)
	logger        *slog.Logger

	filteredTotal atomic.Uint64

	mu       sync.Mutex
	policies []compiledPolicy
	states   map[string]*propertyState // key: subDeviceKey + "\x00" + propertyKey

	runMu     sync.Mutex
	running   bool
	runCancel context.CancelFunc
	wg        sync.WaitGroup
}

// New constructs a selective telemetry filter Engine.
func New(store *sqlite.Store, opts Options) *Engine {
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	flush := opts.FlushInterval
	if flush <= 0 {
		flush = time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	e := &Engine{
		store:         store,
		nowFn:         nowFn,
		flushInterval: flush,
		onFilteredOut: opts.OnFilteredOut,
		onEmit:        opts.OnEmit,
		logger:        logger,
		states:        make(map[string]*propertyState),
	}
	if store != nil {
		if cnt, err := store.FilteredOutCount(context.Background()); err == nil {
			e.filteredTotal.Store(cnt)
		}
	}
	return e
}

// Start launches the periodic background flusher for expired WINDOW_AGGREGATE buckets.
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
		ticker := time.NewTicker(e.flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				e.FlushDue(runCtx)
			}
		}
	}()
}

// Stop stops the background window flusher cleanly.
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

// FilteredOutCount returns the cumulative count of filtered-out telemetry samples.
func (e *Engine) FilteredOutCount() uint64 {
	return e.filteredTotal.Load()
}

// PolicyCount returns the number of active enabled filter policies.
func (e *Engine) PolicyCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.policies)
}

// ApplySnapshot parses an EDGE_FILTER_POLICY SQLite snapshot and atomically hot-reloads policies.
func (e *Engine) ApplySnapshot(snap *sqlite.ConfigSnapshot) error {
	if snap == nil || len(snap.PayloadJSON) == 0 {
		return e.ApplyPolicies(nil)
	}
	var body struct {
		Policies []canonical.FilterPolicy `json:"policies"`
	}
	if err := json.Unmarshal(snap.PayloadJSON, &body); err != nil {
		return fmt.Errorf("parse filter policy snapshot: %w", err)
	}
	return e.ApplyPolicies(body.Policies)
}

// ApplyPolicies validates and atomically replaces active filter policies, clearing stale window buckets.
func (e *Engine) ApplyPolicies(raw []canonical.FilterPolicy) error {
	if len(raw) > canonical.MaxFilterPoliciesPerGateway {
		return fmt.Errorf("filter policy count %d exceeds max %d", len(raw), canonical.MaxFilterPoliciesPerGateway)
	}
	compiled := make([]compiledPolicy, 0, len(raw))
	for i, p := range raw {
		valid, err := p.ValidateAndNormalize()
		if err != nil {
			return fmt.Errorf("policy[%d]: %w", i, err)
		}
		if !valid.Enabled {
			continue
		}
		cp := compiledPolicy{policy: valid}
		if valid.DeadbandAbs != nil {
			r, ok := new(big.Rat).SetString(*valid.DeadbandAbs)
			if !ok {
				return fmt.Errorf("policy[%d]: invalid deadbandAbs", i)
			}
			cp.deadbandAbs = r
		}
		if valid.DeadbandPercent != nil {
			r, ok := new(big.Rat).SetString(*valid.DeadbandPercent)
			if !ok {
				return fmt.Errorf("policy[%d]: invalid deadbandPercent", i)
			}
			cp.deadbandPercent = r
		}
		compiled = append(compiled, cp)
	}
	// Deterministic order by policyId.
	sort.Slice(compiled, func(i, j int) bool {
		return compiled[i].policy.PolicyID < compiled[j].policy.PolicyID
	})

	e.mu.Lock()
	e.policies = compiled
	e.states = make(map[string]*propertyState)
	e.mu.Unlock()

	e.logger.Info("edge filter policies applied", "enabledCount", len(compiled))
	return nil
}

// Process evaluates all properties in props against matching filter policies and returns the
// subset (or completed window aggregate) that should be uploaded to cloud.
// Suppressed properties increment the persistent filtered_out_count counter.
func (e *Engine) Process(
	ctx context.Context,
	subDeviceKey, modelVersion string,
	props map[string]json.RawMessage,
	observedAt time.Time,
) map[string]json.RawMessage {
	if len(props) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = e.nowFn().UTC()
	}

	e.mu.Lock()
	out := make(map[string]json.RawMessage)
	var filteredDelta uint64

	for propKey, rawVal := range props {
		cp := e.matchPolicyLocked(subDeviceKey, propKey)
		if cp == nil {
			out[propKey] = append(json.RawMessage(nil), rawVal...)
			continue
		}
		key := stateKey(subDeviceKey, propKey)
		st, ok := e.states[key]
		if !ok {
			st = &propertyState{}
			e.states[key] = st
		}

		switch cp.policy.Mode {
		case "PASSTHROUGH":
			if shouldForwardPassthrough(cp, st, observedAt) {
				recordSent(st, rawVal, parseRawRat(rawVal), observedAt)
				out[propKey] = append(json.RawMessage(nil), rawVal...)
			} else {
				filteredDelta++
			}

		case "DEADBAND":
			curRat := parseRawRat(rawVal)
			if shouldForwardDeadband(cp, st, rawVal, curRat, observedAt) {
				recordSent(st, rawVal, curRat, observedAt)
				out[propKey] = append(json.RawMessage(nil), rawVal...)
			} else {
				filteredDelta++
			}

		case "WINDOW_AGGREGATE":
			emitted, dropped := processWindowSample(cp, st, subDeviceKey, modelVersion, propKey, rawVal, observedAt)
			filteredDelta += dropped
			if emitted != nil {
				out[propKey] = emitted
			}
		}
	}
	e.mu.Unlock()

	if filteredDelta > 0 {
		e.recordFilteredOut(ctx, filteredDelta)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// OnLocalAlarmBypass immediately forces bypass upload of matched raw properties when a local rule triggers,
// provided the matching policy allows bypassOnLocalAlarm (or no policy suppresses it).
func (e *Engine) OnLocalAlarmBypass(
	ctx context.Context,
	subDeviceKey, modelVersion string,
	rawProps map[string]json.RawMessage,
	observedAt time.Time,
) map[string]json.RawMessage {
	if subDeviceKey == "" || len(rawProps) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = e.nowFn().UTC()
	}

	e.mu.Lock()
	bypassed := make(map[string]json.RawMessage)
	for propKey, rawVal := range rawProps {
		cp := e.matchPolicyLocked(subDeviceKey, propKey)
		if cp != nil && !cp.policy.BypassOnLocalAlarm {
			continue
		}
		key := stateKey(subDeviceKey, propKey)
		st, ok := e.states[key]
		if !ok {
			st = &propertyState{}
			e.states[key] = st
		}
		recordSent(st, rawVal, parseRawRat(rawVal), observedAt)
		bypassed[propKey] = append(json.RawMessage(nil), rawVal...)
	}
	e.mu.Unlock()

	if len(bypassed) == 0 {
		return nil
	}
	if e.onEmit != nil {
		e.onEmit(ctx, EmittedBatch{
			SubDeviceKey: subDeviceKey,
			ModelVersion: modelVersion,
			Properties:   bypassed,
			ObservedAt:   observedAt,
		})
	}
	return bypassed
}

// FlushDue flushes any WINDOW_AGGREGATE buckets whose windowSeconds elapsed as of nowFn().
func (e *Engine) FlushDue(ctx context.Context) []EmittedBatch {
	now := e.nowFn().UTC()
	var batches []EmittedBatch
	var droppedTotal uint64

	e.mu.Lock()
	for _, st := range e.states {
		if st.windowCount == 0 {
			continue
		}
		cp := e.matchPolicyLocked(st.windowSubDevice, st.windowPropKey)
		if cp == nil || cp.policy.Mode != "WINDOW_AGGREGATE" || cp.policy.WindowSeconds == nil {
			resetWindow(st)
			continue
		}
		winDur := time.Duration(*cp.policy.WindowSeconds) * time.Second
		if now.Sub(st.windowStart) < winDur {
			continue
		}
		aggRaw, dropped := finalizeWindow(cp, st)
		droppedTotal += dropped
		if aggRaw != nil {
			batches = append(batches, EmittedBatch{
				SubDeviceKey: st.windowSubDevice,
				ModelVersion: st.windowModelVer,
				Properties:   map[string]json.RawMessage{st.windowPropKey: aggRaw},
				ObservedAt:   st.windowLastAt,
			})
		}
		resetWindow(st)
	}
	e.mu.Unlock()

	if droppedTotal > 0 {
		e.recordFilteredOut(ctx, droppedTotal)
	}
	if e.onEmit != nil {
		for _, b := range batches {
			e.onEmit(ctx, b)
		}
	}
	return batches
}

func (e *Engine) matchPolicyLocked(subDeviceKey, propertyKey string) *compiledPolicy {
	var best *compiledPolicy
	bestRank := -1
	for i := range e.policies {
		p := &e.policies[i].policy
		if p.SubDeviceKey != "*" && p.SubDeviceKey != subDeviceKey {
			continue
		}
		if p.PropertyKey != "*" && p.PropertyKey != propertyKey {
			continue
		}
		rank := 0
		if p.SubDeviceKey != "*" {
			rank += 2
		}
		if p.PropertyKey != "*" {
			rank += 1
		}
		if rank > bestRank {
			bestRank = rank
			best = &e.policies[i]
		}
	}
	return best
}

func shouldForwardPassthrough(cp *compiledPolicy, st *propertyState, now time.Time) bool {
	if !st.hasLast {
		return true
	}
	if cp.policy.MinReportIntervalMs != nil && *cp.policy.MinReportIntervalMs > 0 {
		minDur := time.Duration(*cp.policy.MinReportIntervalMs) * time.Millisecond
		if now.Sub(st.lastSentAt) < minDur {
			return false
		}
	}
	return true
}

func shouldForwardDeadband(cp *compiledPolicy, st *propertyState, rawVal json.RawMessage, curRat *big.Rat, now time.Time) bool {
	if !st.hasLast {
		return true
	}
	elapsed := now.Sub(st.lastSentAt)
	if cp.policy.MaxSilenceIntervalMs != nil && *cp.policy.MaxSilenceIntervalMs > 0 {
		maxSilence := time.Duration(*cp.policy.MaxSilenceIntervalMs) * time.Millisecond
		if elapsed >= maxSilence {
			return true
		}
	}
	if cp.policy.MinReportIntervalMs != nil && *cp.policy.MinReportIntervalMs > 0 {
		minDur := time.Duration(*cp.policy.MinReportIntervalMs) * time.Millisecond
		if elapsed < minDur {
			return false
		}
	}
	// Non-numeric comparison: forward on value change.
	if curRat == nil || st.lastSentRat == nil {
		return !bytes.Equal(bytes.TrimSpace(rawVal), bytes.TrimSpace(st.lastSentRaw))
	}

	diff := new(big.Rat).Sub(curRat, st.lastSentRat)
	diff.Abs(diff)

	if cp.deadbandAbs != nil && diff.Cmp(cp.deadbandAbs) >= 0 {
		return true
	}
	if cp.deadbandPercent != nil {
		if st.lastSentRat.Sign() == 0 {
			if curRat.Sign() != 0 {
				return true
			}
		} else {
			// diff * 100 >= abs(last) * deadbandPercent
			lhs := new(big.Rat).Mul(diff, big.NewRat(100, 1))
			absLast := new(big.Rat).Abs(st.lastSentRat)
			rhs := new(big.Rat).Mul(absLast, cp.deadbandPercent)
			if lhs.Cmp(rhs) >= 0 {
				return true
			}
		}
	}
	return false
}

func processWindowSample(
	cp *compiledPolicy,
	st *propertyState,
	subDeviceKey, modelVersion, propKey string,
	rawVal json.RawMessage,
	observedAt time.Time,
) (emitted json.RawMessage, dropped uint64) {
	winDur := time.Duration(*cp.policy.WindowSeconds) * time.Second
	if st.windowCount > 0 && observedAt.Sub(st.windowStart) >= winDur {
		emitted, dropped = finalizeWindow(cp, st)
		resetWindow(st)
	}

	curRat := parseRawRat(rawVal)
	if st.windowCount == 0 {
		st.windowStart = observedAt
		st.windowSubDevice = subDeviceKey
		st.windowPropKey = propKey
		st.windowModelVer = modelVersion
		st.windowPolicyID = cp.policy.PolicyID
		st.windowPolicyVer = cp.policy.DefinitionVersion
		if curRat != nil {
			st.windowSum = new(big.Rat).Set(curRat)
			st.windowMin = new(big.Rat).Set(curRat)
			st.windowMax = new(big.Rat).Set(curRat)
		}
	} else if curRat != nil {
		if st.windowSum == nil {
			st.windowSum = new(big.Rat).Set(curRat)
			st.windowMin = new(big.Rat).Set(curRat)
			st.windowMax = new(big.Rat).Set(curRat)
		} else {
			st.windowSum.Add(st.windowSum, curRat)
			if curRat.Cmp(st.windowMin) < 0 {
				st.windowMin = new(big.Rat).Set(curRat)
			}
			if curRat.Cmp(st.windowMax) > 0 {
				st.windowMax = new(big.Rat).Set(curRat)
			}
		}
	}
	st.windowCount++
	st.windowLastRaw = append(json.RawMessage(nil), rawVal...)
	st.windowLastAt = observedAt
	return emitted, dropped
}

func finalizeWindow(cp *compiledPolicy, st *propertyState) (json.RawMessage, uint64) {
	if st.windowCount == 0 {
		return nil, 0
	}
	dropped := uint64(0)
	if st.windowCount > 1 {
		dropped = uint64(st.windowCount - 1)
	}
	fn := "LAST"
	if cp.policy.AggregateFunc != nil {
		fn = *cp.policy.AggregateFunc
	}
	if fn == "LAST" || st.windowSum == nil {
		return append(json.RawMessage(nil), st.windowLastRaw...), dropped
	}
	var res *big.Rat
	switch fn {
	case "AVG":
		res = new(big.Rat).Quo(st.windowSum, big.NewRat(st.windowCount, 1))
	case "MIN":
		res = st.windowMin
	case "MAX":
		res = st.windowMax
	default:
		return append(json.RawMessage(nil), st.windowLastRaw...), dropped
	}
	str := formatRat(res)
	return json.RawMessage(str), dropped
}

func resetWindow(st *propertyState) {
	st.windowCount = 0
	st.windowSum = nil
	st.windowMin = nil
	st.windowMax = nil
	st.windowLastRaw = nil
	st.windowStart = time.Time{}
}

func recordSent(st *propertyState, rawVal json.RawMessage, rat *big.Rat, now time.Time) {
	st.hasLast = true
	st.lastSentAt = now
	st.lastSentRaw = append(json.RawMessage(nil), rawVal...)
	if rat != nil {
		st.lastSentRat = new(big.Rat).Set(rat)
	} else {
		st.lastSentRat = nil
	}
}

func parseRawRat(raw json.RawMessage) *big.Rat {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
		return nil
	}
	r, ok := new(big.Rat).SetString(trimmed)
	if !ok {
		return nil
	}
	return r
}

func formatRat(r *big.Rat) string {
	if r.IsInt() {
		return r.Num().String()
	}
	raw := r.FloatString(6)
	norm, err := canonical.NormalizeDecimal(raw, 36)
	if err != nil {
		return raw
	}
	return norm
}

func (e *Engine) recordFilteredOut(ctx context.Context, delta uint64) {
	e.filteredTotal.Add(delta)
	if e.onFilteredOut != nil {
		e.onFilteredOut(delta)
	}
	if e.store != nil {
		persistCtx := ctx
		if persistCtx == nil || persistCtx.Err() != nil {
			var cancel context.CancelFunc
			persistCtx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
		}
		if _, err := e.store.AddFilteredOutCount(persistCtx, delta); err != nil {
			e.logger.Warn("persist filtered_out_count failed", "delta", delta, "error", err)
		}
	}
}

func stateKey(subDeviceKey, propertyKey string) string {
	return subDeviceKey + "\x00" + propertyKey
}

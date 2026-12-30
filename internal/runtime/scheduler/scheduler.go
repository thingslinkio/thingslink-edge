package scheduler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/modbus"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	// MinRealtimeInterval is the ADR 0647 hard floor for REALTIME polling to protect industrial buses.
	MinRealtimeInterval = 200 * time.Millisecond
)

// SnapshotCallback receives freshly decoded sub-device properties for local rule evaluation.
type SnapshotCallback func(ctx context.Context, subDeviceKey string, props map[string]json.RawMessage)

// FilterCallback optionally filters properties before cloud telemetry enqueue (after local rules receive raw values).
type FilterCallback func(ctx context.Context, subDeviceKey, modelVersion string, props map[string]json.RawMessage, observedAt time.Time) map[string]json.RawMessage

// Options tunes scheduler behavior while enforcing ADR 0647 / ADR 0648 invariants.
type Options struct {
	RealtimeInterval time.Duration
	OnlineFn         func() bool
	BeginFrameFn     func(ctx context.Context) context.Context
	OnSnapshot       SnapshotCallback
	FilterFn         FilterCallback
	WasBypassedFn    func(ctx context.Context, subDeviceKey string) bool
	Metrics          *observability.Metrics
	Logger           *slog.Logger
}

type taskRunner struct {
	task          canonical.ModbusTask
	canonicalJSON string
	cancel        context.CancelFunc

	// Only accessed by the single goroutine executing this runner.
	hasReported      bool
	lastReportedJSON []byte
	hasWritten       bool
	lastWriteSig     string
}

// Scheduler runs local-first Modbus read/write tasks with ADR 0648 atomic generation barriers
// and incremental hot-reload diffing.
type Scheduler struct {
	store            *sqlite.Store
	driver           api.ModbusClient
	clock            *envelope.ClockGuard
	realtimeInterval time.Duration
	onlineFn         func() bool
	beginFrameFn     func(ctx context.Context) context.Context
	onSnapshot       SnapshotCallback
	filterFn         FilterCallback
	wasBypassedFn    func(ctx context.Context, subDeviceKey string) bool
	metrics          *observability.Metrics
	logger           *slog.Logger

	generation atomic.Uint64

	switchMu  sync.RWMutex
	running   bool
	runCtx    context.Context
	runCancel context.CancelFunc
	active    map[string]*taskRunner

	wg sync.WaitGroup
}

// New constructs a Scheduler bound to store, southbound driver, and clock guard.
func New(store *sqlite.Store, driver api.ModbusClient, clock *envelope.ClockGuard, opts Options) *Scheduler {
	rtInterval := opts.RealtimeInterval
	if rtInterval < MinRealtimeInterval {
		rtInterval = MinRealtimeInterval
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Scheduler{
		store:            store,
		driver:           driver,
		clock:            clock,
		realtimeInterval: rtInterval,
		onlineFn:         opts.OnlineFn,
		beginFrameFn:     opts.BeginFrameFn,
		onSnapshot:       opts.OnSnapshot,
		filterFn:         opts.FilterFn,
		wasBypassedFn:    opts.WasBypassedFn,
		metrics:          opts.Metrics,
		logger:           logger,
		active:           make(map[string]*taskRunner),
	}
}

// CurrentGeneration returns the current monotonically increasing ADR 0648 config generation.
func (s *Scheduler) CurrentGeneration() uint64 {
	return s.generation.Load()
}

// ActiveTaskCount returns the number of currently active scheduled tasks.
func (s *Scheduler) ActiveTaskCount() int {
	s.switchMu.RLock()
	defer s.switchMu.RUnlock()
	return len(s.active)
}

// ActiveTaskIDs returns a sorted slice of currently active task IDs.
func (s *Scheduler) ActiveTaskIDs() []string {
	s.switchMu.RLock()
	defer s.switchMu.RUnlock()
	ids := make([]string, 0, len(s.active))
	for id := range s.active {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Start activates scheduling for all tasks currently loaded (including from local-first SQLite boot).
func (s *Scheduler) Start(ctx context.Context) {
	s.switchMu.Lock()
	defer s.switchMu.Unlock()
	if s.running {
		return
	}
	s.runCtx, s.runCancel = context.WithCancel(ctx)
	s.running = true

	for _, runner := range s.active {
		s.launchRunnerLocked(runner)
	}
}

// Stop cancels all active task goroutines and waits for in-flight bus transactions to exit cleanly.
func (s *Scheduler) Stop(ctx context.Context) {
	s.switchMu.Lock()
	if !s.running {
		s.switchMu.Unlock()
		return
	}
	s.running = false
	cancel := s.runCancel
	s.runCancel = nil
	for _, r := range s.active {
		if r.cancel != nil {
			r.cancel()
		}
	}
	s.switchMu.Unlock()

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ApplySnapshot parses an EDGE_MODBUS_RTU_POLL_TASKS SQLite snapshot and atomically hot-reloads tasks.
// Passing nil clears all scheduled tasks.
func (s *Scheduler) ApplySnapshot(snap *sqlite.ConfigSnapshot) error {
	if snap == nil || len(snap.PayloadJSON) == 0 {
		return s.ApplyTasks(nil)
	}
	var body struct {
		Tasks []canonical.ModbusTask `json:"tasks"`
	}
	if err := json.Unmarshal(snap.PayloadJSON, &body); err != nil {
		return fmt.Errorf("parse modbus config snapshot: %w", err)
	}
	return s.ApplyTasks(body.Tasks)
}

// ApplyTasks atomically increments configGeneration and applies an incremental diff:
//   - Tasks whose canonical.ModbusTaskJSON is byte-identical are kept running without reset.
//   - Added or modified tasks are started immediately under the new generation.
//   - Removed tasks are canceled immediately.
//
// If any task fails validation, no state is changed (ADR 0648 reject-before-switch).
func (s *Scheduler) ApplyTasks(tasks []canonical.ModbusTask) error {
	prepared := make(map[string]struct {
		task          canonical.ModbusTask
		canonicalJSON string
	}, len(tasks))

	for _, raw := range tasks {
		valid, err := raw.ValidateAndSort()
		if err != nil {
			return fmt.Errorf("invalid modbus task %q: %w", raw.TaskID, err)
		}
		if _, dup := prepared[valid.TaskID]; dup {
			return fmt.Errorf("duplicate modbus taskId %q", valid.TaskID)
		}
		canonJSON, err := canonical.ModbusTaskJSON(valid)
		if err != nil {
			return fmt.Errorf("canonicalize modbus task %q: %w", valid.TaskID, err)
		}
		prepared[valid.TaskID] = struct {
			task          canonical.ModbusTask
			canonicalJSON string
		}{task: valid, canonicalJSON: canonJSON}
	}

	s.switchMu.Lock()
	defer s.switchMu.Unlock()

	newGen := s.generation.Add(1)
	nextActive := make(map[string]*taskRunner, len(prepared))
	var kept, started, stopped int

	for id, item := range prepared {
		if existing, ok := s.active[id]; ok && existing.canonicalJSON == item.canonicalJSON {
			nextActive[id] = existing
			kept++
			continue
		}
		if existing, ok := s.active[id]; ok && existing.cancel != nil {
			existing.cancel()
			stopped++
		}
		runner := &taskRunner{
			task:          item.task,
			canonicalJSON: item.canonicalJSON,
		}
		nextActive[id] = runner
		if s.running {
			s.launchRunnerLocked(runner)
		}
		started++
	}

	for id, existing := range s.active {
		if _, stillPresent := nextActive[id]; !stillPresent {
			if existing.cancel != nil {
				existing.cancel()
			}
			stopped++
		}
	}

	s.active = nextActive
	s.logger.Info("modbus scheduler config generation switched",
		"generation", newGen,
		"totalTasks", len(nextActive),
		"kept", kept,
		"started", started,
		"stopped", stopped,
	)
	return nil
}

func (s *Scheduler) launchRunnerLocked(runner *taskRunner) {
	taskCtx, cancel := context.WithCancel(s.runCtx)
	runner.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.runTaskLoop(taskCtx, runner)
	}()
}

func (s *Scheduler) runTaskLoop(ctx context.Context, runner *taskRunner) {
	interval := s.taskInterval(runner.task)

	// Poll immediately upon task start so local-first boot and hot-reload emit promptly.
	s.executeOnce(ctx, runner)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.executeOnce(ctx, runner)
		}
	}
}

func (s *Scheduler) taskInterval(task canonical.ModbusTask) time.Duration {
	if task.PollMode == "REALTIME" {
		return s.realtimeInterval
	}
	if task.IntervalSeconds != nil && *task.IntervalSeconds > 0 {
		return time.Duration(*task.IntervalSeconds) * time.Second
	}
	return 30 * time.Second
}

func (s *Scheduler) executeOnce(ctx context.Context, runner *taskRunner) {
	if ctx.Err() != nil {
		return
	}
	if modbus.IsWriteFunctionCode(runner.task.FunctionCode) {
		s.executeWriteTask(ctx, runner)
		return
	}
	s.executeReadTask(ctx, runner)
}

func (s *Scheduler) executeReadTask(ctx context.Context, runner *taskRunner) {
	if s.driver == nil {
		return
	}

	// ADR 0648: capture generation BEFORE issuing southbound Modbus I/O.
	gen := s.CurrentGeneration()

	req := api.ReadRequest{
		TargetSubDeviceKey: runner.task.TargetSubDeviceKey,
		SlaveAddress:       byte(runner.task.SlaveAddress),
		FunctionCode:       runner.task.FunctionCode,
		RegisterAddress:    uint16(runner.task.RegisterAddress),
		Quantity:           uint16(runner.task.Quantity),
	}

	res, err := s.driver.Read(ctx, req)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.incPollMetric("error")
		s.logger.Warn("modbus poll read failed",
			"taskId", runner.task.TaskID,
			"subDeviceKey", runner.task.TargetSubDeviceKey,
			"slaveAddress", runner.task.SlaveAddress,
			"functionCode", runner.task.FunctionCode,
			"errorCode", api.ErrorCode(err),
			"error", err,
		)
		return
	}

	decoded, err := modbus.DecodePoints(runner.task, res)
	if err != nil {
		s.incPollMetric("error")
		s.logger.Warn("modbus point decode failed",
			"taskId", runner.task.TaskID,
			"subDeviceKey", runner.task.TargetSubDeviceKey,
			"error", err,
		)
		return
	}

	payloadBytes, err := json.Marshal(decoded)
	if err != nil {
		s.incPollMetric("error")
		s.logger.Warn("marshal decoded modbus payload failed", "taskId", runner.task.TaskID, "error", err)
		return
	}

	// ADR 0648 strict generation barrier under read lock:
	// Reject stale in-flight poll results before touching local_device_shadow,
	// queue_telemetry_uplink, or triggering local rules.
	s.switchMu.RLock()
	if s.CurrentGeneration() != gen || !s.isRunnerActiveLocked(runner.task.TaskID, runner) {
		s.switchMu.RUnlock()
		s.incPollMetric("stale_dropped")
		s.logger.Debug("adr0648 barrier discarded stale modbus poll response",
			"taskId", runner.task.TaskID,
			"capturedGen", gen,
			"currentGen", s.CurrentGeneration(),
		)
		return
	}

	now := s.clock.NowUTC()
	nowMs := now.UnixMilli()

	// Always update local_device_shadow regardless of PERIODIC_ON_CHANGE suppression.
	for propKey, rawVal := range decoded {
		if err := s.store.UpsertReportedShadow(ctx, runner.task.TargetSubDeviceKey, propKey, string(rawVal), nowMs); err != nil {
			s.logger.Warn("upsert reported shadow failed",
				"subDeviceKey", runner.task.TargetSubDeviceKey,
				"propertyKey", propKey,
				"error", err,
			)
		}
	}

	shouldEnqueue := true
	if runner.task.PollMode == "PERIODIC_ON_CHANGE" || runner.task.PollMode == "REALTIME" {
		if runner.hasReported && bytes.Equal(runner.lastReportedJSON, payloadBytes) {
			shouldEnqueue = false
		}
	}

	beginFrame := s.beginFrameFn
	onSnap := s.onSnapshot
	filterFn := s.filterFn
	wasBypassedFn := s.wasBypassedFn
	s.switchMu.RUnlock()

	frameCtx := ctx
	if beginFrame != nil {
		frameCtx = beginFrame(ctx)
	}

	// 1. Local rule engine ALWAYS consumes full-frequency unfiltered raw values FIRST.
	if onSnap != nil && s.CurrentGeneration() == gen {
		onSnap(frameCtx, runner.task.TargetSubDeviceKey, decoded)
	}

	// 2. Re-verify ADR 0648 generation barrier before selective filtering and cloud enqueue.
	if shouldEnqueue {
		s.switchMu.RLock()
		if s.CurrentGeneration() != gen || !s.isRunnerActiveLocked(runner.task.TaskID, runner) {
			s.switchMu.RUnlock()
			s.incPollMetric("stale_dropped")
			return
		}
		toUpload := decoded
		uploadBytes := payloadBytes
		if filterFn != nil {
			filtered := filterFn(frameCtx, runner.task.TargetSubDeviceKey, runner.task.ModelVersion, decoded, now)
			if len(filtered) == 0 {
				shouldEnqueue = false
				if wasBypassedFn != nil && wasBypassedFn(frameCtx, runner.task.TargetSubDeviceKey) {
					runner.hasReported = true
					runner.lastReportedJSON = append([]byte(nil), payloadBytes...)
				}
			} else {
				toUpload = filtered
				if b, mErr := json.Marshal(toUpload); mErr == nil {
					uploadBytes = b
				}
			}
		}
		if shouldEnqueue {
			mode := envelope.DeliveryModeBackfill
			if s.onlineFn != nil && s.onlineFn() {
				mode = envelope.DeliveryModeRealtime
			}
			msgID, err := envelope.NewUUIDv7At(now)
			if err != nil {
				s.switchMu.RUnlock()
				s.incPollMetric("error")
				s.logger.Error("generate uuidv7 for telemetry failed", "error", err)
				return
			}
			if _, evicted, err := s.store.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
				MessageID:    msgID,
				SubDeviceKey: runner.task.TargetSubDeviceKey,
				ModelVersion: runner.task.ModelVersion,
				OccurredAtMs: nowMs,
				DeliveryMode: mode,
				PayloadBytes: uploadBytes,
			}); err != nil {
				s.logger.Warn("enqueue telemetry failed",
					"taskId", runner.task.TaskID,
					"subDeviceKey", runner.task.TargetSubDeviceKey,
					"error", err,
				)
			} else {
				runner.hasReported = true
				runner.lastReportedJSON = append([]byte(nil), payloadBytes...)
				if evicted > 0 {
					s.logger.Warn("telemetry ring buffer evicted oldest items", "evicted", evicted)
				}
			}
		}
		s.switchMu.RUnlock()
	}

	s.incPollMetric("ok")
}

func (s *Scheduler) executeWriteTask(ctx context.Context, runner *taskRunner) {
	if s.driver == nil {
		return
	}
	gen := s.CurrentGeneration()

	writeReq, err := modbus.BuildWriteRequestFromTask(ctx, s.store, runner.task)
	if err != nil {
		s.incPollMetric("error")
		s.logger.Warn("build modbus write request failed",
			"taskId", runner.task.TaskID,
			"subDeviceKey", runner.task.TargetSubDeviceKey,
			"errorCode", api.ErrorCode(err),
			"error", err,
		)
		return
	}

	// Verify generation barrier before transmitting write on industrial bus.
	s.switchMu.RLock()
	stillValid := s.CurrentGeneration() == gen && s.isRunnerActiveLocked(runner.task.TaskID, runner)
	s.switchMu.RUnlock()
	if !stillValid {
		s.incPollMetric("stale_dropped")
		return
	}

	sig := fmt.Sprintf("%s:%d:%d:%d:%v:%v",
		writeReq.FunctionCode, writeReq.SlaveAddress, writeReq.RegisterAddress, writeReq.RegisterValue,
		writeReq.CoilValues, writeReq.RegisterValues)
	if runner.task.PollMode == "PERIODIC_ON_CHANGE" && runner.hasWritten && runner.lastWriteSig == sig {
		return
	}

	if err := s.driver.Write(ctx, writeReq); err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.incPollMetric("error")
		s.logger.Warn("modbus scheduled write failed",
			"taskId", runner.task.TaskID,
			"subDeviceKey", runner.task.TargetSubDeviceKey,
			"functionCode", writeReq.FunctionCode,
			"registerAddress", writeReq.RegisterAddress,
			"errorCode", api.ErrorCode(err),
			"error", err,
		)
		return
	}

	runner.hasWritten = true
	runner.lastWriteSig = sig
	s.incPollMetric("ok")
}

func (s *Scheduler) isRunnerActiveLocked(taskID string, runner *taskRunner) bool {
	cur, ok := s.active[taskID]
	return ok && cur == runner
}

func (s *Scheduler) incPollMetric(status string) {
	if s.metrics != nil && s.metrics.ModbusPollsTotal != nil {
		s.metrics.ModbusPollsTotal.WithLabelValues(status).Inc()
	}
}

package scheduler

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func intPtr(v int) *int       { return &v }
func strPtr(s string) *string { return &s }

type blockingMockDriver struct {
	mu           sync.Mutex
	readFn       func(ctx context.Context, req api.ReadRequest) (api.ReadResult, error)
	writeFn      func(ctx context.Context, req api.WriteRequest) error
	readCount    atomic.Int32
	writeCount   atomic.Int32
	lastWriteReq api.WriteRequest
}

func (d *blockingMockDriver) Read(ctx context.Context, req api.ReadRequest) (api.ReadResult, error) {
	d.readCount.Add(1)
	d.mu.Lock()
	fn := d.readFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return api.ReadResult{Registers: []uint16{235}}, nil
}

func (d *blockingMockDriver) Write(ctx context.Context, req api.WriteRequest) error {
	d.writeCount.Add(1)
	d.mu.Lock()
	d.lastWriteReq = req
	fn := d.writeFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return nil
}

func (d *blockingMockDriver) Close() error { return nil }

func makeReadTask(taskID, subKey, pollMode string, intervalSec *int, regAddr int) canonical.ModbusTask {
	return canonical.ModbusTask{
		TaskID:             taskID,
		DefinitionVersion:  1,
		Name:               "poll-" + subKey,
		TargetSubDeviceKey: subKey,
		SlaveAddress:       1,
		SlaveAddressSource: "EXPLICIT",
		FunctionCode:       "03",
		RegisterAddress:    regAddr,
		Quantity:           1,
		PollMode:           pollMode,
		IntervalSeconds:    intervalSec,
		ModelVersion:       "1.0.0",
		Points: []canonical.ModbusPoint{
			{PropertyKey: "temperature", DataType: "INT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.1"), Offset: strPtr("0"), RegisterOffset: 0},
		},
	}
}

// TestADR0648GenerationBarrierBlocksStaleInFlightPoll proves that when a new EDGE_MODBUS_RTU_POLL_TASKS
// configuration arrives while a slow Modbus read is still in-flight, the late response is 100% discarded
// with zero writes to queue_telemetry_uplink, local_device_shadow, or local rule callbacks.
func TestADR0648GenerationBarrierBlocksStaleInFlightPoll(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "adr0648.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	inFlightStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var snapshotCalls atomic.Int32

	drv := &blockingMockDriver{
		readFn: func(_ context.Context, _ api.ReadRequest) (api.ReadResult, error) {
			// Deliberately ignore ctx cancel to simulate a physical serial driver returning
			// an already-arriving hardware byte buffer right after config switched!
			select {
			case <-inFlightStarted:
			default:
				close(inFlightStarted)
			}
			<-releaseResponse
			return api.ReadResult{Registers: []uint16{999}}, nil
		},
	}

	metrics := observability.NewMetrics()
	sched := New(st, drv, envelope.NewClockGuard(time.Now), Options{
		OnlineFn: func() bool { return false },
		OnSnapshot: func(_ context.Context, _ string, _ map[string]json.RawMessage) {
			snapshotCalls.Add(1)
		},
		Metrics: metrics,
	})

	taskV1 := makeReadTask("01920000-0000-7000-8000-000000000001", "sub-stale", "PERIODIC", intPtr(60), 0)
	if err := sched.ApplyTasks([]canonical.ModbusTask{taskV1}); err != nil {
		t.Fatalf("ApplyTasks v1: %v", err)
	}
	gen1 := sched.CurrentGeneration()
	sched.Start(ctx)
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		sched.Stop(stopCtx)
	}()

	// Wait until slow in-flight Modbus read is actively blocked inside the slave.
	select {
	case <-inFlightStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight poll to start")
	}

	// Hot-reload empty task set (v2) BEFORE the in-flight response returns!
	if err := sched.ApplyTasks(nil); err != nil {
		t.Fatalf("ApplyTasks v2 (empty): %v", err)
	}
	if sched.CurrentGeneration() <= gen1 {
		t.Fatalf("expected generation > %d, got %d", gen1, sched.CurrentGeneration())
	}

	// Now unblock the stale in-flight response from the slow slave.
	close(releaseResponse)
	time.Sleep(80 * time.Millisecond)

	// Assert ZERO writes to queue_telemetry_uplink, ZERO writes to local_device_shadow, ZERO rule callbacks!
	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TelemetryPendingCount != 0 {
		t.Fatalf("ADR 0648 barrier violated: stale poll wrote %d rows to queue_telemetry_uplink", stats.TelemetryPendingCount)
	}
	shadow, err := st.GetDeviceShadow(ctx, "sub-stale")
	if err != nil {
		t.Fatalf("GetDeviceShadow: %v", err)
	}
	if len(shadow) != 0 {
		t.Fatalf("ADR 0648 barrier violated: stale poll polluted local_device_shadow: %+v", shadow)
	}
	if snapshotCalls.Load() != 0 {
		t.Fatalf("ADR 0648 barrier violated: stale poll triggered %d snapshot callbacks", snapshotCalls.Load())
	}
}

func TestSchedulerIncrementalDiffOnChangeRealtimeFloorAndDeliveryModes(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "sched.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	var regVal atomic.Uint32
	regVal.Store(250) // 25.0
	var online atomic.Bool
	online.Store(false) // Start OFFLINE -> BACKFILL

	var pollTimesMu sync.Mutex
	var pollTimes []time.Time
	drv := &blockingMockDriver{
		readFn: func(_ context.Context, _ api.ReadRequest) (api.ReadResult, error) {
			pollTimesMu.Lock()
			pollTimes = append(pollTimes, time.Now())
			pollTimesMu.Unlock()
			return api.ReadResult{Registers: []uint16{uint16(regVal.Load())}}, nil
		},
	}

	// Deliberately pass 10ms to verify hard >= 200ms floor clamping!
	sched := New(st, drv, envelope.NewClockGuard(time.Now), Options{
		RealtimeInterval: 10 * time.Millisecond,
		OnlineFn:         func() bool { return online.Load() },
	})

	taskA := makeReadTask("01920000-0000-7000-8000-000000000011", "sub-rt", "REALTIME", nil, 0)
	taskB := makeReadTask("01920000-0000-7000-8000-000000000012", "sub-b", "PERIODIC_ON_CHANGE", intPtr(60), 1)
	if err := sched.ApplyTasks([]canonical.ModbusTask{taskA, taskB}); err != nil {
		t.Fatalf("ApplyTasks: %v", err)
	}
	sched.Start(ctx)
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		sched.Stop(stopCtx)
	}()

	// Wait for 3 REALTIME polls (~450ms) with static register value 250.
	time.Sleep(480 * time.Millisecond)

	// First poll of taskA (BACKFILL) + first poll of taskB (BACKFILL) = 2 items (no duplicates while value unchanged!).
	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.BackfillPendingCount != 2 || stats.RealtimePendingCount != 0 {
		t.Fatalf("expected 2 BACKFILL and 0 REALTIME while offline & static, got backfill=%d realtime=%d",
			stats.BackfillPendingCount, stats.RealtimePendingCount)
	}

	// Verify REALTIME interval hard floor >= 200ms (with small 20ms OS timer jitter margin).
	pollTimesMu.Lock()
	if len(pollTimes) >= 4 {
		// Note: first 2 polls are immediate polls of taskA and taskB; subsequent polls are taskA REALTIME ticks.
		gap := pollTimes[len(pollTimes)-1].Sub(pollTimes[len(pollTimes)-2])
		if gap < 180*time.Millisecond {
			t.Errorf("REALTIME poll interval violated 200ms floor: gap=%v", gap)
		}
	}
	pollTimesMu.Unlock()

	// Switch online AND mutate register value to 265 (26.5) -> must enqueue as REALTIME!
	online.Store(true)
	regVal.Store(265)
	time.Sleep(280 * time.Millisecond)

	stats, err = st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats after change: %v", err)
	}
	if stats.RealtimePendingCount < 1 {
		t.Fatalf("expected >= 1 REALTIME telemetry after going online and value change, got %+v", stats)
	}

	// Verify local_device_shadow reflects latest value 26.5.
	shadow, err := st.GetDeviceShadow(ctx, "sub-rt")
	if err != nil || len(shadow) != 1 || shadow[0].ReportedJSON == nil || *shadow[0].ReportedJSON != "26.5" {
		t.Fatalf("unexpected local shadow: %+v err=%v", shadow, err)
	}

	// Incremental diff: keep taskA unchanged, remove taskB -> taskCount drops from 2 to 1.
	if err := sched.ApplyTasks([]canonical.ModbusTask{taskA}); err != nil {
		t.Fatalf("ApplyTasks incremental diff: %v", err)
	}
	if sched.ActiveTaskCount() != 1 || sched.ActiveTaskIDs()[0] != taskA.TaskID {
		t.Fatalf("unexpected active tasks after diff: %v", sched.ActiveTaskIDs())
	}
}

func TestSchedulerDynamicWriteTask(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "write.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer st.Close()

	// Seed dynamic register address in local_device_shadow.
	_ = st.UpsertReportedShadow(ctx, "plc-01", "target_reg", "42", time.Now().UTC().UnixMilli())

	drv := &blockingMockDriver{}
	sched := New(st, drv, envelope.NewClockGuard(time.Now), Options{})

	writeTask := canonical.ModbusTask{
		TaskID:                     "01920000-0000-7000-8000-000000000020",
		DefinitionVersion:          1,
		Name:                       "dynamic-write",
		TargetSubDeviceKey:         "plc-01",
		SlaveAddress:               3,
		SlaveAddressSource:         "EXPLICIT",
		FunctionCode:               "06",
		RegisterAddress:            0,
		Quantity:                   1,
		PollMode:                   "PERIODIC",
		IntervalSeconds:            intPtr(60),
		ModelVersion:               "1.0.0",
		RegisterValue:              intPtr(777),
		RegisterAddressPropertyKey: strPtr("target_reg"),
	}
	if err := sched.ApplyTasks([]canonical.ModbusTask{writeTask}); err != nil {
		t.Fatalf("ApplyTasks write: %v", err)
	}
	sched.Start(ctx)
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		sched.Stop(stopCtx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for drv.writeCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if drv.writeCount.Load() < 1 {
		t.Fatal("expected scheduled write task to execute immediately")
	}
	drv.mu.Lock()
	gotReq := drv.lastWriteReq
	drv.mu.Unlock()
	if gotReq.SlaveAddress != 3 || gotReq.FunctionCode != "06" || gotReq.RegisterAddress != 42 || gotReq.RegisterValue != 777 {
		t.Fatalf("unexpected write request: %+v", gotReq)
	}
}

package api

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

type stubClient struct {
	failRead  atomic.Bool
	failWrite atomic.Bool
	closed    atomic.Bool
	reads     atomic.Int32
	writes    atomic.Int32
}

func (s *stubClient) Read(_ context.Context, req ReadRequest) (ReadResult, error) {
	s.reads.Add(1)
	if s.failRead.Load() {
		return ReadResult{}, &ModbusError{Code: ErrCodeTimeout, BusID: req.BusID, Message: "read timeout"}
	}
	return ReadResult{Registers: []uint16{123}}, nil
}

func (s *stubClient) Write(_ context.Context, req WriteRequest) error {
	s.writes.Add(1)
	if s.failWrite.Load() {
		return &ModbusError{Code: ErrCodeException, ExceptionCode: 0x02, BusID: req.BusID, Message: "illegal address"}
	}
	return nil
}

func (s *stubClient) Close() error {
	s.closed.Store(true)
	return nil
}

func TestDriverManagerRoutingHealthAndConcurrentErrors(t *testing.T) {
	var obsCount atomic.Uint64
	dm := NewDriverManager(func(_, _ string) {
		obsCount.Add(1)
	})

	// Empty manager reports MODBUS_DRIVER_NOT_CONFIGURED and increments error count.
	if _, err := dm.Read(context.Background(), ReadRequest{SlaveAddress: 1, FunctionCode: "03", Quantity: 1}); ErrorCode(err) != ErrCodeDriverNotConfigured {
		t.Fatalf("expected MODBUS_DRIVER_NOT_CONFIGURED, got %v", err)
	}
	if dm.BusErrorCount() != 1 || obsCount.Load() != 1 {
		t.Fatalf("expected error count 1, got count=%d obs=%d", dm.BusErrorCount(), obsCount.Load())
	}

	rtu := &stubClient{}
	tcp := &stubClient{}
	if err := dm.Register("rs485-0", KindModbusRTU, "/dev/null", rtu); err != nil {
		t.Fatalf("Register rtu: %v", err)
	}
	if err := dm.Register("plc-1", KindModbusTCP, "127.0.0.1:502", tcp); err != nil {
		t.Fatalf("Register tcp: %v", err)
	}
	if err := dm.BindSubDevice("sub-tcp", "plc-1"); err != nil {
		t.Fatalf("BindSubDevice: %v", err)
	}

	// Default routes to first registered bus (rs485-0).
	res, err := dm.Read(context.Background(), ReadRequest{TargetSubDeviceKey: "sub-rtu", SlaveAddress: 1, FunctionCode: "03", Quantity: 1})
	if err != nil || res.BusID != "rs485-0" {
		t.Fatalf("expected rs485-0 route, got res=%+v err=%v", res, err)
	}
	// Bound sub-device routes to plc-1.
	res, err = dm.Read(context.Background(), ReadRequest{TargetSubDeviceKey: "sub-tcp", SlaveAddress: 1, FunctionCode: "03", Quantity: 1})
	if err != nil || res.BusID != "plc-1" {
		t.Fatalf("expected plc-1 route, got res=%+v err=%v", res, err)
	}
	// Explicit BusID overrides sub-device binding.
	res, err = dm.Read(context.Background(), ReadRequest{BusID: "rs485-0", TargetSubDeviceKey: "sub-tcp", SlaveAddress: 1, FunctionCode: "03", Quantity: 1})
	if err != nil || res.BusID != "rs485-0" {
		t.Fatalf("expected explicit rs485-0 route, got res=%+v err=%v", res, err)
	}

	// Concurrent errors are counted accurately without races.
	tcp.failWrite.Store(true)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := dm.Write(context.Background(), WriteRequest{
				BusID: "plc-1", SlaveAddress: 1, FunctionCode: "05", RegisterValue: 0xFF00, Quantity: 1,
			})
			var me *ModbusError
			if !errors.As(err, &me) || me.Code != ErrCodeException || me.ExceptionCode != 0x02 {
				t.Errorf("unexpected write error: %v", err)
			}
		}()
	}
	wg.Wait()

	if dm.BusErrorCount() != 21 || obsCount.Load() != 21 {
		t.Fatalf("expected 21 total errors, got count=%d obs=%d", dm.BusErrorCount(), obsCount.Load())
	}

	health := dm.Health()
	if len(health) != 2 || health[0].ID != "rs485-0" || !health[0].Healthy || health[1].ID != "plc-1" || health[1].Healthy || health[1].ErrorCount != 20 {
		t.Fatalf("unexpected health snapshot: %+v", health)
	}

	if err := dm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !rtu.closed.Load() || !tcp.closed.Load() {
		t.Fatal("expected all registered clients to be closed")
	}
	// Close is idempotent.
	if err := dm.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

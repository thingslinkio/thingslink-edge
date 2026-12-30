package api

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

type fakeConnector struct {
	id        string
	typ       string
	gen       uint64
	emit      SampleHandler
	stopped   atomic.Bool
	writtenMu sync.Mutex
	written   []WriteCommand
}

func (f *fakeConnector) ID() string   { return f.id }
func (f *fakeConnector) Type() string { return f.typ }
func (f *fakeConnector) Start(_ context.Context, gen uint64, emit SampleHandler) error {
	f.gen = gen
	f.emit = emit
	return nil
}
func (f *fakeConnector) Write(_ context.Context, cmd WriteCommand) error {
	f.writtenMu.Lock()
	f.written = append(f.written, cmd)
	f.writtenMu.Unlock()
	return nil
}
func (f *fakeConnector) Stop(_ context.Context) error {
	f.stopped.Store(true)
	return nil
}
func (f *fakeConnector) Health() ConnectorHealth {
	return ConnectorHealth{ID: f.id, Type: f.typ, Running: !f.stopped.Load()}
}

func TestConnectorHubHotReloadStaleDropAndWriteRouting(t *testing.T) {
	var created []*fakeConnector
	var samples []PointSample
	var mu sync.Mutex

	hub := NewConnectorHub(
		func(cfg canonical.Connector, _ func(string)) (Connector, error) {
			fc := &fakeConnector{id: cfg.ConnectorID, typ: cfg.ConnectorType}
			created = append(created, fc)
			return fc, nil
		},
		func(_ context.Context, s PointSample) {
			mu.Lock()
			samples = append(samples, s)
			mu.Unlock()
		},
		ConnectorHubMetrics{},
		nil,
	)

	ctx := context.Background()
	if err := hub.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	mode := "POLL"
	url := "http://127.0.0.1:8080/data"
	c1 := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000001",
		ConnectorType:     "HTTP_REST",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "c1",
		PollIntervalMs:    1000,
		Endpoint:          canonical.ConnectorEndpoint{Mode: &mode, URL: &url},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "sub_01",
			PropertyKey:  "setpoint",
			Writable:     true,
		}},
	}
	if err := hub.ApplyConnectors(ctx, []canonical.Connector{c1}); err != nil {
		t.Fatalf("ApplyConnectors v1: %v", err)
	}
	if hub.ActiveCount() != 1 || !hub.HasWritable("sub_01", "setpoint") {
		t.Fatalf("expected 1 active writable connector")
	}
	firstConn := created[0]

	// Route write command.
	if err := hub.Write(ctx, WriteCommand{
		SubDeviceKey: "sub_01",
		PropertyKey:  "setpoint",
		Value:        json.RawMessage(`42`),
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if len(firstConn.written) != 1 {
		t.Fatalf("expected write routed to connector 1")
	}

	// Emit valid sample under gen 1.
	firstConn.emit(ctx, PointSample{
		ConnectorID:   firstConn.id,
		ConnectorType: firstConn.typ,
		SubDeviceKey:  "sub_01",
		ModelVersion:  "1.0.0",
		Properties:    map[string]json.RawMessage{"setpoint": json.RawMessage(`42`), "tenantId": json.RawMessage(`"forged"`)},
		ObservedAt:    time.Now(),
		Generation:    firstConn.gen,
	})

	// Hot reload to v2 -> first connector must be stopped, stale gen 1 sample dropped.
	c2 := c1
	c2.DefinitionVersion = 2
	if err := hub.ApplyConnectors(ctx, []canonical.Connector{c2}); err != nil {
		t.Fatalf("ApplyConnectors v2: %v", err)
	}
	if !firstConn.stopped.Load() {
		t.Fatal("expected previous generation connector to be stopped")
	}
	firstConn.emit(ctx, PointSample{
		ConnectorID:   firstConn.id,
		ConnectorType: firstConn.typ,
		SubDeviceKey:  "sub_01",
		Properties:    map[string]json.RawMessage{"setpoint": json.RawMessage(`999`)},
		ObservedAt:    time.Now(),
		Generation:    firstConn.gen, // stale!
	})

	mu.Lock()
	defer mu.Unlock()
	if len(samples) != 1 {
		t.Fatalf("expected exactly 1 sample (stale gen dropped), got %d", len(samples))
	}
	if _, leaked := samples[0].Properties["tenantId"]; leaked {
		t.Fatal("reserved identity key tenantId must be stripped")
	}
}

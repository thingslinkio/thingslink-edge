package tsl

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func sampleTSLSnapshots() (envelope.TopologySnapshot, envelope.ThingModelsSnapshot) {
	topo := envelope.TopologySnapshot{
		GatewayID:        "gw-1",
		TopologyRevision: "rev-1",
		SubDevices: []envelope.TopologySubDeviceItem{
			{
				SubDeviceID:  "sd-1",
				SubDeviceKey: "esp32-01",
				DeviceTypeID: "dt-hvac",
				ModelVersion: "1.0.0",
				Enabled:      true,
			},
		},
	}
	models := envelope.ThingModelsSnapshot{
		GatewayID: "gw-1",
		Models: []envelope.ThingModelSchemaItem{
			{
				DeviceTypeID: "dt-hvac",
				TypeKey:      "hvac",
				ModelVersion: "1.0.0",
				SchemaDigest: "sha256:abc",
				Properties: []envelope.ThingModelPropertyItem{
					{Identifier: "temp", DataType: "DOUBLE", AccessMode: "R", Specs: map[string]any{"minimum": -40.0, "maximum": 120.0}},
					{Identifier: "rpm", DataType: "INT", AccessMode: "R", Specs: map[string]any{"min": 0.0, "max": 6000.0}},
					{Identifier: "running", DataType: "BOOL", AccessMode: "RW"},
					{Identifier: "relay", DataType: "SWITCH", AccessMode: "RW"},
					{Identifier: "mode", DataType: "ENUM", AccessMode: "RW", Specs: map[string]any{"enum": []any{"AUTO", "COOL", "HEAT"}}},
					{Identifier: "label", DataType: "STRING", AccessMode: "R", Specs: map[string]any{"maxLength": 16.0}},
				},
			},
		},
	}
	return topo, models
}

func TestValidatorDropInvalidFieldsAndStrictModes(t *testing.T) {
	topo, models := sampleTSLSnapshots()

	var violations []Violation
	dropVal := New(nil, Options{
		Enabled: true,
		Mode:    config.TSLModeDropInvalidFields,
		OnViolation: func(v Violation) {
			violations = append(violations, v)
		},
	})
	dropVal.ApplyTopologySnapshot(topo)
	dropVal.ApplyThingModelsSnapshot(models)

	// 1. All valid properties pass cleanly.
	good := map[string]json.RawMessage{
		"temp":    json.RawMessage(`24.5`),
		"rpm":     json.RawMessage(`1500`),
		"running": json.RawMessage(`true`),
		"relay":   json.RawMessage(`1`),
		"mode":    json.RawMessage(`"COOL"`),
		"label":   json.RawMessage(`"zone-a"`),
	}
	out, vios := dropVal.Validate("esp32-01", good)
	if len(vios) != 0 || len(out) != len(good) {
		t.Fatalf("expected all valid properties to pass, got out=%d vios=%+v", len(out), vios)
	}

	// 2. Mixed valid + out-of-range/wrong-type/bad-enum in drop_invalid_fields mode.
	mixed := map[string]json.RawMessage{
		"temp":    json.RawMessage(`999.9`),       // > 120
		"rpm":     json.RawMessage(`12.5`),        // fractional for INT
		"running": json.RawMessage(`"yes"`),       // string for BOOL
		"relay":   json.RawMessage(`2`),           // invalid SWITCH
		"mode":    json.RawMessage(`"TURBO"`),     // not in ENUM
		"label":   json.RawMessage(`"ok-string"`), // valid
	}
	out, vios = dropVal.Validate("esp32-01", mixed)
	if len(vios) != 5 {
		t.Fatalf("expected 5 violations, got %d: %+v", len(vios), vios)
	}
	if len(out) != 1 || string(out["label"]) != `"ok-string"` {
		t.Fatalf("expected only valid label to remain, got %+v", out)
	}
	if len(violations) != 5 {
		t.Fatalf("expected callback invoked 5 times, got %d", len(violations))
	}

	// 3. Strict mode rejects entire frame if any property is invalid.
	strictVal := New(nil, Options{Enabled: true, Mode: config.TSLModeStrict})
	strictVal.ApplyTopologySnapshot(topo)
	strictVal.ApplyThingModelsSnapshot(models)
	outStrict, viosStrict := strictVal.Validate("esp32-01", mixed)
	if len(outStrict) != 0 || len(viosStrict) != 5 {
		t.Fatalf("strict mode must drop entire frame on violation, got out=%+v vios=%d", outStrict, len(viosStrict))
	}

	// 4. Unknown sub-device passes through gracefully for L1/L2-A/L2-B backward compatibility.
	pass, viosPass := strictVal.Validate("unregistered-dev", map[string]json.RawMessage{"temp": json.RawMessage(`999`)})
	if len(viosPass) != 0 || len(pass) != 1 {
		t.Fatalf("expected graceful pass-through for sub-device without cached model")
	}
}

func TestValidatorColdStartHydrationFromSQLite(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "edge.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	topo, models := sampleTSLSnapshots()
	if err := st.ReplaceTopologyCache(ctx, topo.TopologyRevision, "etag-1", []sqlite.TopologySubDeviceRow{
		{SubDeviceKey: "esp32-01", SubDeviceID: "sd-1", DeviceTypeID: "dt-hvac", ModelVersion: "1.0.0", Enabled: true},
	}, nil); err != nil {
		t.Fatalf("ReplaceTopologyCache: %v", err)
	}
	rawModel, _ := json.Marshal(models.Models[0])
	if err := st.ReplaceThingModelsCache(ctx, "etag-m1", []sqlite.ThingModelCacheRow{
		{DeviceTypeID: "dt-hvac", TypeKey: "hvac", ModelVersion: "1.0.0", SchemaDigest: "sha256:abc", SchemaJSON: string(rawModel)},
	}); err != nil {
		t.Fatalf("ReplaceThingModelsCache: %v", err)
	}

	val := New(st, Options{Enabled: true, Mode: config.TSLModeDropInvalidFields})
	if err := val.ReloadFromStore(ctx); err != nil {
		t.Fatalf("ReloadFromStore: %v", err)
	}
	out, vios := val.Validate("esp32-01", map[string]json.RawMessage{
		"temp": json.RawMessage(`-50`), // out of [-40, 120]
		"rpm":  json.RawMessage(`1000`),
	})
	if len(vios) != 1 || len(out) != 1 || string(out["rpm"]) != "1000" {
		t.Fatalf("unexpected cold-start validation result: out=%+v vios=%+v", out, vios)
	}
}

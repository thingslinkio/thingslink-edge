package tsl

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"strings"
	"sync"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// Violation describes one property that failed local immutable TSL validation.
type Violation struct {
	SubDeviceKey string
	PropertyKey  string
	Reason       string
}

// Options configures the local immutable TSL validator.
type Options struct {
	Enabled     bool
	Mode        string // "drop_invalid_fields" (default) | "strict"
	OnViolation func(v Violation)
	Logger      *slog.Logger
}

type subDeviceBinding struct {
	DeviceTypeID string
	ModelVersion string
}

type compiledModel struct {
	DeviceTypeID string
	ModelVersion string
	Properties   map[string]envelope.ThingModelPropertyItem
}

// Validator validates sub-device telemetry properties locally against cached immutable
// thing-model schemas pulled from GET /device-access/v1/edge/snapshots/thing-models (ADR 0830).
type Validator struct {
	store       *sqlite.Store
	enabled     bool
	mode        string
	onViolation func(v Violation)
	logger      *slog.Logger

	mu       sync.RWMutex
	bindings map[string]subDeviceBinding // subDeviceKey -> (deviceTypeID, modelVersion)
	models   map[string]compiledModel    // deviceTypeID+"\x00"+modelVersion -> compiledModel
}

// New constructs a local immutable TSL Validator.
func New(store *sqlite.Store, opts Options) *Validator {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode != config.TSLModeStrict {
		mode = config.TSLModeDropInvalidFields
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Validator{
		store:       store,
		enabled:     opts.Enabled,
		mode:        mode,
		onViolation: opts.OnViolation,
		logger:      logger,
		bindings:    make(map[string]subDeviceBinding),
		models:      make(map[string]compiledModel),
	}
}

// Enabled reports whether local TSL validation is active.
func (v *Validator) Enabled() bool {
	return v != nil && v.enabled
}

// ReloadFromStore hydrates both topology sub-device bindings and thing-model schemas from SQLite.
func (v *Validator) ReloadFromStore(ctx context.Context) error {
	if v == nil || v.store == nil {
		return nil
	}
	subs, err := v.store.ListTopologySubDevices(ctx)
	if err != nil {
		return fmt.Errorf("list topology cache: %w", err)
	}
	models, err := v.store.ListThingModelsCache(ctx)
	if err != nil {
		return fmt.Errorf("list thing models cache: %w", err)
	}

	nextBindings := make(map[string]subDeviceBinding, len(subs))
	for _, s := range subs {
		if s.SubDeviceKey != "" && s.DeviceTypeID != "" && s.ModelVersion != "" {
			nextBindings[s.SubDeviceKey] = subDeviceBinding{
				DeviceTypeID: s.DeviceTypeID,
				ModelVersion: s.ModelVersion,
			}
		}
	}

	nextModels := make(map[string]compiledModel, len(models))
	for _, m := range models {
		var item envelope.ThingModelSchemaItem
		if err := json.Unmarshal([]byte(m.SchemaJSON), &item); err != nil {
			v.logger.Warn("skipping malformed cached thing model schema",
				"deviceTypeId", m.DeviceTypeID, "modelVersion", m.ModelVersion, "error", err)
			continue
		}
		propMap := make(map[string]envelope.ThingModelPropertyItem, len(item.Properties))
		for _, p := range item.Properties {
			if p.Identifier != "" {
				propMap[p.Identifier] = p
			}
		}
		nextModels[modelKey(m.DeviceTypeID, m.ModelVersion)] = compiledModel{
			DeviceTypeID: m.DeviceTypeID,
			ModelVersion: m.ModelVersion,
			Properties:   propMap,
		}
	}

	v.mu.Lock()
	v.bindings = nextBindings
	v.models = nextModels
	v.mu.Unlock()
	return nil
}

// ApplyTopologySnapshot updates in-memory sub-device bindings from a fresh topology snapshot.
func (v *Validator) ApplyTopologySnapshot(snap envelope.TopologySnapshot) {
	if v == nil {
		return
	}
	nextBindings := make(map[string]subDeviceBinding, len(snap.SubDevices))
	for _, sd := range snap.SubDevices {
		if sd.SubDeviceKey != "" && sd.DeviceTypeID != "" && sd.ModelVersion != "" {
			nextBindings[sd.SubDeviceKey] = subDeviceBinding{
				DeviceTypeID: sd.DeviceTypeID,
				ModelVersion: sd.ModelVersion,
			}
		}
	}
	v.mu.Lock()
	v.bindings = nextBindings
	v.mu.Unlock()
}

// ApplyThingModelsSnapshot updates in-memory compiled models from a fresh thing-models snapshot.
func (v *Validator) ApplyThingModelsSnapshot(snap envelope.ThingModelsSnapshot) {
	if v == nil {
		return
	}
	nextModels := make(map[string]compiledModel, len(snap.Models))
	for _, item := range snap.Models {
		propMap := make(map[string]envelope.ThingModelPropertyItem, len(item.Properties))
		for _, p := range item.Properties {
			if p.Identifier != "" {
				propMap[p.Identifier] = p
			}
		}
		nextModels[modelKey(item.DeviceTypeID, item.ModelVersion)] = compiledModel{
			DeviceTypeID: item.DeviceTypeID,
			ModelVersion: item.ModelVersion,
			Properties:   propMap,
		}
	}
	v.mu.Lock()
	v.models = nextModels
	v.mu.Unlock()
}

// Validate checks props for subDeviceKey against its cached immutable thing model.
// If disabled or no cached schema exists for the sub-device, props pass through unchanged.
// In "strict" mode, any single violation rejects the whole frame (returns nil map).
// In "drop_invalid_fields" mode, invalid properties are removed while valid properties continue.
func (v *Validator) Validate(subDeviceKey string, props map[string]json.RawMessage) (map[string]json.RawMessage, []Violation) {
	if v == nil || !v.enabled || len(props) == 0 {
		return props, nil
	}

	v.mu.RLock()
	bind, hasBind := v.bindings[subDeviceKey]
	var model compiledModel
	var hasModel bool
	if hasBind {
		model, hasModel = v.models[modelKey(bind.DeviceTypeID, bind.ModelVersion)]
	}
	v.mu.RUnlock()

	if !hasBind || !hasModel || len(model.Properties) == 0 {
		return props, nil
	}

	valid := make(map[string]json.RawMessage, len(props))
	var violations []Violation

	for key, raw := range props {
		spec, defined := model.Properties[key]
		if !defined {
			valid[key] = raw
			continue
		}
		if err := validatePropertyValue(spec, raw); err != nil {
			vio := Violation{
				SubDeviceKey: subDeviceKey,
				PropertyKey:  key,
				Reason:       err.Error(),
			}
			violations = append(violations, vio)
			if v.onViolation != nil {
				v.onViolation(vio)
			}
			continue
		}
		valid[key] = raw
	}

	if len(violations) > 0 && v.mode == config.TSLModeStrict {
		return nil, violations
	}
	return valid, violations
}

func validatePropertyValue(spec envelope.ThingModelPropertyItem, raw json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return fmt.Errorf("property %q value must not be null or empty", spec.Identifier)
	}

	dt := strings.ToUpper(strings.TrimSpace(spec.DataType))
	switch dt {
	case "INT", "INTEGER", "LONG":
		rat, err := parseStrictJSONNumber(trimmed)
		if err != nil {
			return fmt.Errorf("property %q expects integer: %w", spec.Identifier, err)
		}
		if !rat.IsInt() {
			return fmt.Errorf("property %q expects integer, got fractional value %s", spec.Identifier, trimmed)
		}
		return checkNumericBounds(spec, rat)

	case "FLOAT", "DOUBLE", "NUMBER", "DECIMAL":
		rat, err := parseStrictJSONNumber(trimmed)
		if err != nil {
			return fmt.Errorf("property %q expects number: %w", spec.Identifier, err)
		}
		return checkNumericBounds(spec, rat)

	case "BOOL", "BOOLEAN":
		if trimmed != "true" && trimmed != "false" {
			return fmt.Errorf("property %q expects boolean", spec.Identifier)
		}
		return nil

	case "SWITCH":
		if trimmed == "true" || trimmed == "false" {
			return nil
		}
		// Allow 0/1 when switch encoding permits numeric switch representation.
		if trimmed == "0" || trimmed == "1" {
			return nil
		}
		return fmt.Errorf("property %q expects switch boolean or 0/1", spec.Identifier)

	case "STRING", "TEXT":
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("property %q expects string", spec.Identifier)
		}
		if maxLen, ok := extractIntSpec(spec.Specs, "maxLength", "length"); ok && maxLen > 0 {
			if len([]rune(s)) > maxLen {
				return fmt.Errorf("property %q length exceeds maxLength %d", spec.Identifier, maxLen)
			}
		}
		return nil

	case "ENUM":
		return validateEnumValue(spec, raw, trimmed)

	default:
		// Unknown custom dataType: reject non-JSON only.
		var anyVal any
		if err := json.Unmarshal(raw, &anyVal); err != nil {
			return fmt.Errorf("property %q invalid JSON: %w", spec.Identifier, err)
		}
		return nil
	}
}

func parseStrictJSONNumber(trimmed string) (*big.Rat, error) {
	if trimmed == "" || (trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9')) {
		return nil, fmt.Errorf("not a JSON number literal")
	}
	var f float64
	if err := json.Unmarshal([]byte(trimmed), &f); err != nil {
		return nil, err
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, fmt.Errorf("number must be finite")
	}
	rat, ok := new(big.Rat).SetString(trimmed)
	if !ok {
		return nil, fmt.Errorf("unparseable numeric literal")
	}
	return rat, nil
}

func checkNumericBounds(spec envelope.ThingModelPropertyItem, actual *big.Rat) error {
	if spec.Specs == nil {
		return nil
	}
	if minRat, ok := extractRatSpec(spec.Specs, "minimum", "min"); ok {
		if actual.Cmp(minRat) < 0 {
			return fmt.Errorf("property %q value below minimum %s", spec.Identifier, minRat.FloatString(6))
		}
	}
	if maxRat, ok := extractRatSpec(spec.Specs, "maximum", "max"); ok {
		if actual.Cmp(maxRat) > 0 {
			return fmt.Errorf("property %q value exceeds maximum %s", spec.Identifier, maxRat.FloatString(6))
		}
	}
	return nil
}

func validateEnumValue(spec envelope.ThingModelPropertyItem, raw json.RawMessage, trimmed string) error {
	allowed := extractEnumValues(spec.Specs)
	if len(allowed) == 0 {
		// No enum constraint defined; require scalar string or integer.
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return nil
		}
		if rat, err := parseStrictJSONNumber(trimmed); err == nil && rat.IsInt() {
			return nil
		}
		return fmt.Errorf("property %q expects enum scalar", spec.Identifier)
	}

	var candidate string
	if err := json.Unmarshal(raw, &candidate); err == nil {
		if _, ok := allowed[candidate]; ok {
			return nil
		}
		return fmt.Errorf("property %q value %q not in enum allowlist", spec.Identifier, candidate)
	}
	if rat, err := parseStrictJSONNumber(trimmed); err == nil && rat.IsInt() {
		intStr := rat.Num().String()
		if _, ok := allowed[intStr]; ok {
			return nil
		}
		return fmt.Errorf("property %q value %s not in enum allowlist", spec.Identifier, intStr)
	}
	return fmt.Errorf("property %q expects string or integer enum value", spec.Identifier)
}

func extractEnumValues(specs map[string]any) map[string]struct{} {
	if len(specs) == 0 {
		return nil
	}
	out := make(map[string]struct{})
	for _, key := range []string{"enum", "values", "options"} {
		v, exists := specs[key]
		if !exists || v == nil {
			continue
		}
		switch typed := v.(type) {
		case []any:
			for _, elem := range typed {
				switch e := elem.(type) {
				case string:
					out[e] = struct{}{}
				case float64:
					if !math.IsNaN(e) && !math.IsInf(e, 0) && math.Trunc(e) == e {
						out[fmt.Sprintf("%.0f", e)] = struct{}{}
					}
				case map[string]any:
					if val, ok := e["value"]; ok {
						out[fmt.Sprint(val)] = struct{}{}
					} else if code, ok := e["code"]; ok {
						out[fmt.Sprint(code)] = struct{}{}
					}
				}
			}
		case map[string]any:
			for k := range typed {
				out[k] = struct{}{}
			}
		}
	}
	return out
}

func extractRatSpec(specs map[string]any, keys ...string) (*big.Rat, bool) {
	for _, k := range keys {
		v, ok := specs[k]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case float64:
			if math.IsNaN(n) || math.IsInf(n, 0) {
				continue
			}
			r := new(big.Rat).SetFloat64(n)
			if r != nil {
				return r, true
			}
		case string:
			if r, ok := new(big.Rat).SetString(strings.TrimSpace(n)); ok {
				return r, true
			}
		case json.Number:
			if r, ok := new(big.Rat).SetString(strings.TrimSpace(n.String())); ok {
				return r, true
			}
		}
	}
	return nil, false
}

func extractIntSpec(specs map[string]any, keys ...string) (int, bool) {
	r, ok := extractRatSpec(specs, keys...)
	if !ok || !r.IsInt() {
		return 0, false
	}
	return int(r.Num().Int64()), true
}

func modelKey(deviceTypeID, modelVersion string) string {
	return deviceTypeID + "\x00" + modelVersion
}

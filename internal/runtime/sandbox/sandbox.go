package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

const (
	EngineWASM = "wasm"
	EngineJS   = "js"

	ResultOK       = "ok"
	ResultTimeout  = "timeout"
	ResultError    = "error"
	ResultRejected = "rejected"

	DefaultMaxModuleBytes    = 4 * 1024 * 1024 // 4 MiB
	DefaultMaxMemoryPages    = 256             // 16 MiB (256 * 64 KiB)
	DefaultMaxOutputBytes    = 65536           // 64 KiB
	DefaultTimeoutMs         = 100
	MinTimeoutMs             = 50
	MaxTimeoutMs             = 500
	DefaultMaxCallStackDepth = 64
	MaxJSScriptBytes         = 262144 // 256 KiB
)

var (
	// ErrTimeout indicates the sandboxed codec exceeded its execution deadline.
	ErrTimeout = errors.New("sandbox execution timed out")
	// ErrDisabled indicates the requested sandbox engine is disabled by configuration.
	ErrDisabled = errors.New("sandbox engine is disabled")
	// ErrOutputRejected indicates decoded output violated security/size/type constraints.
	ErrOutputRejected = errors.New("sandbox output rejected")
)

// reservedIdentityKeys enforces ADR 0017: user codecs may ONLY transform payload properties
// and MUST NEVER forge any of the 12 envelope identity keys or gateway/device routing keys.
var reservedIdentityKeys = map[string]struct{}{
	// ADR 0017 12 canonical envelope identity fields:
	"messageid":    {},
	"tenantid":     {},
	"projectid":    {},
	"deviceid":     {},
	"gatewayid":    {},
	"protocol":     {},
	"direction":    {},
	"type":         {},
	"modelversion": {},
	"occurredat":   {},
	"receivedat":   {},
	"traceid":      {},
	// Additional routing/credential spoofing aliases:
	"credentialversion": {},
	"gatewaydeviceid":   {},
	"targetdeviceid":    {},
	"projectkey":        {},
	"devicekey":         {},
	"subdevicekey":      {},
}

// DecodeMeta provides read-only context passed to a codec's decode function.
type DecodeMeta struct {
	SubDeviceKey string `json:"subDeviceKey,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	Topic        string `json:"topic,omitempty"`
}

// EncodeMeta provides read-only context passed to a codec's encode function.
type EncodeMeta struct {
	SubDeviceKey string `json:"subDeviceKey,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	PropertyKey  string `json:"propertyKey,omitempty"`
}

// CodecSandbox is the unified D11 interface shared by wazero WASM and optional goja JS codecs.
type CodecSandbox interface {
	Engine() string
	Decode(ctx context.Context, raw []byte, meta DecodeMeta) (map[string]any, error)
	Encode(ctx context.Context, props map[string]any, meta EncodeMeta) ([]byte, error)
	Close(ctx context.Context) error
}

// Manager constructs and instruments D11 codec sandboxes according to config.SandboxConfig.
type Manager struct {
	cfg         config.SandboxConfig
	onExecution func(engine, result string)
}

// NewManager constructs a sandbox Manager.
func NewManager(cfg config.SandboxConfig, onExecution func(engine, result string)) *Manager {
	return &Manager{
		cfg:         cfg,
		onExecution: onExecution,
	}
}

// LoadWASM compiles and validates an untrusted WASM codec module under wazero isolation.
func (m *Manager) LoadWASM(ctx context.Context, wasmBytes []byte) (CodecSandbox, error) {
	if !m.cfg.WASM.Enabled {
		m.record(EngineWASM, ResultRejected)
		return nil, fmt.Errorf("%w: wasm sandbox disabled", ErrDisabled)
	}
	return NewWASMEngine(ctx, wasmBytes, m.cfg.WASM, m.onExecution)
}

// LoadJS compiles an optional Goja JS codec script (strictly refused unless sandbox.js.enabled=true).
func (m *Manager) LoadJS(script string) (CodecSandbox, error) {
	if !m.cfg.JS.Enabled {
		m.record(EngineJS, ResultRejected)
		return nil, fmt.Errorf("%w: js sandbox is disabled by default (use wasm or set sandbox.js.enabled=true)", ErrDisabled)
	}
	return NewJSEngine(script, m.cfg.JS, m.onExecution)
}

func (m *Manager) record(engine, result string) {
	if m != nil && m.onExecution != nil {
		m.onExecution(engine, result)
	}
}

func clampTimeout(ms int) time.Duration {
	if ms <= 0 {
		ms = DefaultTimeoutMs
	}
	if ms < MinTimeoutMs {
		ms = MinTimeoutMs
	}
	if ms > MaxTimeoutMs {
		ms = MaxTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

func effectiveMaxOutputBytes(n int) int {
	if n <= 0 || n > DefaultMaxOutputBytes {
		return DefaultMaxOutputBytes
	}
	return n
}

// SanitizeDecodedJSON parses a codec's JSON output bytes and enforces maxBytes,
// finite numeric values (no NaN/Inf), and ADR 0017 reserved identity key blocking.
func SanitizeDecodedJSON(raw []byte, maxBytes int) (map[string]any, error) {
	maxBytes = effectiveMaxOutputBytes(maxBytes)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty decoded output", ErrOutputRejected)
	}
	if len(trimmed) > maxBytes {
		return nil, fmt.Errorf("%w: output %d bytes exceeds limit %d", ErrOutputRejected, len(trimmed), maxBytes)
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: decoded output must be a valid JSON object: %v", ErrOutputRejected, err)
	}
	return ValidateDecodedMap(out, maxBytes)
}

// ValidateDecodedMap enforces ADR 0017 reserved key blocking, finite numbers (no NaN/Inf),
// and serialized byte size <= maxBytes on a decoded property map.
func ValidateDecodedMap(m map[string]any, maxBytes int) (map[string]any, error) {
	maxBytes = effectiveMaxOutputBytes(maxBytes)
	if m == nil {
		return nil, fmt.Errorf("%w: decoded output must be a JSON object", ErrOutputRejected)
	}
	for k, v := range m {
		trimmedKey := strings.TrimSpace(k)
		if trimmedKey == "" {
			return nil, fmt.Errorf("%w: property key must not be empty", ErrOutputRejected)
		}
		if _, reserved := reservedIdentityKeys[strings.ToLower(trimmedKey)]; reserved {
			return nil, fmt.Errorf("%w: forbidden ADR 0017 reserved identity key %q", ErrOutputRejected, k)
		}
		if err := validateNoNonFinite(k, v, 0); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: output is not JSON-serializable: %v", ErrOutputRejected, err)
	}
	if len(encoded) > maxBytes {
		return nil, fmt.Errorf("%w: serialized output %d bytes exceeds limit %d", ErrOutputRejected, len(encoded), maxBytes)
	}
	return m, nil
}

func validateNoNonFinite(path string, v any, depth int) error {
	if depth > 16 {
		return fmt.Errorf("%w: output nesting exceeds max depth at %q", ErrOutputRejected, path)
	}
	switch val := v.(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return fmt.Errorf("%w: non-finite number (NaN/Inf) at %q", ErrOutputRejected, path)
		}
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return fmt.Errorf("%w: non-finite number (NaN/Inf) at %q", ErrOutputRejected, path)
		}
	case map[string]any:
		for k, child := range val {
			if err := validateNoNonFinite(path+"."+k, child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for i, elem := range val {
			if err := validateNoNonFinite(fmt.Sprintf("%s[%d]", path, i), elem, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

package sandbox

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dop251/goja"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

// JSEngine executes optional pure-Go Goja JavaScript codecs (D11 / MIT).
// Disabled by default; MUST only be instantiated when sandbox.js.enabled=true.
// Enforces hard per-call vm.Interrupt timeout, call-stack depth cap, zero host I/O APIs,
// <= 64 KiB output cap, NaN/Inf rejection, and ADR 0017 reserved identity key blocking.
type JSEngine struct {
	program           *goja.Program
	timeout           time.Duration
	maxOutputBytes    int
	maxCallStackDepth int
	onExecution       func(engine, result string)
}

// NewJSEngine compiles a JS codec script when cfg.Enabled is true.
func NewJSEngine(script string, cfg config.JSSandboxConfig, onExecution func(engine, result string)) (*JSEngine, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("%w: js sandbox is disabled", ErrDisabled)
	}
	if strings.TrimSpace(script) == "" {
		return nil, fmt.Errorf("js codec script is empty")
	}
	if len(script) > MaxJSScriptBytes {
		return nil, fmt.Errorf("js codec script size %d exceeds max %d bytes", len(script), MaxJSScriptBytes)
	}
	prog, err := goja.Compile("edge-codec.js", script, true)
	if err != nil {
		return nil, fmt.Errorf("compile js codec: %w", err)
	}
	stackDepth := cfg.MaxCallStackDepth
	if stackDepth <= 0 || stackDepth > 256 {
		stackDepth = DefaultMaxCallStackDepth
	}
	return &JSEngine{
		program:           prog,
		timeout:           clampTimeout(cfg.TimeoutMs),
		maxOutputBytes:    effectiveMaxOutputBytes(cfg.MaxOutputBytes),
		maxCallStackDepth: stackDepth,
		onExecution:       onExecution,
	}, nil
}

// Engine returns "js".
func (j *JSEngine) Engine() string { return EngineJS }

// Close is a no-op since each invocation runs in an isolated ephemeral Goja VM.
func (j *JSEngine) Close(context.Context) error { return nil }

// Decode invokes the JS codec's global decode(raw, meta) function.
// raw is provided as a plain object { bytes: number[], text: string, base64: string }.
func (j *JSEngine) Decode(ctx context.Context, raw []byte, meta DecodeMeta) (map[string]any, error) {
	if len(raw) > j.maxOutputBytes {
		j.record(ResultRejected)
		return nil, fmt.Errorf("%w: input size %d exceeds limit %d", ErrOutputRejected, len(raw), j.maxOutputBytes)
	}

	vm, cleanup, timedOut := j.newGuardedVM(ctx)
	defer cleanup()

	if _, err := vm.RunProgram(j.program); err != nil {
		return nil, j.classifyError(err, timedOut)
	}
	fnVal := vm.Get("decode")
	fn, ok := goja.AssertFunction(fnVal)
	if !ok {
		j.record(ResultError)
		return nil, fmt.Errorf("js codec missing callable function decode(raw, meta)")
	}

	byteArr := make([]int, len(raw))
	for i, b := range raw {
		byteArr[i] = int(b)
	}
	rawArg := map[string]any{
		"bytes":  byteArr,
		"text":   string(raw),
		"base64": base64.StdEncoding.EncodeToString(raw),
	}
	metaArg := map[string]any{
		"subDeviceKey": meta.SubDeviceKey,
		"protocol":     meta.Protocol,
		"topic":        meta.Topic,
	}

	res, err := fn(goja.Undefined(), vm.ToValue(rawArg), vm.ToValue(metaArg))
	if err != nil {
		return nil, j.classifyError(err, timedOut)
	}
	if res == nil || goja.IsUndefined(res) || goja.IsNull(res) {
		j.record(ResultRejected)
		return nil, fmt.Errorf("%w: js decode returned null/undefined", ErrOutputRejected)
	}

	exported := res.Export()
	asMap, ok := exported.(map[string]any)
	if !ok {
		j.record(ResultRejected)
		return nil, fmt.Errorf("%w: js decode must return a plain JSON object", ErrOutputRejected)
	}

	clean, err := ValidateDecodedMap(asMap, j.maxOutputBytes)
	if err != nil {
		j.record(ResultRejected)
		return nil, err
	}
	j.record(ResultOK)
	return clean, nil
}

// Encode invokes the JS codec's global encode(props, meta) function.
// Accepts a returned string or array of byte numbers (0..255).
func (j *JSEngine) Encode(ctx context.Context, props map[string]any, meta EncodeMeta) ([]byte, error) {
	vm, cleanup, timedOut := j.newGuardedVM(ctx)
	defer cleanup()

	if _, err := vm.RunProgram(j.program); err != nil {
		return nil, j.classifyError(err, timedOut)
	}
	fnVal := vm.Get("encode")
	fn, ok := goja.AssertFunction(fnVal)
	if !ok {
		j.record(ResultError)
		return nil, fmt.Errorf("js codec missing callable function encode(props, meta)")
	}

	metaArg := map[string]any{
		"subDeviceKey": meta.SubDeviceKey,
		"protocol":     meta.Protocol,
		"propertyKey":  meta.PropertyKey,
	}
	res, err := fn(goja.Undefined(), vm.ToValue(props), vm.ToValue(metaArg))
	if err != nil {
		return nil, j.classifyError(err, timedOut)
	}
	if res == nil || goja.IsUndefined(res) || goja.IsNull(res) {
		j.record(ResultRejected)
		return nil, fmt.Errorf("%w: js encode returned null/undefined", ErrOutputRejected)
	}

	var out []byte
	switch v := res.Export().(type) {
	case string:
		out = []byte(v)
	case []byte:
		out = append([]byte(nil), v...)
	case []any:
		out = make([]byte, len(v))
		for i, item := range v {
			switch n := item.(type) {
			case int64:
				if n < 0 || n > 255 {
					j.record(ResultRejected)
					return nil, fmt.Errorf("%w: byte[%d]=%d out of 0..255", ErrOutputRejected, i, n)
				}
				out[i] = byte(n)
			case float64:
				if n < 0 || n > 255 || float64(int(n)) != n {
					j.record(ResultRejected)
					return nil, fmt.Errorf("%w: byte[%d]=%v out of 0..255", ErrOutputRejected, i, n)
				}
				out[i] = byte(int(n))
			default:
				j.record(ResultRejected)
				return nil, fmt.Errorf("%w: byte[%d] must be an integer 0..255", ErrOutputRejected, i)
			}
		}
	default:
		j.record(ResultRejected)
		return nil, fmt.Errorf("%w: js encode must return string or byte array", ErrOutputRejected)
	}

	if len(out) == 0 || len(out) > j.maxOutputBytes {
		j.record(ResultRejected)
		return nil, fmt.Errorf("%w: js encode output length %d out of 1..%d", ErrOutputRejected, len(out), j.maxOutputBytes)
	}
	j.record(ResultOK)
	return out, nil
}

func (j *JSEngine) newGuardedVM(ctx context.Context) (*goja.Runtime, func(), *atomic.Bool) {
	vm := goja.New()
	vm.SetMaxCallStackSize(j.maxCallStackDepth)

	var timedOut atomic.Bool
	timer := time.AfterFunc(j.timeout, func() {
		timedOut.Store(true)
		vm.Interrupt("timeout")
	})
	stopCancel := context.AfterFunc(ctx, func() {
		vm.Interrupt("canceled")
	})
	cleanup := func() {
		timer.Stop()
		stopCancel()
	}
	return vm, cleanup, &timedOut
}

func (j *JSEngine) classifyError(err error, timedOut *atomic.Bool) error {
	var interrupted *goja.InterruptedError
	if errors.As(err, &interrupted) {
		if (timedOut != nil && timedOut.Load()) || fmt.Sprint(interrupted.Value()) == "timeout" {
			j.record(ResultTimeout)
			return fmt.Errorf("%w: js codec interrupted after %s", ErrTimeout, j.timeout)
		}
		j.record(ResultError)
		return fmt.Errorf("js codec interrupted: %w", err)
	}
	j.record(ResultError)
	return fmt.Errorf("js codec error: %w", err)
}

func (j *JSEngine) record(result string) {
	if j != nil && j.onExecution != nil {
		j.onExecution(EngineJS, result)
	}
}

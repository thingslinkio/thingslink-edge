package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tetratelabs/wazero"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

// WASMEngine executes untrusted custom codecs inside a zero-WASI, memory-bounded,
// deadline-interruptible wazero WebAssembly interpreter sandbox (D11 / Apache-2.0).
//
// Codec WASM ABI:
//   - export "memory": linear memory (<= 256 pages / 16 MiB)
//   - export "alloc":  (size i32) -> ptr i32
//   - export "decode": (ptr i32, len i32) -> i64  (high 32 bits = outPtr, low 32 bits = outLen)
//   - export "encode": (ptr i32, len i32) -> i64  (optional, same packed pointer/length return)
//   - ZERO host/WASI imports permitted.
type WASMEngine struct {
	rt             wazero.Runtime
	compiled       wazero.CompiledModule
	timeout        time.Duration
	maxOutputBytes int
	onExecution    func(engine, result string)
}

// NewWASMEngine validates and compiles wasmBytes into an isolated wazero interpreter runtime.
func NewWASMEngine(ctx context.Context, wasmBytes []byte, cfg config.WASMSandboxConfig, onExecution func(engine, result string)) (*WASMEngine, error) {
	maxMod := cfg.MaxModuleBytes
	if maxMod <= 0 || maxMod > DefaultMaxModuleBytes {
		maxMod = DefaultMaxModuleBytes
	}
	if len(wasmBytes) == 0 {
		return nil, fmt.Errorf("wasm module is empty")
	}
	if len(wasmBytes) > maxMod {
		return nil, fmt.Errorf("wasm module size %d exceeds max %d bytes", len(wasmBytes), maxMod)
	}

	maxPages := cfg.MaxMemoryPages
	if maxPages <= 0 || maxPages > DefaultMaxMemoryPages {
		maxPages = DefaultMaxMemoryPages
	}
	timeout := clampTimeout(cfg.TimeoutMs)
	maxOut := effectiveMaxOutputBytes(cfg.MaxOutputBytes)

	// Interpreter mode is 100% pure Go (supports amd64/arm64/armv7) and enforces
	// WithCloseOnContextDone(true) on every loop back-edge to abort infinite loops.
	rtCfg := wazero.NewRuntimeConfigInterpreter().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(uint32(maxPages))
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)

	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		_ = rt.Close(context.Background())
		return nil, fmt.Errorf("%w: compile wasm module: %v", ErrOutputRejected, err)
	}

	// Enforce ZERO host/WASI imports across ALL WebAssembly import kinds
	// (functions, tables, memories, and globals via both wazero metadata and WASM Import Section 0x02).
	if len(compiled.ImportedFunctions()) > 0 ||
		len(compiled.ImportedMemories()) > 0 ||
		hasAnyWASMImport(wasmBytes) {
		_ = compiled.Close(context.Background())
		_ = rt.Close(context.Background())
		return nil, fmt.Errorf("%w: wasm module must not declare any host or WASI imports", ErrOutputRejected)
	}

	// Eagerly reject modules declaring initial linear memory > maxPages.
	for name, memDef := range compiled.ExportedMemories() {
		if memDef.Min() > uint32(maxPages) {
			_ = compiled.Close(context.Background())
			_ = rt.Close(context.Background())
			return nil, fmt.Errorf("%w: wasm memory %q requests %d pages exceeding limit %d",
				ErrOutputRejected, name, memDef.Min(), maxPages)
		}
	}

	exports := compiled.ExportedFunctions()
	if _, ok := compiled.ExportedMemories()["memory"]; !ok {
		_ = compiled.Close(context.Background())
		_ = rt.Close(context.Background())
		return nil, fmt.Errorf("wasm module missing required export \"memory\"")
	}
	if _, ok := exports["alloc"]; !ok {
		_ = compiled.Close(context.Background())
		_ = rt.Close(context.Background())
		return nil, fmt.Errorf("wasm module missing required export \"alloc\"")
	}
	if _, hasDec := exports["decode"]; !hasDec {
		if _, hasEnc := exports["encode"]; !hasEnc {
			_ = compiled.Close(context.Background())
			_ = rt.Close(context.Background())
			return nil, fmt.Errorf("wasm module must export \"decode\" and/or \"encode\"")
		}
	}

	return &WASMEngine{
		rt:             rt,
		compiled:       compiled,
		timeout:        timeout,
		maxOutputBytes: maxOut,
		onExecution:    onExecution,
	}, nil
}

// Engine returns "wasm".
func (w *WASMEngine) Engine() string { return EngineWASM }

// Decode invokes the WASM codec's decode(ptr, len) function on raw bytes and validates the JSON property map.
func (w *WASMEngine) Decode(ctx context.Context, raw []byte, _ DecodeMeta) (map[string]any, error) {
	outBytes, err := w.invoke(ctx, "decode", raw)
	if err != nil {
		return nil, err
	}
	props, err := SanitizeDecodedJSON(outBytes, w.maxOutputBytes)
	if err != nil {
		w.record(ResultRejected)
		return nil, err
	}
	w.record(ResultOK)
	return props, nil
}

// Encode serializes props as JSON, invokes the WASM codec's encode(ptr, len) function, and returns bounded bytes.
func (w *WASMEngine) Encode(ctx context.Context, props map[string]any, _ EncodeMeta) ([]byte, error) {
	inBytes, err := json.Marshal(props)
	if err != nil {
		w.record(ResultError)
		return nil, fmt.Errorf("marshal encode input: %w", err)
	}
	outBytes, err := w.invoke(ctx, "encode", inBytes)
	if err != nil {
		return nil, err
	}
	w.record(ResultOK)
	return outBytes, nil
}

// Close releases the compiled module and wazero runtime.
func (w *WASMEngine) Close(ctx context.Context) error {
	if w == nil || w.rt == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return w.rt.Close(ctx)
}

func (w *WASMEngine) invoke(ctx context.Context, fnName string, input []byte) ([]byte, error) {
	if len(input) > w.maxOutputBytes {
		w.record(ResultRejected)
		return nil, fmt.Errorf("%w: input size %d exceeds limit %d", ErrOutputRejected, len(input), w.maxOutputBytes)
	}

	callCtx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()

	// Fresh anonymous instance per invocation ensures complete state isolation.
	mod, err := w.rt.InstantiateModule(callCtx, w.compiled, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			w.record(ResultTimeout)
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		w.record(ResultError)
		return nil, fmt.Errorf("instantiate wasm module: %w", err)
	}
	defer func() { _ = mod.Close(context.Background()) }()

	allocFn := mod.ExportedFunction("alloc")
	targetFn := mod.ExportedFunction(fnName)
	mem := mod.Memory()
	if allocFn == nil || targetFn == nil || mem == nil {
		w.record(ResultError)
		return nil, fmt.Errorf("wasm module missing export %q", fnName)
	}

	var inPtr uint32
	if len(input) > 0 {
		allocRes, err := allocFn.Call(callCtx, uint64(len(input)))
		if err != nil {
			return nil, w.classifyCallError(callCtx, "alloc", err)
		}
		inPtr = uint32(allocRes[0])
		if !mem.Write(inPtr, input) {
			w.record(ResultError)
			return nil, fmt.Errorf("wasm memory write out of bounds (ptr=%d len=%d)", inPtr, len(input))
		}
	}

	res, err := targetFn.Call(callCtx, uint64(inPtr), uint64(len(input)))
	if err != nil {
		return nil, w.classifyCallError(callCtx, fnName, err)
	}
	if len(res) == 0 {
		w.record(ResultError)
		return nil, fmt.Errorf("wasm %s returned no value", fnName)
	}

	packed := res[0]
	outPtr := uint32(packed >> 32)
	outLen := uint32(packed & 0xffffffff)
	if outLen == 0 {
		w.record(ResultRejected)
		return nil, fmt.Errorf("%w: wasm %s returned empty output", ErrOutputRejected, fnName)
	}
	if uint64(outLen) > uint64(w.maxOutputBytes) {
		w.record(ResultRejected)
		return nil, fmt.Errorf("%w: wasm %s output %d bytes exceeds limit %d", ErrOutputRejected, fnName, outLen, w.maxOutputBytes)
	}

	outBytes, ok := mem.Read(outPtr, outLen)
	if !ok {
		w.record(ResultError)
		return nil, fmt.Errorf("wasm memory read out of bounds (ptr=%d len=%d)", outPtr, outLen)
	}
	// Copy out before defer mod.Close() releases backing memory.
	copied := make([]byte, len(outBytes))
	copy(copied, outBytes)
	return copied, nil
}

func (w *WASMEngine) classifyCallError(callCtx context.Context, op string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		w.record(ResultTimeout)
		return fmt.Errorf("%w: wasm %s aborted after %s", ErrTimeout, op, w.timeout)
	}
	w.record(ResultError)
	return fmt.Errorf("wasm %s failed: %w", op, err)
}

func (w *WASMEngine) record(result string) {
	if w != nil && w.onExecution != nil {
		w.onExecution(EngineWASM, result)
	}
}

// hasAnyWASMImport inspects the validated WebAssembly binary section headers for Section ID 2
// (Import Section) and returns true if it declares >= 1 import of ANY kind (function, table, memory, or global).
func hasAnyWASMImport(wasmBytes []byte) bool {
	if len(wasmBytes) < 8 {
		return false
	}
	pos := 8 // skip \0asm + 4-byte version
	for pos < len(wasmBytes) {
		secID := wasmBytes[pos]
		pos++
		secLen, nextPos, ok := readULEB128(wasmBytes, pos)
		if !ok || uint64(secLen) > uint64(len(wasmBytes)-nextPos) {
			return true // fail closed on malformed section bounds
		}
		secEnd := nextPos + int(secLen)
		if secID == 0x02 { // Import section
			count, _, ok := readULEB128(wasmBytes[nextPos:secEnd], 0)
			if !ok || count > 0 {
				return true
			}
		}
		pos = secEnd
	}
	return false
}

func readULEB128(buf []byte, pos int) (uint32, int, bool) {
	var result uint32
	var shift uint
	for i := 0; i < 5; i++ {
		if pos >= len(buf) {
			return 0, pos, false
		}
		b := buf[pos]
		pos++
		result |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, pos, true
		}
		shift += 7
	}
	return 0, pos, false
}

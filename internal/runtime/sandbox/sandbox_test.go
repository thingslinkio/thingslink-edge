package sandbox

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

// --- Minimal zero-toolchain WebAssembly 1.0 binary builders for unit & adversarial tests ---

func uleb128(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

func sleb128(v int64) []byte {
	var out []byte
	more := true
	for more {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			more = false
		} else {
			b |= 0x80
		}
		out = append(out, b)
	}
	return out
}

func wasmSection(id byte, payload []byte) []byte {
	var out []byte
	out = append(out, id)
	out = append(out, uleb128(uint32(len(payload)))...)
	out = append(out, payload...)
	return out
}

func wasmName(s string) []byte {
	var out []byte
	out = append(out, uleb128(uint32(len(s)))...)
	out = append(out, []byte(s)...)
	return out
}

func wasmFuncBody(instrs []byte) []byte {
	body := append([]byte{0x00}, instrs...) // 0 locals
	body = append(body, 0x0b)               // end
	var out []byte
	out = append(out, uleb128(uint32(len(body)))...)
	out = append(out, body...)
	return out
}

// buildTestWASM creates a valid WebAssembly 1.0 module exporting memory, alloc, decode, encode.
func buildTestWASM(minPages uint32, decodePayload []byte, encodePayload []byte, infiniteLoop bool, withWASIImport bool) []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00) // \0asm v1

	// Type section:
	//   type 0: (i32) -> (i32)       [alloc / dummy WASI]
	//   type 1: (i32, i32) -> (i64)  [decode / encode]
	var typeSec []byte
	typeSec = append(typeSec, 0x02) // 2 types
	typeSec = append(typeSec, 0x60, 0x01, 0x7f, 0x01, 0x7f)
	typeSec = append(typeSec, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e)
	mod = append(mod, wasmSection(0x01, typeSec)...)

	funcIdxOffset := uint32(0)
	if withWASIImport {
		var impSec []byte
		impSec = append(impSec, 0x01) // 1 import
		impSec = append(impSec, wasmName("wasi_snapshot_preview1")...)
		impSec = append(impSec, wasmName("fd_write")...)
		impSec = append(impSec, 0x00, 0x00) // func, type 0
		mod = append(mod, wasmSection(0x02, impSec)...)
		funcIdxOffset = 1
	}

	// Function section: 3 functions [alloc(0), decode(1), encode(1)]
	mod = append(mod, wasmSection(0x03, []byte{0x03, 0x00, 0x01, 0x01})...)

	// Memory section: 1 memory with minPages (no max)
	var memSec []byte
	memSec = append(memSec, 0x01, 0x00)
	memSec = append(memSec, uleb128(minPages)...)
	mod = append(mod, wasmSection(0x05, memSec)...)

	// Export section: memory, alloc, decode, encode
	var expSec []byte
	expSec = append(expSec, 0x04)
	expSec = append(expSec, wasmName("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmName("alloc")...)
	expSec = append(expSec, 0x00)
	expSec = append(expSec, uleb128(funcIdxOffset+0)...)
	expSec = append(expSec, wasmName("decode")...)
	expSec = append(expSec, 0x00)
	expSec = append(expSec, uleb128(funcIdxOffset+1)...)
	expSec = append(expSec, wasmName("encode")...)
	expSec = append(expSec, 0x00)
	expSec = append(expSec, uleb128(funcIdxOffset+2)...)
	mod = append(mod, wasmSection(0x07, expSec)...)

	const decodeOffset = uint32(1024)
	const encodeOffset = uint32(2048)

	// Code section:
	allocInstrs := append([]byte{0x41}, sleb128(4096)...) // i32.const 4096

	var decodeInstrs []byte
	if infiniteLoop {
		// (loop (br 0)) (i64.const 0)
		decodeInstrs = []byte{0x03, 0x40, 0x0c, 0x00, 0x0b, 0x42, 0x00}
	} else {
		packedDec := (int64(decodeOffset) << 32) | int64(len(decodePayload))
		decodeInstrs = append([]byte{0x42}, sleb128(packedDec)...)
	}

	packedEnc := (int64(encodeOffset) << 32) | int64(len(encodePayload))
	encodeInstrs := append([]byte{0x42}, sleb128(packedEnc)...)

	var codeSec []byte
	codeSec = append(codeSec, 0x03)
	codeSec = append(codeSec, wasmFuncBody(allocInstrs)...)
	codeSec = append(codeSec, wasmFuncBody(decodeInstrs)...)
	codeSec = append(codeSec, wasmFuncBody(encodeInstrs)...)
	mod = append(mod, wasmSection(0x0a, codeSec)...)

	// Data section: active segments at decodeOffset and encodeOffset
	var dataSec []byte
	dataSec = append(dataSec, 0x02) // 2 data segments
	// Segment 0: decodePayload at decodeOffset
	dataSec = append(dataSec, 0x00, 0x41)
	dataSec = append(dataSec, sleb128(int64(decodeOffset))...)
	dataSec = append(dataSec, 0x0b)
	dataSec = append(dataSec, uleb128(uint32(len(decodePayload)))...)
	dataSec = append(dataSec, decodePayload...)
	// Segment 1: encodePayload at encodeOffset
	dataSec = append(dataSec, 0x00, 0x41)
	dataSec = append(dataSec, sleb128(int64(encodeOffset))...)
	dataSec = append(dataSec, 0x0b)
	dataSec = append(dataSec, uleb128(uint32(len(encodePayload)))...)
	dataSec = append(dataSec, encodePayload...)
	mod = append(mod, wasmSection(0x0b, dataSec)...)

	return mod
}

func TestWASMSandboxDecodeEncodeAndAdversarialGuards(t *testing.T) {
	ctx := context.Background()
	cfg := config.DefaultConfig().Sandbox
	cfg.WASM.TimeoutMs = 60

	var events []string
	mgr := NewManager(cfg, func(engine, result string) {
		events = append(events, engine+":"+result)
	})

	// 1. Valid WASM decode + encode succeeds.
	validWASM := buildTestWASM(1, []byte(`{"temp":23.5,"state":"ON"}`), []byte{0xAA, 0x55, 0x01}, false, false)
	eng, err := mgr.LoadWASM(ctx, validWASM)
	if err != nil {
		t.Fatalf("LoadWASM valid failed: %v", err)
	}
	defer eng.Close(ctx)

	props, err := eng.Decode(ctx, []byte{0x01, 0x02}, DecodeMeta{SubDeviceKey: "esp32-01"})
	if err != nil {
		t.Fatalf("WASM Decode failed: %v", err)
	}
	if props["temp"] != float64(23.5) || props["state"] != "ON" {
		t.Fatalf("unexpected decoded props: %+v", props)
	}
	encBytes, err := eng.Encode(ctx, map[string]any{"setpoint": 25}, EncodeMeta{SubDeviceKey: "esp32-01"})
	if err != nil || !bytes.Equal(encBytes, []byte{0xAA, 0x55, 0x01}) {
		t.Fatalf("WASM Encode failed: bytes=%x err=%v", encBytes, err)
	}

	// 2. Adversarial WASM returning ADR 0017 reserved identity key MUST be rejected!
	forgedWASM := buildTestWASM(1, []byte(`{"tenantId":"evil-tenant","temp":20}`), []byte{0x01}, false, false)
	forgedEng, err := mgr.LoadWASM(ctx, forgedWASM)
	if err != nil {
		t.Fatalf("LoadWASM forged failed: %v", err)
	}
	defer forgedEng.Close(ctx)
	if _, err := forgedEng.Decode(ctx, []byte("x"), DecodeMeta{}); !errors.Is(err, ErrOutputRejected) {
		t.Fatalf("expected ErrOutputRejected for ADR 0017 reserved key, got %v", err)
	}

	// 3. Adversarial WASM infinite loop MUST abort within timeout with 0 panic & 0 goroutine leak!
	loopWASM := buildTestWASM(1, []byte(`{}`), []byte{0x01}, true, false)
	loopEng, err := mgr.LoadWASM(ctx, loopWASM)
	if err != nil {
		t.Fatalf("LoadWASM loop failed: %v", err)
	}
	defer loopEng.Close(ctx)

	baseG := runtime.NumGoroutine()
	start := time.Now()
	_, err = loopEng.Decode(ctx, []byte("x"), DecodeMeta{})
	elapsed := time.Since(start)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout for WASM infinite loop, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("WASM infinite loop took too long to abort: %s", elapsed)
	}
	time.Sleep(20 * time.Millisecond)
	if delta := runtime.NumGoroutine() - baseG; delta > 2 {
		t.Fatalf("WASM infinite loop leaked goroutines: base=%d now=%d", baseG, runtime.NumGoroutine())
	}

	// 4. Adversarial WASM requesting > 256 pages (16 MiB) MUST be rejected!
	overMemWASM := buildTestWASM(300, []byte(`{"a":1}`), []byte{0x01}, false, false)
	if _, err := mgr.LoadWASM(ctx, overMemWASM); !errors.Is(err, ErrOutputRejected) {
		t.Fatalf("expected over-memory WASM (>256 pages) to be rejected, got %v", err)
	}

	// 5. Adversarial WASM declaring WASI host imports MUST be rejected!
	wasiWASM := buildTestWASM(1, []byte(`{"a":1}`), []byte{0x01}, false, true)
	if _, err := mgr.LoadWASM(ctx, wasiWASM); !errors.Is(err, ErrOutputRejected) {
		t.Fatalf("expected WASI-importing WASM to be rejected, got %v", err)
	}

	// 6. Oversized module (> 4 MiB) MUST be rejected!
	if _, err := mgr.LoadWASM(ctx, make([]byte, DefaultMaxModuleBytes+1)); err == nil {
		t.Fatal("expected oversized > 4 MiB WASM module to be rejected")
	}

	// Verify metric events recorded ok, rejected, and timeout.
	joined := strings.Join(events, ",")
	if !strings.Contains(joined, "wasm:ok") || !strings.Contains(joined, "wasm:timeout") || !strings.Contains(joined, "wasm:rejected") {
		t.Fatalf("missing expected wasm execution telemetry events: %s", joined)
	}
}

func TestJSSandboxDefaultDisabledAndAdversarialGuards(t *testing.T) {
	ctx := context.Background()

	// 1. Default config MUST reject JS sandbox.
	defaultCfg := config.DefaultConfig().Sandbox
	mgrDisabled := NewManager(defaultCfg, nil)
	if _, err := mgrDisabled.LoadJS(`function decode(r) { return { temp: 1 }; }`); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected default-disabled JS sandbox to return ErrDisabled, got %v", err)
	}

	// 2. Enabled JS sandbox runs valid decode + encode cleanly.
	cfg := defaultCfg
	cfg.JS.Enabled = true
	cfg.JS.TimeoutMs = 60
	var events []string
	mgr := NewManager(cfg, func(engine, result string) {
		events = append(events, engine+":"+result)
	})

	validJS := `
	function decode(raw, meta) {
		return { temp: (raw.bytes[0] * 256 + raw.bytes[1]) / 10.0, src: meta.protocol };
	}
	function encode(props, meta) {
		var v = Math.round(props.target * 10);
		return [(v >> 8) & 0xff, v & 0xff];
	}
	`
	eng, err := mgr.LoadJS(validJS)
	if err != nil {
		t.Fatalf("LoadJS valid failed: %v", err)
	}
	props, err := eng.Decode(ctx, []byte{0x00, 0xFA}, DecodeMeta{Protocol: "RAW_SOCKET"})
	if err != nil || (props["temp"] != int64(25) && props["temp"] != float64(25)) || props["src"] != "RAW_SOCKET" {
		t.Fatalf("JS Decode unexpected: props=%+v err=%v", props, err)
	}
	enc, err := eng.Encode(ctx, map[string]any{"target": 26.5}, EncodeMeta{})
	if err != nil || !bytes.Equal(enc, []byte{0x01, 0x09}) {
		t.Fatalf("JS Encode unexpected: bytes=%x err=%v", enc, err)
	}

	// 3. Adversarial JS infinite loop MUST abort via vm.Interrupt within timeout & 0 goroutine leak!
	loopEng, err := mgr.LoadJS(`function decode() { while (true) {} }`)
	if err != nil {
		t.Fatalf("LoadJS loop: %v", err)
	}
	baseG := runtime.NumGoroutine()
	start := time.Now()
	_, err = loopEng.Decode(ctx, []byte("x"), DecodeMeta{})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout for JS infinite loop, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("JS infinite loop took too long to abort")
	}
	time.Sleep(20 * time.Millisecond)
	if delta := runtime.NumGoroutine() - baseG; delta > 2 {
		t.Fatalf("JS infinite loop leaked goroutines: base=%d now=%d", baseG, runtime.NumGoroutine())
	}

	// 4. Adversarial JS returning NaN, Inf, ADR 0017 reserved keys, oversized output, or deep recursion MUST fail!
	for _, tc := range []struct {
		name   string
		script string
	}{
		{"NaN", `function decode() { return { temp: NaN }; }`},
		{"Infinity", `function decode() { return { temp: Infinity }; }`},
		{"ADR0017_projectId", `function decode() { return { projectId: "spoof", temp: 1 }; }`},
		{"ADR0017_traceId", `function decode() { return { traceId: "spoof", temp: 1 }; }`},
		{"Oversized64KiB", `function decode() { return { big: "a".repeat(70000) }; }`},
		{"StackOverflow", `function boom(n) { return boom(n + 1); } function decode() { return boom(0); }`},
	} {
		badEng, err := mgr.LoadJS(tc.script)
		if err != nil {
			t.Fatalf("LoadJS %s: %v", tc.name, err)
		}
		if _, err := badEng.Decode(ctx, []byte("x"), DecodeMeta{}); err == nil {
			t.Fatalf("expected adversarial JS case %s to fail", tc.name)
		}
	}

	joined := strings.Join(events, ",")
	if !strings.Contains(joined, "js:ok") || !strings.Contains(joined, "js:timeout") || !strings.Contains(joined, "js:rejected") {
		t.Fatalf("missing expected js execution telemetry events: %s", joined)
	}
}

func TestJSSandboxConcurrentTimeoutsZeroRace(t *testing.T) {
	ctx := context.Background()
	cfg := config.DefaultConfig().Sandbox
	cfg.JS.Enabled = true
	cfg.JS.TimeoutMs = 50

	var mu sync.Mutex
	timeouts := 0
	mgr := NewManager(cfg, func(_ string, result string) {
		if result == ResultTimeout {
			mu.Lock()
			timeouts++
			mu.Unlock()
		}
	})

	eng, err := mgr.LoadJS(`function decode() { while (true) {} }`)
	if err != nil {
		t.Fatalf("LoadJS: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, decErr := eng.Decode(ctx, []byte("payload"), DecodeMeta{})
			if !errors.Is(decErr, ErrTimeout) {
				errCh <- decErr
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("expected ErrTimeout across all concurrent workers, got %v", err)
	}
	mu.Lock()
	gotTimeouts := timeouts
	mu.Unlock()
	if gotTimeouts != workers {
		t.Fatalf("expected %d timeout metric recordings, got %d", workers, gotTimeouts)
	}
}

func TestWASMSandboxRejectsGlobalImportAndLargeUnsignedOutputLen(t *testing.T) {
	ctx := context.Background()
	cfg := config.DefaultConfig().Sandbox
	mgr := NewManager(cfg, nil)

	// 1. WASM module importing an immutable i32 global must be rejected (zero host imports).
	var globMod []byte
	globMod = append(globMod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	var impSec []byte
	impSec = append(impSec, 0x01)
	impSec = append(impSec, wasmName("env")...)
	impSec = append(impSec, wasmName("g0")...)
	impSec = append(impSec, 0x03, 0x7f, 0x00) // global import: i32 immutable
	globMod = append(globMod, wasmSection(0x02, impSec)...)
	if _, err := mgr.LoadWASM(ctx, globMod); !errors.Is(err, ErrOutputRejected) {
		t.Fatalf("expected WASM global import to be rejected, got %v", err)
	}

	// 1b. WASM module importing a funcref table must also be rejected.
	var tblMod []byte
	tblMod = append(tblMod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	var tblImp []byte
	tblImp = append(tblImp, 0x01)
	tblImp = append(tblImp, wasmName("env")...)
	tblImp = append(tblImp, wasmName("t0")...)
	tblImp = append(tblImp, 0x01, 0x70, 0x00, 0x01) // table import: funcref, min=1
	tblMod = append(tblMod, wasmSection(0x02, tblImp)...)
	if _, err := mgr.LoadWASM(ctx, tblMod); !errors.Is(err, ErrOutputRejected) {
		t.Fatalf("expected WASM table import to be rejected, got %v", err)
	}

	// 2. WASM module returning outLen = 0x80000001 (would overflow signed int32 on armv7!) MUST be rejected.
	var badLenMod []byte
	badLenMod = append(badLenMod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	badLenMod = append(badLenMod, wasmSection(0x01, []byte{0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e})...)
	badLenMod = append(badLenMod, wasmSection(0x03, []byte{0x02, 0x00, 0x01})...)
	badLenMod = append(badLenMod, wasmSection(0x05, []byte{0x01, 0x00, 0x01})...)
	var expSec []byte
	expSec = append(expSec, 0x03)
	expSec = append(expSec, wasmName("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmName("alloc")...)
	expSec = append(expSec, 0x00, 0x00)
	expSec = append(expSec, wasmName("decode")...)
	expSec = append(expSec, 0x00, 0x01)
	badLenMod = append(badLenMod, wasmSection(0x07, expSec)...)

	allocInstrs := append([]byte{0x41}, sleb128(1024)...)
	packedBadLen := (int64(1024) << 32) | int64(0x80000001)
	decInstrs := append([]byte{0x42}, sleb128(packedBadLen)...)
	var codeSec []byte
	codeSec = append(codeSec, 0x02)
	codeSec = append(codeSec, wasmFuncBody(allocInstrs)...)
	codeSec = append(codeSec, wasmFuncBody(decInstrs)...)
	badLenMod = append(badLenMod, wasmSection(0x0a, codeSec)...)

	eng, err := mgr.LoadWASM(ctx, badLenMod)
	if err != nil {
		t.Fatalf("LoadWASM badLenMod: %v", err)
	}
	defer eng.Close(ctx)
	if _, err := eng.Decode(ctx, []byte("x"), DecodeMeta{}); !errors.Is(err, ErrOutputRejected) {
		t.Fatalf("expected ErrOutputRejected for outLen=0x80000001, got %v", err)
	}
}

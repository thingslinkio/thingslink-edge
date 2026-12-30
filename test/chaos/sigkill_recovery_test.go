package chaos

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	envWorkerFlag = "TL_EDGE_SIGKILL_WORKER"
	envWorkerDB   = "TL_EDGE_SIGKILL_DB"
	envWorkerIter = "TL_EDGE_SIGKILL_ITER"
)

// TestSIGKILLWorkerProcess is invoked as a child subprocess by TestSIGKILLCrashRecovery25Kills.
// It continuously commits telemetry rows to SQLite WAL and prints each committed messageId+payload
// to stdout ONLY AFTER SQLite COMMIT returns nil, until killed via SIGKILL.
func TestSIGKILLWorkerProcess(t *testing.T) {
	if os.Getenv(envWorkerFlag) != "1" {
		return
	}
	dbPath := os.Getenv(envWorkerDB)
	iter, _ := strconv.Atoi(os.Getenv(envWorkerIter))
	ctx := context.Background()

	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:           dbPath,
		MaxBufferBytes: 32 * 1024 * 1024,
		MaxDLQEntries:  1000,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "worker open failed: %v\n", err)
		os.Exit(2)
	}

	for n := 0; ; n++ {
		now := time.Now().UTC()
		msgID, err := envelope.NewUUIDv7At(now)
		if err != nil {
			os.Exit(3)
		}
		payload := fmt.Sprintf(`{"iter":%d,"seq":%d,"v":%.2f}`, iter, n, float64(iter*100+n)/10.0)
		_, _, err = st.EnqueueTelemetry(ctx, sqlite.TelemetryMessage{
			MessageID:    msgID,
			SubDeviceKey: "sub-chaos-01",
			ModelVersion: "1.0.0",
			OccurredAtMs: now.UnixMilli(),
			DeliveryMode: envelope.DeliveryModeBackfill,
			PayloadBytes: []byte(payload),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "worker enqueue failed: %v\n", err)
			os.Exit(4)
		}
		// Flush acknowledgment line strictly AFTER SQLite COMMIT returned nil.
		fmt.Fprintf(os.Stdout, "COMMITTED %s %s\n", msgID, payload)
		_ = os.Stdout.Sync()

		// Periodically mark one row IN_FLIGHT to verify recovery also resets it on SIGKILL.
		if n%4 == 2 {
			_, _ = st.ClaimReadyTelemetry(ctx, envelope.DeliveryModeBackfill, 1, 65536, now.UnixMilli())
		}
	}
}

// TestSIGKILLCrashRecovery25Kills spawns a real subprocess writing continuously to SQLite WAL,
// sends SIGKILL (Process.Kill) 25 consecutive times mid-stream, and verifies after EVERY kill:
//  1. PRAGMA integrity_check == ok
//  2. Zero loss of any previously committed row and byte-identical payload_bytes
//  3. Zero rows left stuck in IN_FLIGHT after recovery open
func TestSIGKILLCrashRecovery25Kills(t *testing.T) {
	if os.Getenv(envWorkerFlag) == "1" {
		return
	}

	const (
		killIterations  = 25
		commitsPerRound = 8
	)

	dbPath := filepath.Join(t.TempDir(), "sigkill_chaos.db")
	committed := make(map[string][]byte, killIterations*commitsPerRound)
	ctx := context.Background()

	for iter := 0; iter < killIterations; iter++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSIGKILLWorkerProcess$")
		cmd.Env = append(os.Environ(),
			envWorkerFlag+"=1",
			envWorkerDB+"="+dbPath,
			fmt.Sprintf("%s=%d", envWorkerIter, iter),
		)

		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("iter %d StdoutPipe: %v", iter, err)
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("iter %d cmd.Start: %v", iter, err)
		}

		// Read commitsPerRound acknowledged commits, then immediately SIGKILL while worker writes next tx.
		scanner := bufio.NewScanner(stdout)
		roundCommits := 0
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "COMMITTED ") {
				parts := strings.SplitN(line, " ", 3)
				if len(parts) == 3 {
					committed[parts[1]] = []byte(parts[2])
					roundCommits++
					if roundCommits >= commitsPerRound {
						break
					}
				}
			}
		}

		if err := cmd.Process.Kill(); err != nil {
			t.Fatalf("iter %d Process.Kill: %v", iter, err)
		}
		_ = cmd.Wait()

		if roundCommits < commitsPerRound {
			t.Fatalf("iter %d worker exited early after %d commits; stderr=%s", iter, roundCommits, stderrBuf.String())
		}

		// Open SQLite after SIGKILL and verify integrity + 100% survival of ALL committed rows so far.
		st, err := sqlite.Open(ctx, sqlite.Options{
			Path:           dbPath,
			MaxBufferBytes: 32 * 1024 * 1024,
			MaxDLQEntries:  1000,
		})
		if err != nil {
			t.Fatalf("iter %d sqlite.Open after SIGKILL failed: %v", iter, err)
		}
		if err := st.IntegrityCheck(ctx); err != nil {
			_ = st.Close()
			t.Fatalf("iter %d PRAGMA integrity_check failed after SIGKILL: %v", iter, err)
		}

		for msgID, wantPayload := range committed {
			row, err := st.GetTelemetryByMessageID(ctx, msgID)
			if err != nil {
				_ = st.Close()
				t.Fatalf("iter %d lookup %s: %v", iter, msgID, err)
			}
			if row == nil {
				_ = st.Close()
				t.Fatalf("iter %d DATA LOSS: committed row %s missing after SIGKILL", iter, msgID)
			}
			if row.State != sqlite.QueueStatePending {
				_ = st.Close()
				t.Fatalf("iter %d row %s stuck in state %q after recovery, want PENDING", iter, msgID, row.State)
			}
			if !bytes.Equal(row.PayloadBytes, wantPayload) {
				_ = st.Close()
				t.Fatalf("iter %d row %s payload corruption: got %q, want %q", iter, msgID, row.PayloadBytes, wantPayload)
			}
		}

		if err := st.Close(); err != nil {
			t.Fatalf("iter %d sqlite.Close: %v", iter, err)
		}
	}

	if len(committed) < killIterations*commitsPerRound {
		t.Fatalf("unexpected total committed rows: %d", len(committed))
	}
	t.Logf("SIGKILL chaos passed: %d consecutive SIGKILL crashes, %d committed rows verified with PRAGMA integrity_check=ok and zero loss",
		killIterations, len(committed))
}

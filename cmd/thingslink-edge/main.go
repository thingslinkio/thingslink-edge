package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/app"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "version", "-v", "--version":
		writeJSON(stdout, app.BuildInfo())
		return 0

	case "doctor":
		return runDoctor(args[1:], stdout, stderr)

	case "run":
		return runDaemon(args[1:], stdout, stderr)

	case "status":
		return runStatus(args[1:], stdout, stderr)

	case "dlq":
		return runDLQ(args[1:], stdout, stderr)

	case "help", "-h", "--help":
		printUsage(stdout)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown command: %s\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to edge YAML config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	info := app.BuildInfo()
	sampleID, err := envelope.NewUUIDv7()
	if err != nil {
		fmt.Fprintf(stderr, "doctor failed: csprng uuidv7 error: %v\n", err)
		return 1
	}
	if err := envelope.ValidateUUIDv7(sampleID); err != nil {
		fmt.Fprintf(stderr, "doctor failed: uuidv7 validation error: %v\n", err)
		return 1
	}

	report := map[string]any{
		"status":      "OK",
		"version":     info.Version,
		"commit":      info.Commit,
		"osArch":      info.OSArch,
		"goVersion":   info.GoVersion,
		"uuidv7Check": "OK",
	}

	if *configPath != "" {
		cfg, err := config.LoadFile(*configPath)
		if err != nil {
			fmt.Fprintf(stderr, "doctor failed: config check error: %v\n", err)
			return 1
		}
		report["configCheck"] = "OK"
		report["config"] = cfg.RedactedSummary()

		creds, err := secrets.Load(cfg.Cloud)
		if err != nil {
			fmt.Fprintf(stderr, "doctor failed: secrets/tls check error: %v\n", err)
			return 1
		}
		report["secretsCheck"] = "OK"
		report["authMode"] = creds.Mode

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := sqlite.Open(ctx, sqlite.Options{
			Path:           cfg.Storage.SQLitePath,
			MaxBufferBytes: cfg.Storage.MaxBufferBytes,
			MaxDLQEntries:  cfg.Storage.MaxDLQEntries,
		})
		if err != nil {
			fmt.Fprintf(stderr, "doctor failed: sqlite open error: %v\n", err)
			return 1
		}
		icErr := st.IntegrityCheck(ctx)
		closeErr := st.Close()
		if icErr != nil {
			fmt.Fprintf(stderr, "doctor failed: sqlite integrity_check error: %v\n", icErr)
			return 1
		}
		if closeErr != nil {
			fmt.Fprintf(stderr, "doctor failed: sqlite close error: %v\n", closeErr)
			return 1
		}
		report["sqliteCheck"] = "OK"
	}

	writeJSON(stdout, report)
	return 0
}

func runDaemon(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to edge YAML config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "run requires --config <path>")
		return 2
	}

	cfg, err := config.LoadFile(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "load config failed: %v\n", err)
		return 1
	}
	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		fmt.Fprintf(stderr, "load secrets/tls failed: %v\n", err)
		return 1
	}

	logger := observability.NewLogger(cfg.Edge.LogLevel, cfg.Edge.LogFormat, stdout)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	rt, err := app.NewRuntime(ctx, cfg, creds, logger)
	if err != nil {
		logger.Error("initialize runtime failed", "error", err)
		return 1
	}
	if _, err := rt.Start(ctx); err != nil {
		logger.Error("start runtime failed", "error", err)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = rt.Shutdown(shutdownCtx)
		cancel()
		return 1
	}

	// Listen for SIGHUP to force immediate fail-safe X.509 mTLS certificate hot-reload (ADR 0821).
	watchReloadSignal(ctx, func() {
		reloaded, err := rt.ReloadCertificates()
		if err != nil {
			logger.Warn("SIGHUP certificate hot-reload failed (retaining previous valid certificate)", "error", err)
			return
		}
		logger.Info("SIGHUP certificate hot-reload completed", "reloaded", reloaded)
	})

	<-ctx.Done()
	logger.Info("shutdown signal received; flushing sqlite and exiting")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rt.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown encountered error", "error", err)
		return 1
	}
	logger.Info("thingslink-edge stopped cleanly")
	return 0
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to SQLite edge.db")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dbPath == "" {
		fmt.Fprintln(stderr, "status requires --db <path>")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := sqlite.OpenReadOnly(ctx, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open sqlite read-only failed: %v\n", err)
		return 1
	}
	defer st.Close()

	icStatus := "ok"
	if err := st.IntegrityCheck(ctx); err != nil {
		icStatus = err.Error()
	}
	stats, err := st.Stats(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "query sqlite stats failed: %v\n", err)
		return 1
	}

	var oldestRFC3339 *string
	if stats.OldestPendingAtMs != nil {
		s := envelope.FormatRFC3339UTC(time.UnixMilli(*stats.OldestPendingAtMs).UTC())
		oldestRFC3339 = &s
	}

	writeJSON(stdout, map[string]any{
		"dbPath":                     *dbPath,
		"integrityCheck":             icStatus,
		"controlPendingCount":        stats.ControlPendingCount,
		"controlPendingBytes":        stats.ControlPendingBytes,
		"telemetryPendingCount":      stats.TelemetryPendingCount,
		"telemetryPendingBytes":      stats.TelemetryPendingBytes,
		"realtimePendingCount":       stats.RealtimePendingCount,
		"backfillPendingCount":       stats.BackfillPendingCount,
		"oldestPendingAt":            oldestRFC3339,
		"droppedTelemetryCount":      stats.DroppedTelemetryCount,
		"filteredOutCount":           stats.FilteredOutCount,
		"dlqCount":                   stats.DLQCount,
		"appliedModbusVersion":       stats.AppliedModbusVersion,
		"appliedModbusDigest":        stats.AppliedModbusDigest,
		"appliedRulesVersion":        stats.AppliedRulesVersion,
		"appliedRulesDigest":         stats.AppliedRulesDigest,
		"appliedConnectorsVersion":   stats.AppliedConnectorsVersion,
		"appliedConnectorsDigest":    stats.AppliedConnectorsDigest,
		"appliedFilterPolicyVersion": stats.AppliedFilterPolicyVersion,
		"appliedFilterPolicyDigest":  stats.AppliedFilterPolicyDigest,
		"clockSkewStatus":            stats.ClockSkewStatus,
		"topologyRevision":           stats.TopologyRevision,
	})
	return 0
}

func runDLQ(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dlq", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to SQLite edge.db")
	listFlag := fs.Bool("list", false, "list dead-letter queue entries")
	purgeFlag := fs.Bool("purge", false, "purge all dead-letter queue entries")
	limit := fs.Int("limit", 50, "maximum DLQ entries to list")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dbPath == "" {
		fmt.Fprintln(stderr, "dlq requires --db <path>")
		return 2
	}
	if *listFlag && *purgeFlag {
		fmt.Fprintln(stderr, "dlq cannot combine --list and --purge")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if *purgeFlag {
		st, err := sqlite.Open(ctx, sqlite.Options{Path: *dbPath})
		if err != nil {
			fmt.Fprintf(stderr, "open sqlite for dlq purge failed: %v\n", err)
			return 1
		}
		defer st.Close()
		purged, err := st.PurgeDLQ(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "purge dlq failed: %v\n", err)
			return 1
		}
		writeJSON(stdout, map[string]any{
			"dbPath": *dbPath,
			"purged": purged,
		})
		return 0
	}

	st, err := sqlite.OpenReadOnly(ctx, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open sqlite read-only for dlq failed: %v\n", err)
		return 1
	}
	defer st.Close()

	count, err := st.CountDLQ(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "count dlq failed: %v\n", err)
		return 1
	}
	entries, err := st.ListDLQ(ctx, *limit)
	if err != nil {
		fmt.Fprintf(stderr, "list dlq failed: %v\n", err)
		return 1
	}
	// Redact raw payload bytes in CLI list output, retaining payloadSize and metadata.
	summaries := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		summaries = append(summaries, map[string]any{
			"id":           e.ID,
			"sourceQueue":  e.SourceQueue,
			"messageId":    e.MessageID,
			"topicSuffix":  e.TopicSuffix,
			"errorCode":    e.ErrorCode,
			"errorMessage": e.ErrorMessage,
			"payloadSize":  e.PayloadSize,
			"failedAt":     envelope.FormatRFC3339UTC(time.UnixMilli(e.FailedAtMs).UTC()),
		})
	}
	writeJSON(stdout, map[string]any{
		"dbPath":  *dbPath,
		"total":   count,
		"entries": summaries,
	})
	return 0
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `thingslink-edge - Open-source ThingsLink Edge runtime (Apache-2.0)

Usage:
  thingslink-edge <command> [flags]

Commands:
  run --config <path>                      Start the edge runtime (graceful SIGINT/SIGTERM shutdown)
  doctor [--config <path>]                 Verify runtime prerequisites, config, 0600 secrets, TLS, and SQLite
  status --db <path>                       Read-only inspection of SQLite queue watermarks and config versions
  dlq --db <path> [--list|--purge]         Inspect or purge local dead-letter queue entries
  version                                  Print build version, commit, and target OS/architecture as JSON
  help                                     Show this help text
`)
}

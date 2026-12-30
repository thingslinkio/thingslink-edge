package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// ConnectorFactory constructs a concrete Connector instance for a validated canonical.Connector config.
type ConnectorFactory func(cfg canonical.Connector, onError func(errCode string)) (Connector, error)

// ConnectorHubMetrics hooks low-cardinality connector observability counters/gauges.
type ConnectorHubMetrics struct {
	OnActiveChange func(active int)
	OnPollResult   func(connType, status string)
	OnError        func(connType, errCode string)
}

type managedConnector struct {
	cfg  canonical.Connector
	conn Connector
}

// ConnectorHub manages multi-protocol southbound Connector lifecycles, atomic generation-based
// hot reloads, stale-sample dropping, writable property routing, and aggregate health/error counts.
type ConnectorHub struct {
	factory  ConnectorFactory
	onSample SampleHandler
	metrics  ConnectorHubMetrics
	logger   *slog.Logger

	generation atomic.Uint64
	totalErrs  atomic.Uint64

	mu           sync.RWMutex
	running      bool
	runCtx       context.Context
	runCancel    context.CancelFunc
	connectors   map[string]*managedConnector
	order        []string
	writableIdx  map[string]string // subDeviceKey + "\x00" + propertyKey -> connectorID
	lastErrCount uint64
}

// NewConnectorHub creates a thread-safe ConnectorHub.
func NewConnectorHub(factory ConnectorFactory, onSample SampleHandler, metrics ConnectorHubMetrics, logger *slog.Logger) *ConnectorHub {
	if logger == nil {
		logger = slog.Default()
	}
	return &ConnectorHub{
		factory:     factory,
		onSample:    onSample,
		metrics:     metrics,
		logger:      logger,
		connectors:  make(map[string]*managedConnector),
		writableIdx: make(map[string]string),
	}
}

// CurrentGeneration returns the current monotonically increasing config generation.
func (h *ConnectorHub) CurrentGeneration() uint64 {
	return h.generation.Load()
}

// ActiveCount returns the number of currently active enabled connectors.
func (h *ConnectorHub) ActiveCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.connectors)
}

// ErrorCount returns the cumulative error count across all connectors.
func (h *ConnectorHub) ErrorCount() uint64 {
	return h.totalErrs.Load()
}

// Start marks the hub as running and starts any connectors already loaded (e.g., from local-first SQLite boot).
func (h *ConnectorHub) Start(ctx context.Context) error {
	h.mu.Lock()
	if h.running {
		h.mu.Unlock()
		return nil
	}
	h.runCtx, h.runCancel = context.WithCancel(ctx)
	h.running = true
	gen := h.generation.Load()
	toStart := make([]*managedConnector, 0, len(h.order))
	for _, id := range h.order {
		if mc, ok := h.connectors[id]; ok {
			toStart = append(toStart, mc)
		}
	}
	runCtx := h.runCtx
	h.mu.Unlock()

	var errs []error
	for _, mc := range toStart {
		if err := mc.conn.Start(runCtx, gen, h.guardedEmit); err != nil {
			h.recordError(mc.cfg.ConnectorType, "CONNECTOR_START_FAILED")
			h.logger.Warn("start connector failed", "connectorId", mc.cfg.ConnectorID, "type", mc.cfg.ConnectorType, "error", err)
			errs = append(errs, err)
		}
	}
	h.reportActive(len(toStart))
	return errors.Join(errs...)
}

// ApplySnapshot parses an EDGE_CONNECTORS SQLite snapshot and atomically hot-reloads connectors.
func (h *ConnectorHub) ApplySnapshot(ctx context.Context, snap *sqlite.ConfigSnapshot) error {
	if snap == nil || len(snap.PayloadJSON) == 0 {
		return h.ApplyConnectors(ctx, nil)
	}
	var body struct {
		Connectors []canonical.Connector `json:"connectors"`
	}
	if err := json.Unmarshal(snap.PayloadJSON, &body); err != nil {
		return fmt.Errorf("parse connectors snapshot: %w", err)
	}
	return h.ApplyConnectors(ctx, body.Connectors)
}

// ApplyConnectors validates all connectors before switching, increments generation atomically,
// tears down previous connectors, and starts the new enabled set.
func (h *ConnectorHub) ApplyConnectors(ctx context.Context, configs []canonical.Connector) error {
	if h.factory == nil && len(configs) > 0 {
		return fmt.Errorf("connector factory is not configured")
	}
	if len(configs) > canonical.MaxConnectorsPerGateway {
		return fmt.Errorf("connectors count %d exceeds max %d", len(configs), canonical.MaxConnectorsPerGateway)
	}

	// 1. Validate & build all enabled connectors BEFORE touching running state (reject-before-switch).
	seen := make(map[string]struct{}, len(configs))
	nextMap := make(map[string]*managedConnector, len(configs))
	nextOrder := make([]string, 0, len(configs))
	nextWritable := make(map[string]string)

	for i, raw := range configs {
		valid, err := raw.ValidateAndNormalize()
		if err != nil {
			return fmt.Errorf("connector[%d]: %w", i, err)
		}
		if _, dup := seen[valid.ConnectorID]; dup {
			return fmt.Errorf("duplicate connectorId %q", valid.ConnectorID)
		}
		seen[valid.ConnectorID] = struct{}{}
		if !valid.Enabled {
			continue
		}
		connType := valid.ConnectorType
		conn, err := h.factory(valid, func(errCode string) {
			h.recordError(connType, errCode)
		})
		if err != nil {
			// Roll back any connectors already constructed in this batch.
			for _, built := range nextMap {
				_ = built.conn.Stop(ctx)
			}
			return fmt.Errorf("build connector %s (%s): %w", valid.ConnectorID, valid.ConnectorType, err)
		}
		nextMap[valid.ConnectorID] = &managedConnector{cfg: valid, conn: conn}
		nextOrder = append(nextOrder, valid.ConnectorID)
		for _, m := range valid.Mappings {
			if m.Writable {
				nextWritable[writeRouteKey(m.SubDeviceKey, m.PropertyKey)] = valid.ConnectorID
			}
		}
	}
	sort.Strings(nextOrder)

	// 2. Atomically advance generation and swap active registry.
	h.mu.Lock()
	newGen := h.generation.Add(1)
	oldConnectors := make([]*managedConnector, 0, len(h.order))
	for _, id := range h.order {
		if mc, ok := h.connectors[id]; ok {
			oldConnectors = append(oldConnectors, mc)
		}
	}
	h.connectors = nextMap
	h.order = nextOrder
	h.writableIdx = nextWritable
	isRunning := h.running
	runCtx := h.runCtx
	h.mu.Unlock()

	// 3. Stop previous generation connectors cleanly before starting new ones (e.g. frees serial/TCP ports).
	stopCtx := ctx
	if stopCtx == nil {
		var cancel context.CancelFunc
		stopCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}
	for _, old := range oldConnectors {
		if err := old.conn.Stop(stopCtx); err != nil {
			h.logger.Warn("stop previous connector failed", "connectorId", old.cfg.ConnectorID, "error", err)
		}
	}

	// 4. Start new connectors if hub is running.
	var startErrs []error
	if isRunning && runCtx != nil {
		for _, id := range nextOrder {
			mc := nextMap[id]
			if err := mc.conn.Start(runCtx, newGen, h.guardedEmit); err != nil {
				h.recordError(mc.cfg.ConnectorType, "CONNECTOR_START_FAILED")
				h.logger.Warn("start connector failed during hot-reload",
					"connectorId", mc.cfg.ConnectorID, "type", mc.cfg.ConnectorType, "error", err)
				startErrs = append(startErrs, err)
			}
		}
	}
	h.reportActive(len(nextOrder))
	h.logger.Info("connector hub generation switched",
		"generation", newGen,
		"activeConnectors", len(nextOrder),
		"stoppedPrevious", len(oldConnectors),
	)
	return errors.Join(startErrs...)
}

// HasWritable reports whether any active connector owns a writable mapping for (subDeviceKey, propertyKey).
func (h *ConnectorHub) HasWritable(subDeviceKey, propertyKey string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.writableIdx[writeRouteKey(subDeviceKey, propertyKey)]
	return ok
}

// Write routes a southbound WriteCommand to the active connector owning (SubDeviceKey, PropertyKey).
func (h *ConnectorHub) Write(ctx context.Context, cmd WriteCommand) error {
	h.mu.RLock()
	connID, ok := h.writableIdx[writeRouteKey(cmd.SubDeviceKey, cmd.PropertyKey)]
	var mc *managedConnector
	if ok {
		mc = h.connectors[connID]
	}
	h.mu.RUnlock()

	if mc == nil {
		return fmt.Errorf("no writable connector mapped for %s.%s", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	if err := mc.conn.Write(ctx, cmd); err != nil {
		h.recordError(mc.cfg.ConnectorType, "CONNECTOR_WRITE_FAILED")
		return err
	}
	return nil
}

// Health returns deterministic health snapshots for all active connectors.
func (h *ConnectorHub) Health() []ConnectorHealth {
	h.mu.RLock()
	list := make([]*managedConnector, 0, len(h.order))
	for _, id := range h.order {
		if mc, ok := h.connectors[id]; ok {
			list = append(list, mc)
		}
	}
	h.mu.RUnlock()

	out := make([]ConnectorHealth, len(list))
	for i, mc := range list {
		out[i] = mc.conn.Health()
	}
	return out
}

// Stop gracefully shuts down all active connectors.
func (h *ConnectorHub) Stop(ctx context.Context) error {
	h.mu.Lock()
	h.running = false
	cancel := h.runCancel
	h.runCancel = nil
	list := make([]*managedConnector, 0, len(h.order))
	for _, id := range h.order {
		if mc, ok := h.connectors[id]; ok {
			list = append(list, mc)
		}
	}
	h.connectors = make(map[string]*managedConnector)
	h.order = nil
	h.writableIdx = make(map[string]string)
	h.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var errs []error
	for _, mc := range list {
		if err := mc.conn.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	h.reportActive(0)
	return errors.Join(errs...)
}

func (h *ConnectorHub) guardedEmit(ctx context.Context, sample PointSample) {
	// Drop stale samples from superseded generations (ADR 0648 / ADR 0828).
	if sample.Generation != h.generation.Load() {
		if h.metrics.OnPollResult != nil {
			h.metrics.OnPollResult(sample.ConnectorType, "stale_dropped")
		}
		return
	}
	if len(sample.Properties) == 0 {
		return
	}
	// Strip any ADR 0017 reserved identity keys as defense-in-depth.
	clean := make(map[string]json.RawMessage, len(sample.Properties))
	for k, v := range sample.Properties {
		if canonical.IsReservedIdentityKey(k) {
			continue
		}
		clean[k] = v
	}
	if len(clean) == 0 {
		return
	}
	sample.Properties = clean
	if h.metrics.OnPollResult != nil {
		h.metrics.OnPollResult(sample.ConnectorType, "ok")
	}
	if h.onSample != nil {
		h.onSample(ctx, sample)
	}
}

func (h *ConnectorHub) recordError(connType, errCode string) {
	h.totalErrs.Add(1)
	if h.metrics.OnPollResult != nil {
		h.metrics.OnPollResult(connType, "error")
	}
	if h.metrics.OnError != nil {
		h.metrics.OnError(connType, errCode)
	}
}

func (h *ConnectorHub) reportActive(n int) {
	if h.metrics.OnActiveChange != nil {
		h.metrics.OnActiveChange(n)
	}
}

func writeRouteKey(subDeviceKey, propertyKey string) string {
	return subDeviceKey + "\x00" + propertyKey
}

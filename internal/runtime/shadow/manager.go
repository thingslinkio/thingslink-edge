package shadow

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"reflect"
	"strings"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// DesiredDelta describes an active, unexpired, unconverged desired shadow delta for one sub-device.
type DesiredDelta struct {
	SubDeviceKey   string
	DesiredVersion int64
	Desired        map[string]json.RawMessage
	Delta          map[string]json.RawMessage
	ExpiresAtMs    *int64
}

// DownlinkPayload is the compact JSON payload pushed to a LAN sub-device on down/shadow/desired.
type DownlinkPayload struct {
	DesiredVersion int64                      `json:"desiredVersion"`
	Desired        map[string]json.RawMessage `json:"desired"`
	Delta          map[string]json.RawMessage `json:"delta"`
}

// Options configures the local D9 three-state shadow manager.
type Options struct {
	NowFn          func() time.Time
	ConnectorHub   *api.ConnectorHub
	DispatchLANFn  func(subDeviceKey string, payload []byte) error
	HasLANClientFn func(subDeviceKey string) bool
	OnConverged    func(subDeviceKey string, desiredVersion int64)
	Logger         *slog.Logger
}

// Manager implements D9 local three-state shadow caching, delta calculation, offline
// desired dispatch (to embedded LAN MQTT broker or southbound ConnectorHub), and
// convergence tracking across offline restarts.
type Manager struct {
	store  *sqlite.Store
	nowFn  func() time.Time
	hub    *api.ConnectorHub
	lanFn  func(subDeviceKey string, payload []byte) error
	hasLAN func(subDeviceKey string) bool
	onConv func(subDeviceKey string, desiredVersion int64)
	logger *slog.Logger
}

// New constructs a local three-state shadow Manager.
func New(store *sqlite.Store, opts Options) *Manager {
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		store:  store,
		nowFn:  nowFn,
		hub:    opts.ConnectorHub,
		lanFn:  opts.DispatchLANFn,
		hasLAN: opts.HasLANClientFn,
		onConv: opts.OnConverged,
		logger: logger,
	}
}

// OnReported merges newly reported properties into edge_shadow_reported_cache and checks
// whether the cached unexpired desired shadow for subDeviceKey has now locally converged.
func (m *Manager) OnReported(ctx context.Context, subDeviceKey string, props map[string]json.RawMessage, observedAt time.Time) (bool, int64, error) {
	if m == nil || m.store == nil || subDeviceKey == "" || len(props) == 0 {
		return false, 0, nil
	}
	if observedAt.IsZero() {
		observedAt = m.nowFn().UTC()
	}

	merged := make(map[string]json.RawMessage, len(props))
	if prev, err := m.store.GetShadowReportedCache(ctx, subDeviceKey); err == nil && prev != nil && strings.TrimSpace(prev.ReportedJSON) != "" {
		_ = json.Unmarshal([]byte(prev.ReportedJSON), &merged)
	}
	for k, v := range props {
		merged[k] = append(json.RawMessage(nil), v...)
	}
	encoded, err := json.Marshal(merged)
	if err != nil {
		return false, 0, fmt.Errorf("marshal reported shadow cache: %w", err)
	}
	if err := m.store.UpsertShadowReportedCache(ctx, subDeviceKey, string(encoded), observedAt.UnixMilli()); err != nil {
		return false, 0, err
	}

	desiredRow, err := m.store.GetShadowDesiredCache(ctx, subDeviceKey)
	if err != nil || desiredRow == nil || desiredRow.LocalConverged {
		return false, 0, err
	}
	if desiredRow.ExpiresAtMs != nil && *desiredRow.ExpiresAtMs <= observedAt.UnixMilli() {
		return false, 0, nil
	}
	desiredMap := make(map[string]json.RawMessage)
	if err := json.Unmarshal([]byte(desiredRow.DesiredJSON), &desiredMap); err != nil || len(desiredMap) == 0 {
		return false, 0, nil
	}

	delta := computeDelta(desiredMap, merged)
	if len(delta) == 0 {
		if err := m.store.MarkShadowDesiredConverged(ctx, subDeviceKey, desiredRow.DesiredVersion); err != nil {
			return false, 0, err
		}
		if m.onConv != nil {
			m.onConv(subDeviceKey, desiredRow.DesiredVersion)
		}
		m.logger.Info("local desired shadow converged",
			"subDeviceKey", subDeviceKey, "desiredVersion", desiredRow.DesiredVersion)
		return true, desiredRow.DesiredVersion, nil
	}
	return false, 0, nil
}

// PendingDelta calculates the unconverged, unexpired desired shadow delta for subDeviceKey.
// Returns (nil, nil) if there is no desired shadow, it is expired, or it already matches reported state.
func (m *Manager) PendingDelta(ctx context.Context, subDeviceKey string, now time.Time) (*DesiredDelta, error) {
	if m == nil || m.store == nil || subDeviceKey == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = m.nowFn().UTC()
	}
	desiredRow, err := m.store.GetShadowDesiredCache(ctx, subDeviceKey)
	if err != nil || desiredRow == nil || desiredRow.LocalConverged {
		return nil, err
	}
	if desiredRow.ExpiresAtMs != nil && *desiredRow.ExpiresAtMs <= now.UnixMilli() {
		return nil, nil
	}
	desiredMap := make(map[string]json.RawMessage)
	if err := json.Unmarshal([]byte(desiredRow.DesiredJSON), &desiredMap); err != nil || len(desiredMap) == 0 {
		return nil, nil
	}

	reportedMap := make(map[string]json.RawMessage)
	if repRow, err := m.store.GetShadowReportedCache(ctx, subDeviceKey); err == nil && repRow != nil && strings.TrimSpace(repRow.ReportedJSON) != "" {
		_ = json.Unmarshal([]byte(repRow.ReportedJSON), &reportedMap)
	}

	delta := computeDelta(desiredMap, reportedMap)
	if len(delta) == 0 {
		_ = m.store.MarkShadowDesiredConverged(ctx, subDeviceKey, desiredRow.DesiredVersion)
		return nil, nil
	}
	return &DesiredDelta{
		SubDeviceKey:   subDeviceKey,
		DesiredVersion: desiredRow.DesiredVersion,
		Desired:        desiredMap,
		Delta:          delta,
		ExpiresAtMs:    desiredRow.ExpiresAtMs,
	}, nil
}

// DispatchPendingForDevice pushes any pending desired delta for subDeviceKey to the LAN MQTT broker
// and/or writes matching writable properties via ConnectorHub.
func (m *Manager) DispatchPendingForDevice(ctx context.Context, subDeviceKey string) (bool, error) {
	if m == nil {
		return false, nil
	}
	pending, err := m.PendingDelta(ctx, subDeviceKey, m.nowFn().UTC())
	if err != nil || pending == nil {
		return false, err
	}

	dispatched := false
	if m.lanFn != nil {
		shouldSend := true
		if m.hasLAN != nil {
			shouldSend = m.hasLAN(subDeviceKey)
		}
		if shouldSend {
			payload, err := json.Marshal(DownlinkPayload{
				DesiredVersion: pending.DesiredVersion,
				Desired:        pending.Desired,
				Delta:          pending.Delta,
			})
			if err == nil {
				if err := m.lanFn(subDeviceKey, payload); err != nil {
					m.logger.Warn("dispatch desired shadow to LAN broker failed",
						"subDeviceKey", subDeviceKey, "desiredVersion", pending.DesiredVersion, "error", err)
				} else {
					dispatched = true
				}
			}
		}
	}

	if m.hub != nil {
		for propKey, rawVal := range pending.Delta {
			if !m.hub.HasWritable(subDeviceKey, propKey) {
				continue
			}
			if err := m.hub.Write(ctx, api.WriteCommand{
				SubDeviceKey: subDeviceKey,
				PropertyKey:  propKey,
				Value:        rawVal,
			}); err != nil {
				m.logger.Warn("dispatch desired shadow via ConnectorHub write failed",
					"subDeviceKey", subDeviceKey, "propertyKey", propKey, "error", err)
			} else {
				dispatched = true
			}
		}
	}
	return dispatched, nil
}

// DispatchAllPending iterates all cached desired shadows and dispatches any unconverged deltas.
func (m *Manager) DispatchAllPending(ctx context.Context) (int, error) {
	if m == nil || m.store == nil {
		return 0, nil
	}
	rows, err := m.store.ListShadowDesiredCache(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, r := range rows {
		if r.LocalConverged {
			continue
		}
		ok, err := m.DispatchPendingForDevice(ctx, r.SubDeviceKey)
		if err != nil {
			return count, err
		}
		if ok {
			count++
		}
	}
	return count, nil
}

func computeDelta(desired, reported map[string]json.RawMessage) map[string]json.RawMessage {
	delta := make(map[string]json.RawMessage)
	for k, want := range desired {
		got, exists := reported[k]
		if !exists || !jsonValuesEqual(want, got) {
			delta[k] = append(json.RawMessage(nil), want...)
		}
	}
	return delta
}

func jsonValuesEqual(a, b json.RawMessage) bool {
	as := strings.TrimSpace(string(a))
	bs := strings.TrimSpace(string(b))
	if as == bs {
		return true
	}
	if ra, okA := parseRat(as); okA {
		if rb, okB := parseRat(bs); okB {
			return ra.Cmp(rb) == 0
		}
		return false
	}
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

func parseRat(s string) (*big.Rat, bool) {
	if s == "" || (s[0] != '-' && (s[0] < '0' || s[0] > '9')) {
		return nil, false
	}
	return new(big.Rat).SetString(s)
}

package envelope

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ClockSkewStatus mirrors the frozen up/edge/status clockSkewStatus closed set.
type ClockSkewStatus string

const (
	ClockSkewOK       ClockSkewStatus = "OK"
	ClockSkewWarn     ClockSkewStatus = "SKEW_WARN"
	ClockSkewUnsynced ClockSkewStatus = "UNSYNCED"
)

// Valid checks whether status is inside the frozen closed set.
func (s ClockSkewStatus) Valid() bool {
	return s == ClockSkewOK || s == ClockSkewWarn || s == ClockSkewUnsynced
}

const (
	// ClockSkewOKThreshold is <= 30s drift between local UTC and cloud serverTime.
	ClockSkewOKThreshold = 30 * time.Second
	// ClockSkewWarnThreshold is <= 5m drift between local UTC and cloud serverTime.
	ClockSkewWarnThreshold = 5 * time.Minute
)

var (
	// MinValidRTC is 2020-01-01T00:00:00Z; any RTC reading prior to this is UNSYNCED.
	MinValidRTC = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

	// ErrClockUnsynced indicates the local RTC is pre-2020 or excessively drifted.
	ErrClockUnsynced = errors.New("clock is unsynced")
	// ErrFutureOccurredAt indicates a candidate occurredAt would forge a future timestamp.
	ErrFutureOccurredAt = errors.New("refusing to forge future occurredAt while clock is unsynced or ahead")
)

// ClockGuard tracks local UTC clock skew against authenticated ThingsLink Cloud serverTime
// and prevents forging future occurredAt timestamps when the local RTC is unsynced.
type ClockGuard struct {
	mu           sync.RWMutex
	nowFn        func() time.Time
	monoNowFn    func() time.Time
	status       ClockSkewStatus
	synced       bool
	lastSkew     time.Duration // local - server (positive means local clock is ahead)
	serverAtSync time.Time
	monoAtSync   time.Time
}

// NewClockGuard constructs a ClockGuard using wall clock nowFn (defaults to time.Now).
func NewClockGuard(nowFn func() time.Time) *ClockGuard {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ClockGuard{
		nowFn:     nowFn,
		monoNowFn: time.Now,
		status:    ClockSkewUnsynced,
	}
}

// ObserveServerTime compares local UTC against cloud serverTimeMs (compensated by half RTT)
// and updates status: OK (<= 30s), SKEW_WARN (30s..5m), UNSYNCED (RTC pre-2020 or > 5m).
func (g *ClockGuard) ObserveServerTime(serverTimeMs int64, rtt time.Duration) ClockSkewStatus {
	if rtt < 0 {
		rtt = 0
	}
	serverNow := time.UnixMilli(serverTimeMs).UTC().Add(rtt / 2)
	localNow := g.nowFn().UTC()
	monoNow := g.monoNowFn()

	skew := localNow.Sub(serverNow) // > 0 means local is ahead of server
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}

	var st ClockSkewStatus
	switch {
	case localNow.Before(MinValidRTC):
		st = ClockSkewUnsynced
	case absSkew <= ClockSkewOKThreshold:
		st = ClockSkewOK
	case absSkew <= ClockSkewWarnThreshold:
		st = ClockSkewWarn
	default:
		st = ClockSkewUnsynced
	}

	g.mu.Lock()
	g.synced = true
	g.status = st
	g.lastSkew = skew
	g.serverAtSync = serverNow
	g.monoAtSync = monoNow
	g.mu.Unlock()
	return st
}

// Status returns the current clock skew status. Even before cloud sync, a pre-2020 RTC is UNSYNCED.
func (g *ClockGuard) Status() ClockSkewStatus {
	g.mu.RLock()
	synced := g.synced
	st := g.status
	g.mu.RUnlock()

	if g.nowFn().UTC().Before(MinValidRTC) {
		return ClockSkewUnsynced
	}
	if !synced {
		return ClockSkewUnsynced
	}
	return st
}

// SkewSeconds returns the signed local-minus-server skew in seconds (0 if never synced).
func (g *ClockGuard) SkewSeconds() float64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.lastSkew.Seconds()
}

// EstimatedCloudNow returns the monotonic-anchored cloud UTC estimate if synced, else false.
func (g *ClockGuard) EstimatedCloudNow() (time.Time, bool) {
	if g == nil {
		return time.Time{}, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.synced {
		return time.Time{}, false
	}
	elapsed := g.monoNowFn().Sub(g.monoAtSync)
	if elapsed < 0 {
		elapsed = 0
	}
	return g.serverAtSync.Add(elapsed).UTC(), true
}

// NowUTC returns the cloud-corrected UTC timestamp when synced with ThingsLink Cloud,
// falling back to local UTC time during offline cold boot before time sync.
func (g *ClockGuard) NowUTC() time.Time {
	if g == nil {
		return time.Now().UTC()
	}
	if est, ok := g.EstimatedCloudNow(); ok {
		return est
	}
	return g.nowFn().UTC()
}

// SafeOccurredAt validates a candidate occurredAt timestamp (defaulting to local UTC now if zero).
// It refuses pre-2020 timestamps and refuses forging future occurredAt timestamps when unsynced
// or ahead of cloud server time.
func (g *ClockGuard) SafeOccurredAt(candidate time.Time) (time.Time, error) {
	localNow := g.nowFn().UTC()
	if candidate.IsZero() {
		candidate = localNow
	} else {
		candidate = candidate.UTC()
	}

	if candidate.Before(MinValidRTC) {
		return time.Time{}, fmt.Errorf("%w: timestamp %s predates 2020-01-01", ErrClockUnsynced, candidate.Format(time.RFC3339))
	}

	g.mu.RLock()
	synced := g.synced
	st := g.status
	serverAtSync := g.serverAtSync
	monoAtSync := g.monoAtSync
	g.mu.RUnlock()

	if !synced {
		// Offline local-first boot before cloud sync: refuse local pre-2020 or caller-forged future timestamps.
		if localNow.Before(MinValidRTC) {
			return time.Time{}, fmt.Errorf("%w: local RTC %s predates 2020-01-01", ErrClockUnsynced, localNow.Format(time.RFC3339))
		}
		if candidate.After(localNow.Add(5 * time.Second)) {
			return time.Time{}, fmt.Errorf("%w: candidate %s exceeds local UTC %s while unsynced",
				ErrFutureOccurredAt, candidate.Format(time.RFC3339), localNow.Format(time.RFC3339))
		}
		return candidate, nil
	}

	elapsed := g.monoNowFn().Sub(monoAtSync)
	if elapsed < 0 {
		elapsed = 0
	}
	estServerNow := serverAtSync.Add(elapsed).UTC()

	if st == ClockSkewUnsynced {
		// Never forge a future occurredAt relative to cloud serverTime when unsynced.
		if candidate.After(estServerNow) {
			return time.Time{}, fmt.Errorf("%w: candidate %s is ahead of cloud serverTime %s",
				ErrFutureOccurredAt, candidate.Format(time.RFC3339), estServerNow.Format(time.RFC3339))
		}
		if localNow.Before(MinValidRTC) {
			return time.Time{}, fmt.Errorf("%w: local RTC predates 2020-01-01", ErrClockUnsynced)
		}
		return time.Time{}, fmt.Errorf("%w: clock skew exceeds 5m threshold", ErrClockUnsynced)
	}

	// Even in OK/SKEW_WARN, never exceed ThingsLink's +5min future tolerance.
	if candidate.After(estServerNow.Add(ClockSkewWarnThreshold)) {
		return time.Time{}, fmt.Errorf("%w: candidate %s exceeds serverTime + 5m", ErrFutureOccurredAt, candidate.Format(time.RFC3339))
	}
	return candidate, nil
}

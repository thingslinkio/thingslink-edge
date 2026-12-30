package broker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	localSecretPrefix      = "tlelc1."
	supportedHashAlgorithm = "PBKDF2_HMAC_SHA256"
	minHashIterations      = 100000
	maxFailureTrackerKeys  = 4096
	failureLockThreshold   = 5
	maxAuthLockout         = 30 * time.Second
)

var safeDeviceKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// AuthDecision reports the outcome of a LAN sub-device authentication check (never contains plaintext secrets).
type AuthDecision struct {
	Allowed      bool
	SubDeviceKey string
	CredentialID string
	ModelVersion string
	Reason       string // "ok" | "rate_limited" | "invalid_format" | "not_found" | "expired" | "bad_secret"
}

type cachedSubDevice struct {
	subDeviceID  string
	deviceTypeID string
	modelVersion string
	enabled      bool
	credentials  []cachedCredential
}

type cachedCredential struct {
	credentialID   string
	hashAlgorithm  string
	hashIterations int
	salt           []byte
	expectedHash   []byte
	expiresAt      *time.Time
}

type failureRecord struct {
	consecutive int
	lockedUntil time.Time
	lastSeen    time.Time
}

// Authenticator performs zero-trust offline PBKDF2-HMAC-SHA256 verification of LAN sub-device
// tlelc1.* credentials cached from /device-access/v1/edge/snapshots/topology (D10 / ADR 0830).
type Authenticator struct {
	projectKey string
	nowFn      func() time.Time

	mu      sync.RWMutex
	devices map[string]cachedSubDevice // key: subDeviceKey

	failMu   sync.Mutex
	failures map[string]*failureRecord
}

// NewAuthenticator creates a LAN sub-device credential authenticator bound to projectKey.
func NewAuthenticator(projectKey string, nowFn func() time.Time) *Authenticator {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Authenticator{
		projectKey: projectKey,
		nowFn:      nowFn,
		devices:    make(map[string]cachedSubDevice),
		failures:   make(map[string]*failureRecord),
	}
}

// ReloadFromStore hydrates the in-memory credential cache atomically from SQLite WAL.
func (a *Authenticator) ReloadFromStore(ctx context.Context, store *sqlite.Store) error {
	if store == nil {
		return nil
	}
	subs, err := store.ListTopologySubDevices(ctx)
	if err != nil {
		return err
	}
	creds, err := store.ListAllLocalCredentials(ctx)
	if err != nil {
		return err
	}

	credsBySub := make(map[string][]cachedCredential, len(subs))
	for _, row := range creds {
		parsed, ok := parseCachedCredential(row.CredentialID, row.HashAlgorithm, row.HashIterations, row.SaltB64, row.SecretHashB64, row.ExpiresAtMs)
		if !ok {
			continue
		}
		credsBySub[row.SubDeviceKey] = append(credsBySub[row.SubDeviceKey], parsed)
	}

	next := make(map[string]cachedSubDevice, len(subs))
	for _, sd := range subs {
		next[sd.SubDeviceKey] = cachedSubDevice{
			subDeviceID:  sd.SubDeviceID,
			deviceTypeID: sd.DeviceTypeID,
			modelVersion: sd.ModelVersion,
			enabled:      sd.Enabled,
			credentials:  credsBySub[sd.SubDeviceKey],
		}
	}

	a.mu.Lock()
	a.devices = next
	a.mu.Unlock()
	return nil
}

// CredentialCount returns the total number of cached local credential hashes across all managed sub-devices.
func (a *Authenticator) CredentialCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	n := 0
	for _, dev := range a.devices {
		n += len(dev.credentials)
	}
	return n
}

// UpdateFromSnapshot atomically updates the in-memory cache from a fresh /snapshots/topology payload.
func (a *Authenticator) UpdateFromSnapshot(snap envelope.TopologySnapshot) {
	next := make(map[string]cachedSubDevice, len(snap.SubDevices))
	for _, sd := range snap.SubDevices {
		creds := make([]cachedCredential, 0, len(sd.LocalCredentials))
		for _, c := range sd.LocalCredentials {
			var expMs *int64
			if c.ExpiresAt != nil && *c.ExpiresAt != "" {
				if t, err := envelope.ParseRFC3339UTC(*c.ExpiresAt); err == nil {
					v := t.UnixMilli()
					expMs = &v
				}
			}
			if parsed, ok := parseCachedCredential(c.CredentialID, c.HashAlgorithm, c.HashIterations, c.SaltB64, c.SecretHashB64, expMs); ok {
				creds = append(creds, parsed)
			}
		}
		next[sd.SubDeviceKey] = cachedSubDevice{
			subDeviceID:  sd.SubDeviceID,
			deviceTypeID: sd.DeviceTypeID,
			modelVersion: sd.ModelVersion,
			enabled:      sd.Enabled,
			credentials:  creds,
		}
	}

	a.mu.Lock()
	a.devices = next
	a.mu.Unlock()
}

// Authenticate verifies username ("{projectKey}/{subDeviceKey}" or "{subDeviceKey}") and
// password ("tlelc1....") via constant-time PBKDF2-HMAC-SHA256 with per-source backoff throttling.
func (a *Authenticator) Authenticate(remoteAddr, username, password string) AuthDecision {
	now := a.nowFn().UTC()
	sourceKey := normalizeRateLimitKey(remoteAddr, username)

	if a.isLockedOut(sourceKey, now) {
		return AuthDecision{Allowed: false, Reason: "rate_limited"}
	}

	subKey, ok := a.parseUsername(username)
	if !ok || !strings.HasPrefix(password, localSecretPrefix) || len(password) <= len(localSecretPrefix) {
		a.recordFailure(sourceKey, now)
		return AuthDecision{Allowed: false, Reason: "invalid_format"}
	}

	a.mu.RLock()
	dev, exists := a.devices[subKey]
	a.mu.RUnlock()
	if !exists || !dev.enabled || len(dev.credentials) == 0 {
		a.recordFailure(sourceKey, now)
		return AuthDecision{Allowed: false, Reason: "not_found"}
	}

	sawExpired := false
	for _, cred := range dev.credentials {
		if cred.expiresAt != nil && !now.Before(*cred.expiresAt) {
			sawExpired = true
			continue
		}
		derived := pbkdf2.Key([]byte(password), cred.salt, cred.hashIterations, len(cred.expectedHash), sha256.New)
		if subtle.ConstantTimeCompare(derived, cred.expectedHash) == 1 {
			a.clearFailure(sourceKey)
			mv := dev.modelVersion
			if mv == "" {
				mv = "1.0.0"
			}
			return AuthDecision{
				Allowed:      true,
				SubDeviceKey: subKey,
				CredentialID: cred.credentialID,
				ModelVersion: mv,
				Reason:       "ok",
			}
		}
	}

	a.recordFailure(sourceKey, now)
	if sawExpired {
		return AuthDecision{Allowed: false, Reason: "expired"}
	}
	return AuthDecision{Allowed: false, Reason: "bad_secret"}
}

// IsCredentialStillValid checks whether subDeviceKey is still enabled and credentialID is still active & unexpired.
func (a *Authenticator) IsCredentialStillValid(subDeviceKey, credentialID string, now time.Time) bool {
	if now.IsZero() {
		now = a.nowFn().UTC()
	}
	a.mu.RLock()
	dev, exists := a.devices[subDeviceKey]
	a.mu.RUnlock()
	if !exists || !dev.enabled {
		return false
	}
	for _, c := range dev.credentials {
		if c.credentialID == credentialID {
			if c.expiresAt != nil && !now.Before(*c.expiresAt) {
				return false
			}
			return true
		}
	}
	return false
}

// DeviceTypeAndModelVersion returns the cached deviceTypeID and modelVersion for subDeviceKey.
func (a *Authenticator) DeviceTypeAndModelVersion(subDeviceKey string) (deviceTypeID, modelVersion string, ok bool) {
	a.mu.RLock()
	dev, exists := a.devices[subDeviceKey]
	a.mu.RUnlock()
	if !exists {
		return "", "", false
	}
	return dev.deviceTypeID, dev.modelVersion, true
}

func (a *Authenticator) parseUsername(username string) (string, bool) {
	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		return "", false
	}
	if strings.Contains(trimmed, "/") {
		parts := strings.Split(trimmed, "/")
		if len(parts) != 2 || parts[0] != a.projectKey {
			return "", false
		}
		trimmed = parts[1]
	}
	if !safeDeviceKeyRe.MatchString(trimmed) {
		return "", false
	}
	return trimmed, true
}

func parseCachedCredential(id, alg string, iters int, saltB64, hashB64 string, expMs *int64) (cachedCredential, bool) {
	if id == "" || alg != supportedHashAlgorithm || iters < minHashIterations {
		return cachedCredential{}, false
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) == 0 {
		return cachedCredential{}, false
	}
	expected, err := base64.StdEncoding.DecodeString(hashB64)
	if err != nil || len(expected) == 0 {
		return cachedCredential{}, false
	}
	var exp *time.Time
	if expMs != nil {
		t := time.UnixMilli(*expMs).UTC()
		exp = &t
	}
	return cachedCredential{
		credentialID:   id,
		hashAlgorithm:  alg,
		hashIterations: iters,
		salt:           salt,
		expectedHash:   expected,
		expiresAt:      exp,
	}, true
}

func normalizeRateLimitKey(remoteAddr, username string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if host == "" {
		host = "unknown"
	}
	return host + "|" + strings.TrimSpace(username)
}

func (a *Authenticator) isLockedOut(key string, now time.Time) bool {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	rec, ok := a.failures[key]
	if !ok {
		return false
	}
	return now.Before(rec.lockedUntil)
}

func (a *Authenticator) recordFailure(key string, now time.Time) {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	if len(a.failures) >= maxFailureTrackerKeys {
		// Bounded O(1) memory: reset map if full to prevent DoS memory exhaustion.
		a.failures = make(map[string]*failureRecord)
	}
	rec, ok := a.failures[key]
	if !ok {
		rec = &failureRecord{}
		a.failures[key] = rec
	}
	rec.consecutive++
	rec.lastSeen = now
	if rec.consecutive >= failureLockThreshold {
		shift := rec.consecutive - failureLockThreshold
		if shift > 5 {
			shift = 5
		}
		lockDur := time.Second << shift
		if lockDur > maxAuthLockout {
			lockDur = maxAuthLockout
		}
		rec.lockedUntil = now.Add(lockDur)
	}
}

func (a *Authenticator) clearFailure(key string) {
	a.failMu.Lock()
	delete(a.failures, key)
	a.failMu.Unlock()
}

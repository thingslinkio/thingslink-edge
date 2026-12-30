package secrets

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// CertReloader provides fail-safe, thread-safe X.509 mTLS dual-certificate hot rotation (ADR 0821).
// Both Northbound MQTT and HTTPS clients share its GetClientCertificate callback so rotated
// certificates take effect on the next TLS handshake without restarting the edge daemon.
type CertReloader struct {
	certFile       string
	keyFile        string
	reloadInterval time.Duration
	nowFn          func() time.Time
	logger         *slog.Logger

	mu           sync.RWMutex
	current      *tls.Certificate
	certMtime    time.Time
	keyMtime     time.Time
	combinedHash string
	onReload     func(result string) // "ok" | "unchanged" | "error"

	runMu  sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// CertReloaderOptions configures optional callbacks and clock overrides.
type CertReloaderOptions struct {
	ReloadInterval time.Duration
	NowFn          func() time.Time
	OnReload       func(result string)
	Logger         *slog.Logger
}

// NewCertReloader validates and loads the initial client certificate and 0600 private key.
func NewCertReloader(certFile, keyFile string, opts CertReloaderOptions) (*CertReloader, error) {
	interval := opts.ReloadInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	r := &CertReloader{
		certFile:       certFile,
		keyFile:        keyFile,
		reloadInterval: interval,
		nowFn:          nowFn,
		onReload:       opts.OnReload,
		logger:         logger,
	}
	cert, cMtime, kMtime, hash, err := r.loadValidated()
	if err != nil {
		return nil, err
	}
	r.current = cert
	r.certMtime = cMtime
	r.keyMtime = kMtime
	r.combinedHash = hash
	return r, nil
}

// SetOnReload attaches a metrics/audit callback after construction.
func (r *CertReloader) SetOnReload(fn func(result string)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onReload = fn
	r.mu.Unlock()
}

// GetClientCertificate implements tls.Config.GetClientCertificate, returning the current valid cert.
func (r *CertReloader) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if r == nil {
		return nil, fmt.Errorf("cert reloader is nil")
	}
	r.mu.RLock()
	cert := r.current
	r.mu.RUnlock()
	if cert == nil {
		return nil, fmt.Errorf("no valid client certificate loaded")
	}
	return cert, nil
}

// CurrentFingerprintSHA256 returns the SHA-256 hex digest of the active leaf certificate DER bytes.
func (r *CertReloader) CurrentFingerprintSHA256() string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	cert := r.current
	r.mu.RUnlock()
	if cert == nil || len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// Reload forces an immediate validation and atomic swap (e.g., on SIGHUP).
// Fail-Safe: any permission, parse, mismatch, or expiry error keeps the existing valid certificate intact.
func (r *CertReloader) Reload() (bool, error) {
	return r.reload(true)
}

// CheckAndReload inspects file mtimes and SHA-256 digests, reloading only when content changed.
// Fail-Safe: errors NEVER overwrite the active valid certificate.
func (r *CertReloader) CheckAndReload() (bool, error) {
	return r.reload(false)
}

func (r *CertReloader) reload(force bool) (bool, error) {
	if r == nil {
		return false, nil
	}
	if !force {
		cInfo, err1 := os.Stat(r.certFile)
		kInfo, err2 := os.Stat(r.keyFile)
		if err1 != nil || err2 != nil {
			err := firstErr(err1, err2)
			r.logger.Warn("mTLS certificate stat failed during reload; keeping existing valid certificate", "error", err)
			r.notify("error")
			return false, err
		}
		r.mu.RLock()
		sameMtime := cInfo.ModTime().Equal(r.certMtime) && kInfo.ModTime().Equal(r.keyMtime)
		r.mu.RUnlock()
		if sameMtime {
			return false, nil
		}
	}

	cert, cMtime, kMtime, hash, err := r.loadValidated()
	if err != nil {
		r.logger.Warn("mTLS certificate hot-reload rejected (fail-safe: retaining previous valid certificate)", "error", err)
		r.notify("error")
		return false, err
	}

	r.mu.Lock()
	unchanged := hash == r.combinedHash
	r.certMtime = cMtime
	r.keyMtime = kMtime
	if !unchanged {
		r.current = cert
		r.combinedHash = hash
	}
	r.mu.Unlock()

	if unchanged {
		r.notify("unchanged")
		return false, nil
	}
	r.logger.Info("mTLS client certificate hot-reloaded successfully", "leafSha256", r.CurrentFingerprintSHA256())
	r.notify("ok")
	return true, nil
}

// Start launches the periodic background file watcher until ctx is canceled or Stop is called.
func (r *CertReloader) Start(ctx context.Context) {
	if r == nil {
		return
	}
	r.runMu.Lock()
	if r.cancel != nil {
		r.runMu.Unlock()
		return
	}
	watchCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.wg.Add(1)
	r.runMu.Unlock()

	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(r.reloadInterval)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				_, _ = r.CheckAndReload()
			}
		}
	}()
}

// Stop halts the background file watcher and waits for the goroutine to exit cleanly.
func (r *CertReloader) Stop() {
	if r == nil {
		return
	}
	r.runMu.Lock()
	cancel := r.cancel
	r.cancel = nil
	r.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	r.wg.Wait()
}

func (r *CertReloader) loadValidated() (*tls.Certificate, time.Time, time.Time, string, error) {
	if err := checkSecretFilePermissions(r.keyFile, "client_key_file"); err != nil {
		return nil, time.Time{}, time.Time{}, "", err
	}
	cInfo, err := os.Stat(r.certFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("stat client_cert_file: %w", err)
	}
	if !cInfo.Mode().IsRegular() {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("client_cert_file must be a regular file")
	}
	kInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("stat client_key_file: %w", err)
	}
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("read client_cert_file: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("read client_key_file: %w", err)
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("parse/match x509_mtls keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("x509_mtls certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("parse leaf x509 certificate: %w", err)
	}
	pair.Leaf = leaf

	now := r.nowFn().UTC()
	if now.After(leaf.NotAfter) {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("x509_mtls certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	// Allow up to 5 minutes clock skew before NotBefore for newly rotated certificates.
	if now.Add(5 * time.Minute).Before(leaf.NotBefore) {
		return nil, time.Time{}, time.Time{}, "", fmt.Errorf("x509_mtls certificate not valid until %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}

	h := sha256.New()
	_, _ = h.Write(certPEM)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(keyPEM)
	combined := hex.EncodeToString(h.Sum(nil))
	return &pair, cInfo.ModTime(), kInfo.ModTime(), combined, nil
}

func (r *CertReloader) notify(result string) {
	r.mu.RLock()
	fn := r.onReload
	r.mu.RUnlock()
	if fn != nil {
		fn(result)
	}
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

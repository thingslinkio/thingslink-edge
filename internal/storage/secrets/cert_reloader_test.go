package secrets

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func generateCertWithWindow(t *testing.T, cn string, serial int64, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestCertReloaderHotRotationAndFailSafeRetention(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")

	now := time.Now().UTC()
	cert1, key1 := generateCertWithWindow(t, "gw-v1", 101, now.Add(-time.Hour), now.Add(2*time.Hour))
	cert2, key2 := generateCertWithWindow(t, "gw-v2", 102, now.Add(-time.Hour), now.Add(4*time.Hour))
	expiredCert, expiredKey := generateCertWithWindow(t, "gw-expired", 103, now.Add(-4*time.Hour), now.Add(-time.Hour))

	if err := os.WriteFile(certPath, cert1, 0o644); err != nil {
		t.Fatalf("write cert1: %v", err)
	}
	if err := os.WriteFile(keyPath, key1, 0o600); err != nil {
		t.Fatalf("write key1: %v", err)
	}

	var reloadEvents []string
	reloader, err := NewCertReloader(certPath, keyPath, CertReloaderOptions{
		ReloadInterval: 50 * time.Millisecond,
		OnReload: func(res string) {
			reloadEvents = append(reloadEvents, res)
		},
	})
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	fp1 := reloader.CurrentFingerprintSHA256()
	if fp1 == "" {
		t.Fatal("expected non-empty initial leaf SHA-256 fingerprint")
	}

	// 1. Force reload with unchanged files -> unchanged, same cert.
	swapped, err := reloader.Reload()
	if err != nil || swapped {
		t.Fatalf("expected unchanged reload: swapped=%v err=%v", swapped, err)
	}

	// 2. Fail-Safe: mismatched cert2 + key1 MUST fail and RETAIN cert1!
	if err := os.WriteFile(certPath, cert2, 0o644); err != nil {
		t.Fatalf("write cert2 mismatched: %v", err)
	}
	if swapped, err := reloader.Reload(); err == nil || swapped {
		t.Fatalf("expected mismatched keypair reload to fail, got swapped=%v err=%v", swapped, err)
	}
	if reloader.CurrentFingerprintSHA256() != fp1 {
		t.Fatal("fail-safe violated: mismatched reload overwrote valid cert1")
	}

	// 3. Fail-Safe: expired cert+key MUST fail and RETAIN cert1!
	if err := os.WriteFile(certPath, expiredCert, 0o644); err != nil {
		t.Fatalf("write expiredCert: %v", err)
	}
	if err := os.WriteFile(keyPath, expiredKey, 0o600); err != nil {
		t.Fatalf("write expiredKey: %v", err)
	}
	if swapped, err := reloader.Reload(); err == nil || swapped {
		t.Fatalf("expected expired cert reload to fail, got swapped=%v err=%v", swapped, err)
	}
	if reloader.CurrentFingerprintSHA256() != fp1 {
		t.Fatal("fail-safe violated: expired cert overwrote valid cert1")
	}

	// 4. Fail-Safe: insecure key permission 0644 MUST fail and RETAIN cert1!
	if err := os.WriteFile(certPath, cert2, 0o644); err != nil {
		t.Fatalf("write cert2: %v", err)
	}
	if err := os.WriteFile(keyPath, key2, 0o644); err != nil {
		t.Fatalf("write key2 0644: %v", err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if swapped, err := reloader.Reload(); err == nil || swapped {
		t.Fatalf("expected 0644 key reload to fail, got swapped=%v err=%v", swapped, err)
	}
	if reloader.CurrentFingerprintSHA256() != fp1 {
		t.Fatal("fail-safe violated: insecure key perm overwrote valid cert1")
	}

	// 5. Valid hot rotation: chmod 0600 on key2 -> swaps atomically to cert2!
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	swapped, err = reloader.Reload()
	if err != nil || !swapped {
		t.Fatalf("expected valid cert2 hot reload to succeed: swapped=%v err=%v", swapped, err)
	}
	fp2 := reloader.CurrentFingerprintSHA256()
	if fp2 == "" || fp2 == fp1 {
		t.Fatalf("expected fingerprint to change after hot rotation: fp1=%s fp2=%s", fp1, fp2)
	}
	gotCert, err := reloader.GetClientCertificate(nil)
	if err != nil || gotCert.Leaf == nil || gotCert.Leaf.Subject.CommonName != "gw-v2" {
		t.Fatalf("GetClientCertificate did not return rotated gw-v2 leaf: %+v err=%v", gotCert, err)
	}

	// 6. Background watcher Start/Stop exits with 0 goroutine leak.
	baseG := runtime.NumGoroutine()
	reloader.Start(t.Context())
	time.Sleep(80 * time.Millisecond)
	reloader.Stop()
	time.Sleep(20 * time.Millisecond)
	if delta := runtime.NumGoroutine() - baseG; delta > 2 {
		t.Fatalf("CertReloader leaked goroutines: base=%d now=%d", baseG, runtime.NumGoroutine())
	}
}

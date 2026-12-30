package secrets

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

func TestSecretStringAlwaysRedacted(t *testing.T) {
	const rawSecret = "super-secret-device-token-999"
	s := NewSecretString(rawSecret)
	if got := fmt.Sprint(s); strings.Contains(got, rawSecret) || got != redactedPlaceholder {
		t.Fatalf("fmt.Sprint leaked secret: %q", got)
	}
	if got := fmt.Sprintf("%#v", s); strings.Contains(got, rawSecret) {
		t.Fatalf("fmt %%#v leaked secret: %q", got)
	}
	if got := s.LogValue().String(); strings.Contains(got, rawSecret) {
		t.Fatalf("LogValue leaked secret: %q", got)
	}
	b, err := json.Marshal(s)
	if err != nil || strings.Contains(string(b), rawSecret) {
		t.Fatalf("MarshalJSON leaked secret: %s %v", b, err)
	}
	if s.Value() != rawSecret {
		t.Fatal("Value() did not return underlying token")
	}
}

func TestLoadTokenEnforcesPermissionsAndNonEmpty(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "access.token")
	if err := os.WriteFile(tokPath, []byte("tok-abc-123\n"), 0o644); err != nil {
		t.Fatalf("write token: %v", err)
	}

	cfg := config.DefaultConfig().Cloud
	cfg.Auth.Mode = config.AuthModeToken
	cfg.Auth.AccessTokenFile = tokPath

	// 0644 MUST be rejected.
	if _, err := Load(cfg); err == nil {
		t.Fatal("expected 0644 access_token_file to be rejected")
	}

	// 0600 MUST succeed.
	if err := os.Chmod(tokPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	creds, err := Load(cfg)
	if err != nil {
		t.Fatalf("Load(0600) failed: %v", err)
	}
	if creds.AccessToken() != "tok-abc-123" {
		t.Fatalf("unexpected token")
	}
	if strings.Contains(creds.String(), "tok-abc-123") {
		t.Fatalf("Credentials.String leaked token: %s", creds.String())
	}
	tlsCfg := creds.TLSConfigForHost("api.thingslink.io")
	if tlsCfg.MinVersion != tls.VersionTLS12 || tlsCfg.InsecureSkipVerify || tlsCfg.ServerName != "api.thingslink.io" {
		t.Fatalf("TLS config not properly hardened: %+v", tlsCfg)
	}

	// Empty token file rejected.
	if err := os.WriteFile(tokPath, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("write empty token: %v", err)
	}
	if _, err := Load(cfg); err == nil {
		t.Fatal("expected empty token file to be rejected")
	}

	// v2_token mode enforces 0600 on project_secret_file as well.
	if err := os.WriteFile(tokPath, []byte("tok-abc-123\n"), 0o600); err != nil {
		t.Fatalf("rewrite token: %v", err)
	}
	projSecPath := filepath.Join(dir, "project.secret")
	if err := os.WriteFile(projSecPath, []byte("proj-secret-999\n"), 0o644); err != nil {
		t.Fatalf("write project secret: %v", err)
	}
	v2Cfg := config.DefaultConfig().Cloud
	v2Cfg.Auth.Mode = config.AuthModeToken
	v2Cfg.Auth.AuthStyle = config.AuthStyleV2Token
	v2Cfg.Auth.AccessTokenFile = tokPath
	v2Cfg.Auth.ProjectSecretFile = projSecPath
	if _, err := Load(v2Cfg); err == nil {
		t.Fatal("expected 0644 project_secret_file to be rejected")
	}
	if err := os.Chmod(projSecPath, 0o600); err != nil {
		t.Fatalf("chmod 0600 project secret: %v", err)
	}
	v2Creds, err := Load(v2Cfg)
	if err != nil {
		t.Fatalf("Load(v2_token 0600) failed: %v", err)
	}
	if v2Creds.ProjectSecret() != "proj-secret-999" || strings.Contains(v2Creds.String(), "proj-secret-999") {
		t.Fatalf("unexpected v2_token project secret handling: %s", v2Creds.String())
	}
}

func TestLoadX509MTLSAndCustomCA(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	caPath := filepath.Join(dir, "ca.crt")

	certPEM, keyPEM := generateTestCert(t)
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(caPath, certPEM, 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o640); err != nil {
		t.Fatalf("write key: %v", err)
	}

	cfg := config.DefaultConfig().Cloud
	cfg.Auth.Mode = config.AuthModeX509MTLS
	cfg.Auth.ClientCertFile = certPath
	cfg.Auth.ClientKeyFile = keyPath
	cfg.TLS.CACertFile = caPath
	cfg.TLS.MinVersion = "1.3"

	// 0640 key MUST be rejected.
	if _, err := Load(cfg); err == nil {
		t.Fatal("expected 0640 client_key_file to be rejected")
	}

	// 0600 key MUST succeed.
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	creds, err := Load(cfg)
	if err != nil {
		t.Fatalf("Load(x509_mtls) failed: %v", err)
	}
	tlsCfg := creds.TLSConfigForHost("edge.local")
	if tlsCfg.MinVersion != tls.VersionTLS13 || tlsCfg.RootCAs == nil || tlsCfg.GetClientCertificate == nil || tlsCfg.InsecureSkipVerify {
		t.Fatalf("unexpected mTLS config: min=%x rootCAs=%v getClientCert=%v skip=%v",
			tlsCfg.MinVersion, tlsCfg.RootCAs != nil, tlsCfg.GetClientCertificate != nil, tlsCfg.InsecureSkipVerify)
	}
	leaf, err := tlsCfg.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil || leaf == nil || len(leaf.Certificate) == 0 {
		t.Fatalf("GetClientCertificate failed: cert=%v err=%v", leaf, err)
	}
}

func generateTestCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-edge-client"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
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

func TestResolveSecretRefEnforcesWhitelistPermissionsAndNoEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()

	// 1. Valid 0600 file inside base dir.
	okFile := filepath.Join(base, "hj212.pw")
	if err := os.WriteFile(okFile, []byte("secret-pw-99\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	sec, err := ResolveSecretRefWithBaseDir("file:/etc/thingslink-edge/secrets/hj212.pw", base)
	if err != nil {
		t.Fatalf("ResolveSecretRefWithBaseDir valid: %v", err)
	}
	if sec.Value() != "secret-pw-99" || strings.Contains(sec.String(), "secret-pw-99") {
		t.Fatalf("unexpected resolved secret or redaction leak")
	}

	// 2. Reject 0644 permissions.
	if err := os.Chmod(okFile, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := ResolveSecretRefWithBaseDir("file:/etc/thingslink-edge/secrets/hj212.pw", base); err == nil {
		t.Fatal("expected 0644 secretRef file to be rejected")
	}

	// 3. Reject symlink escaping whitelisted directory.
	outsideFile := filepath.Join(outside, "escape.pw")
	if err := os.WriteFile(outsideFile, []byte("leaked"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	escapeLink := filepath.Join(base, "escape.pw")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ResolveSecretRefWithBaseDir("file:/etc/thingslink-edge/secrets/escape.pw", base); err == nil {
		t.Fatal("expected escaping symlink secretRef to be rejected")
	}

	// 4. Reject plaintext, path traversal, and invalid env names.
	for _, bad := range []string{
		"raw-password",
		"file:/etc/passwd",
		"file:/etc/thingslink-edge/secrets/../outside",
		"env:bad_lower",
	} {
		if _, err := ResolveSecretRefWithBaseDir(bad, base); err == nil {
			t.Fatalf("expected bad secretRef %q to be rejected", bad)
		}
	}

	// 5. Valid env: secretRef.
	t.Setenv("EDGE_TEST_CONNECTOR_KEY", "env-secret-42")
	envSec, err := ResolveSecretRef("env:EDGE_TEST_CONNECTOR_KEY")
	if err != nil {
		t.Fatalf("ResolveSecretRef env: %v", err)
	}
	if envSec.Value() != "env-secret-42" {
		t.Fatalf("unexpected env secret value")
	}
}

func TestLoadCACertPoolEnforcesBaseDirAndRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}

	certPEM, _ := generateTestCert(t)
	validCA := filepath.Join(certsDir, "lan-ca.pem")
	if err := os.WriteFile(validCA, certPEM, 0o644); err != nil {
		t.Fatalf("write valid ca: %v", err)
	}

	// 1. Direct path inside baseDir succeeds.
	if pool, err := LoadCACertPool(validCA, base); err != nil || pool == nil {
		t.Fatalf("LoadCACertPool direct valid failed: %v", err)
	}
	// 2. Virtual /etc/thingslink-edge/ path mapped under baseDir succeeds.
	if pool, err := LoadCACertPool("/etc/thingslink-edge/certs/lan-ca.pem", base); err != nil || pool == nil {
		t.Fatalf("LoadCACertPool virtual valid failed: %v", err)
	}

	// 3. Symlink escaping baseDir MUST be rejected.
	outsideCA := filepath.Join(outside, "evil-ca.pem")
	if err := os.WriteFile(outsideCA, certPEM, 0o644); err != nil {
		t.Fatalf("write outside ca: %v", err)
	}
	escapeLink := filepath.Join(certsDir, "escape-ca.pem")
	if err := os.Symlink(outsideCA, escapeLink); err != nil {
		t.Fatalf("symlink ca: %v", err)
	}
	if _, err := LoadCACertPool(escapeLink, base); err == nil {
		t.Fatal("expected escaping symlink caCertFile (direct) to be rejected")
	}
	if _, err := LoadCACertPool("/etc/thingslink-edge/certs/escape-ca.pem", base); err == nil {
		t.Fatal("expected escaping symlink caCertFile (virtual) to be rejected")
	}

	// 4. Path outside baseDir, traversal, and invalid PEM MUST be rejected.
	if _, err := LoadCACertPool(outsideCA, base); err == nil {
		t.Fatal("expected outside caCertFile to be rejected")
	}
	if _, err := LoadCACertPool("/etc/thingslink-edge/../etc/passwd", base); err == nil {
		t.Fatal("expected traversal caCertFile to be rejected")
	}
	badPEM := filepath.Join(certsDir, "not-a-cert.pem")
	if err := os.WriteFile(badPEM, []byte("not pem data"), 0o644); err != nil {
		t.Fatalf("write bad pem: %v", err)
	}
	if _, err := LoadCACertPool(badPEM, base); err == nil {
		t.Fatal("expected non-PEM caCertFile to be rejected")
	}
}

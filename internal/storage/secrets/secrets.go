package secrets

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

const redactedPlaceholder = "[REDACTED]"

// SecretString wraps sensitive credential text so fmt, json, and slog can never print plaintext.
type SecretString struct {
	val string
}

// NewSecretString wraps a sensitive string value.
func NewSecretString(v string) SecretString {
	return SecretString{val: v}
}

// Value returns the underlying secret exclusively to credential consumers (auth headers / MQTT connect).
func (s SecretString) Value() string { return s.val }

// String always returns [REDACTED].
func (s SecretString) String() string { return redactedPlaceholder }

// GoString always returns [REDACTED].
func (s SecretString) GoString() string { return redactedPlaceholder }

// LogValue always returns [REDACTED] for slog.
func (s SecretString) LogValue() slog.Value { return slog.StringValue(redactedPlaceholder) }

// MarshalJSON always marshals as "[REDACTED]".
func (s SecretString) MarshalJSON() ([]byte, error) { return json.Marshal(redactedPlaceholder) }

// Credentials holds validated runtime authentication credentials and hardened TLS settings.
type Credentials struct {
	Mode          string
	AuthStyle     string
	accessToken   SecretString
	projectSecret SecretString
	baseTLS       *tls.Config
	certReloader  *CertReloader
}

// CertReloader returns the dynamic X.509 mTLS certificate reloader when auth.mode=x509_mtls (nil otherwise).
func (c *Credentials) CertReloader() *CertReloader {
	if c == nil {
		return nil
	}
	return c.certReloader
}

// AccessToken returns the loaded token in token mode (empty string in x509_mtls mode).
func (c *Credentials) AccessToken() string {
	if c == nil {
		return ""
	}
	return c.accessToken.Value()
}

// ProjectSecret returns the loaded project secret when auth_style=v2_token (empty otherwise).
func (c *Credentials) ProjectSecret() string {
	if c == nil {
		return ""
	}
	return c.projectSecret.Value()
}

// String redacts credentials for safe logging.
func (c *Credentials) String() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("Credentials{mode:%s, authStyle:%s, token:%s}", c.Mode, c.AuthStyle, redactedPlaceholder)
}

// TLSConfigForHost returns a cloned hardened *tls.Config pinned to serverName for hostname verification.
// InsecureSkipVerify is unconditionally false.
func (c *Credentials) TLSConfigForHost(serverName string) *tls.Config {
	cloned := c.baseTLS.Clone()
	cloned.InsecureSkipVerify = false
	if serverName != "" {
		cloned.ServerName = serverName
	}
	return cloned
}

// Load reads and verifies secret files and TLS configuration according to CloudConfig.
// Unix secret files with permissions > 0600 (any group/other/execute bits) are rejected.
func Load(cfg config.CloudConfig) (*Credentials, error) {
	minTLS := uint16(tls.VersionTLS12)
	if cfg.TLS.MinVersion == "1.3" {
		minTLS = tls.VersionTLS13
	}

	tlsCfg := &tls.Config{
		MinVersion:         minTLS,
		InsecureSkipVerify: false,
	}

	caPath := strings.TrimSpace(cfg.TLS.CACertFile)
	if caPath == "" {
		caPath = strings.TrimSpace(cfg.Auth.CACertFile)
	}
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert_file %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("ca_cert_file %q contains no valid PEM certificates", caPath)
		}
		tlsCfg.RootCAs = pool
	}

	creds := &Credentials{
		Mode:      cfg.Auth.Mode,
		AuthStyle: cfg.Auth.AuthStyle,
		baseTLS:   tlsCfg,
	}

	switch cfg.Auth.Mode {
	case config.AuthModeToken, config.AuthModeSecret:
		creds.Mode = config.AuthModeToken
		tok, err := loadSecretFile(cfg.Auth.AccessTokenFile, "access_token_file")
		if err != nil {
			return nil, err
		}
		creds.accessToken = NewSecretString(tok)
		if cfg.Auth.AuthStyle == config.AuthStyleV2Token {
			projSec, err := loadSecretFile(cfg.Auth.ProjectSecretFile, "project_secret_file")
			if err != nil {
				return nil, err
			}
			creds.projectSecret = NewSecretString(projSec)
		}

	case config.AuthModeX509MTLS:
		reloadSec := cfg.Auth.ReloadIntervalSeconds
		if reloadSec <= 0 {
			reloadSec = 30
		}
		reloader, err := NewCertReloader(cfg.Auth.ClientCertFile, cfg.Auth.ClientKeyFile, CertReloaderOptions{
			ReloadInterval: time.Duration(reloadSec) * time.Second,
		})
		if err != nil {
			return nil, err
		}
		creds.certReloader = reloader
		// Use dynamic GetClientCertificate callback so hot-rotated certificates take effect without restart.
		tlsCfg.GetClientCertificate = reloader.GetClientCertificate

	default:
		return nil, fmt.Errorf("unsupported auth mode %q", cfg.Auth.Mode)
	}

	return creds, nil
}

func loadSecretFile(path, field string) (string, error) {
	if err := checkSecretFilePermissions(path, field); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s %q: %w", field, path, err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", fmt.Errorf("%s %q is empty", field, path)
	}
	if len(tok) > 4096 {
		return "", fmt.Errorf("%s %q exceeds maximum allowed secret length", field, path)
	}
	for _, r := range tok {
		if unicode.IsControl(r) {
			// NEVER echo secret contents in error messages.
			return "", fmt.Errorf("%s %q contains forbidden control characters", field, path)
		}
	}
	return tok, nil
}

func checkSecretFilePermissions(path, field string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s %q: %w", field, path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s %q must be a regular file", field, path)
	}
	if runtime.GOOS != "windows" {
		perm := info.Mode().Perm()
		// Reject group/other/execute bits (allow only 0600 or 0400).
		if perm&0o177 != 0 {
			return fmt.Errorf("%s %q has insecure permissions %#o; must be <= 0600 (no group/other/execute bits)", field, path, perm)
		}
	}
	return nil
}

const (
	defaultConfigBaseDir  = "/etc/thingslink-edge"
	defaultSecretsBaseDir = "/etc/thingslink-edge/secrets"
	maxCACertFileBytes    = 1048576
)

var (
	secretRefFileRe = regexp.MustCompile(`^file:/etc/thingslink-edge/secrets/[A-Za-z0-9._/-]{1,128}$`)
	secretRefEnvRe  = regexp.MustCompile(`^env:[A-Z][A-Z0-9_]{0,63}$`)
)

// LoadCACertPool loads a PEM CA certificate bundle while verifying via EvalSymlinks that
// the resolved regular file does not escape allowedBaseDir (defaults to /etc/thingslink-edge).
func LoadCACertPool(caPath, allowedBaseDir string) (*x509.CertPool, error) {
	trimmed := strings.TrimSpace(caPath)
	if trimmed == "" {
		return nil, fmt.Errorf("caCertFile is empty")
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") || strings.HasSuffix(trimmed, "/") {
		return nil, fmt.Errorf("caCertFile contains forbidden path traversal")
	}
	if allowedBaseDir == "" {
		allowedBaseDir = defaultConfigBaseDir
	}
	absBase, err := filepath.Abs(allowedBaseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve ca base dir: %w", err)
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return nil, fmt.Errorf("evaluate ca base dir: %w", err)
	}

	target := trimmed
	if strings.HasPrefix(trimmed, defaultConfigBaseDir+"/") && absBase != defaultConfigBaseDir {
		rel := strings.TrimPrefix(trimmed, defaultConfigBaseDir+"/")
		target = filepath.Join(absBase, filepath.FromSlash(rel))
	} else if !filepath.IsAbs(target) {
		return nil, fmt.Errorf("caCertFile must be an absolute path")
	}

	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, fmt.Errorf("resolve caCertFile: %w", err)
	}
	relCheck, err := filepath.Rel(realBase, realTarget)
	if err != nil || relCheck == "." || relCheck == ".." ||
		strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) || filepath.IsAbs(relCheck) {
		return nil, fmt.Errorf("caCertFile symlink or path escapes allowed directory")
	}

	info, err := os.Stat(realTarget)
	if err != nil {
		return nil, fmt.Errorf("stat caCertFile: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("caCertFile must be a regular file")
	}
	if info.Size() == 0 || info.Size() > maxCACertFileBytes {
		return nil, fmt.Errorf("caCertFile size %d out of allowed bounds", info.Size())
	}

	pemBytes, err := os.ReadFile(realTarget)
	if err != nil {
		return nil, fmt.Errorf("read caCertFile: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("caCertFile contains no valid PEM certificates")
	}
	return pool, nil
}

// LoadContainedFile reads a regular file under allowedBaseDir (default /etc/thingslink-edge)
// while verifying via EvalSymlinks that no symlink escapes allowedBaseDir.
func LoadContainedFile(filePath, allowedBaseDir string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return nil, fmt.Errorf("file path is empty")
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") || strings.HasSuffix(trimmed, "/") {
		return nil, fmt.Errorf("file path contains forbidden path traversal")
	}
	if allowedBaseDir == "" {
		allowedBaseDir = defaultConfigBaseDir
	}
	if maxBytes <= 0 {
		maxBytes = maxCACertFileBytes
	}
	absBase, err := filepath.Abs(allowedBaseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve base dir: %w", err)
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return nil, fmt.Errorf("evaluate base dir: %w", err)
	}

	target := trimmed
	if strings.HasPrefix(trimmed, defaultConfigBaseDir+"/") && absBase != defaultConfigBaseDir {
		rel := strings.TrimPrefix(trimmed, defaultConfigBaseDir+"/")
		target = filepath.Join(absBase, filepath.FromSlash(rel))
	} else if !filepath.IsAbs(target) {
		return nil, fmt.Errorf("file path must be an absolute path")
	}

	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, fmt.Errorf("resolve file path: %w", err)
	}
	relCheck, err := filepath.Rel(realBase, realTarget)
	if err != nil || relCheck == "." || relCheck == ".." ||
		strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) || filepath.IsAbs(relCheck) {
		return nil, fmt.Errorf("file path symlink escapes allowed directory")
	}
	info, err := os.Stat(realTarget)
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("target must be a regular file")
	}
	if info.Size() == 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d out of allowed bounds", info.Size())
	}
	return os.ReadFile(realTarget)
}

// ResolveSecretRef resolves a zero-plaintext secretRef ("file:/etc/thingslink-edge/secrets/<name>"
// or "env:<VAR_NAME>") into a redacted SecretString. File refs enforce regular file, <= 0600 perms,
// and symlink-resolved containment inside /etc/thingslink-edge/secrets/.
func ResolveSecretRef(ref string) (SecretString, error) {
	return ResolveSecretRefWithBaseDir(ref, defaultSecretsBaseDir)
}

// ResolveSecretRefWithBaseDir resolves a secretRef allowing an alternate secrets base directory in tests.
func ResolveSecretRefWithBaseDir(ref, baseDir string) (SecretString, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return SecretString{}, fmt.Errorf("secretRef is empty")
	}
	if strings.HasPrefix(trimmed, "env:") {
		if !secretRefEnvRe.MatchString(trimmed) {
			return SecretString{}, fmt.Errorf("invalid env secretRef format")
		}
		varName := strings.TrimPrefix(trimmed, "env:")
		val, ok := os.LookupEnv(varName)
		if !ok || strings.TrimSpace(val) == "" {
			return SecretString{}, fmt.Errorf("environment variable %s is unset or empty", varName)
		}
		val = strings.TrimSpace(val)
		if len(val) > 4096 {
			return SecretString{}, fmt.Errorf("environment secret %s exceeds max length", varName)
		}
		for _, r := range val {
			if unicode.IsControl(r) {
				return SecretString{}, fmt.Errorf("environment secret %s contains control characters", varName)
			}
		}
		return NewSecretString(val), nil
	}
	if strings.HasPrefix(trimmed, "file:") {
		if !secretRefFileRe.MatchString(trimmed) {
			return SecretString{}, fmt.Errorf("file secretRef must reside under %s", defaultSecretsBaseDir)
		}
		rawPath := strings.TrimPrefix(trimmed, "file:")
		if strings.Contains(rawPath, "..") || strings.Contains(rawPath, "//") || strings.HasSuffix(rawPath, "/") {
			return SecretString{}, fmt.Errorf("file secretRef contains forbidden path traversal")
		}
		rel := strings.TrimPrefix(rawPath, defaultSecretsBaseDir+"/")
		if baseDir == "" {
			baseDir = defaultSecretsBaseDir
		}
		absBase, err := filepath.Abs(baseDir)
		if err != nil {
			return SecretString{}, fmt.Errorf("resolve secrets base dir: %w", err)
		}
		realBase, err := filepath.EvalSymlinks(absBase)
		if err != nil {
			return SecretString{}, fmt.Errorf("evaluate secrets base dir: %w", err)
		}
		target := filepath.Join(absBase, filepath.FromSlash(rel))
		realTarget, err := filepath.EvalSymlinks(target)
		if err != nil {
			return SecretString{}, fmt.Errorf("resolve secret file: %w", err)
		}
		relCheck, err := filepath.Rel(realBase, realTarget)
		if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
			return SecretString{}, fmt.Errorf("secretRef symlink escapes whitelisted secrets directory")
		}
		val, err := loadSecretFile(realTarget, "secretRef")
		if err != nil {
			return SecretString{}, err
		}
		return NewSecretString(val), nil
	}
	return SecretString{}, fmt.Errorf("secretRef must start with file: or env: (plaintext secrets are forbidden)")
}

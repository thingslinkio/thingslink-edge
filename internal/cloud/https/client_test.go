package https

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

func TestFetchSyncManifestTokenAndMTLS(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, caPEM := createCA(t)
	srvCert := createSignedCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	cliCertPEM, cliKeyPEM := createSignedCertPEM(t, caCert, caKey, "edge-gw-1", nil, true)

	caPath := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caPath, caPEM, 0o644)

	const wantToken = "secret-token-xyz-789"
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(tokPath, []byte(wantToken), 0o600)

	// 1. Token mode HTTPS server.
	var gotKey, gotSecret string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/device-access/v1/edge/sync-manifest" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotKey = r.Header.Get(headerDeviceKey)
		gotSecret = r.Header.Get(headerDeviceSecret)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"serverTime":"2026-12-28T12:00:00Z","serverTimeMs":1798459200000,"edgeProtocolVersion":1,"topologyRevision":"7","modbusConfigVersion":2,"modbusConfigDigest":null,"localRulesVersion":3,"localRulesDigest":null}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	cfg := config.DefaultConfig().Cloud
	cfg.HTTPSBaseURL = srv.URL
	cfg.ProjectKey = "proj-1"
	cfg.GatewayKey = "gw-1"
	cfg.Auth.Mode = config.AuthModeToken
	cfg.Auth.AccessTokenFile = tokPath
	cfg.TLS.CACertFile = caPath

	creds, err := secrets.Load(cfg)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	client, err := NewClient(cfg, creds)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.CloseIdleConnections()

	manifest, rtt, err := client.FetchSyncManifest(context.Background())
	if err != nil {
		t.Fatalf("FetchSyncManifest(token): %v", err)
	}
	if gotKey != "proj-1/gw-1" || gotSecret != wantToken {
		t.Fatalf("unexpected auth headers: key=%q secret-match=%v", gotKey, gotSecret == wantToken)
	}
	if manifest.TopologyRevision != "7" || manifest.ModbusConfigVersion != 2 || manifest.LocalRulesVersion != 3 || rtt < 0 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// Verify TLS verification cannot be bypassed when CA is missing (untrusted self-signed server cert).
	cfgNoCA := cfg
	cfgNoCA.TLS.CACertFile = ""
	credsNoCA, err := secrets.Load(cfgNoCA)
	if err != nil {
		t.Fatalf("secrets.Load(no CA): %v", err)
	}
	clientNoCA, _ := NewClient(cfgNoCA, credsNoCA)
	if _, _, err := clientNoCA.FetchSyncManifest(context.Background()); err == nil {
		t.Fatal("expected untrusted certificate to be rejected")
	} else if strings.Contains(err.Error(), wantToken) {
		t.Fatalf("error message leaked accessToken: %v", err)
	}

	// 2. X.509 mTLS mode HTTPS server.
	cliCertPath := filepath.Join(dir, "client.crt")
	cliKeyPath := filepath.Join(dir, "client.key")
	_ = os.WriteFile(cliCertPath, cliCertPEM, 0o644)
	_ = os.WriteFile(cliKeyPath, cliKeyPEM, 0o600)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	var peerCN string
	var mtlsSecretHeader string
	mtlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		mtlsSecretHeader = r.Header.Get(headerDeviceSecret)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"serverTime":"2026-12-28T12:00:00Z","serverTimeMs":1798459200000,"edgeProtocolVersion":1,"topologyRevision":"1","modbusConfigVersion":0,"modbusConfigDigest":null,"localRulesVersion":0,"localRulesDigest":null}`))
	}))
	mtlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()

	mtlsCfg := cfg
	mtlsCfg.HTTPSBaseURL = mtlsSrv.URL
	mtlsCfg.Auth.Mode = config.AuthModeX509MTLS
	mtlsCfg.Auth.ClientCertFile = cliCertPath
	mtlsCfg.Auth.ClientKeyFile = cliKeyPath

	mtlsCreds, err := secrets.Load(mtlsCfg)
	if err != nil {
		t.Fatalf("secrets.Load(mtls): %v", err)
	}
	mtlsClient, err := NewClient(mtlsCfg, mtlsCreds)
	if err != nil {
		t.Fatalf("NewClient(mtls): %v", err)
	}
	defer mtlsClient.CloseIdleConnections()

	if _, _, err := mtlsClient.FetchSyncManifest(context.Background()); err != nil {
		t.Fatalf("FetchSyncManifest(mtls): %v", err)
	}
	if peerCN != "edge-gw-1" || mtlsSecretHeader != "" {
		t.Fatalf("unexpected mTLS handshake: peerCN=%q secretHeader=%q", peerCN, mtlsSecretHeader)
	}

	// 3. Non-200 error response surfaces allowlisted errorCode without leaking raw body or secrets.
	errSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errorCode":"DEVICE_NOT_EDGE_GATEWAY","message":"internal sensitive detail"}`))
	}))
	errSrv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	errSrv.StartTLS()
	defer errSrv.Close()

	errCfg := cfg
	errCfg.HTTPSBaseURL = errSrv.URL
	errClient, err := NewClient(errCfg, creds)
	if err != nil {
		t.Fatalf("NewClient(err): %v", err)
	}
	defer errClient.CloseIdleConnections()
	_, _, err = errClient.FetchSyncManifest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "HTTP 403 (DEVICE_NOT_EDGE_GATEWAY)") {
		t.Fatalf("expected HTTP 403 (DEVICE_NOT_EDGE_GATEWAY), got %v", err)
	}
	if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), wantToken) {
		t.Fatalf("error leaked response body or token: %v", err)
	}
}

func createCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ThingsLink Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func createSignedCertPEM(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ips []net.IP, client bool) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if client {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func createSignedCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ips []net.IP, client bool) tls.Certificate {
	t.Helper()
	cPEM, kPEM := createSignedCertPEM(t, ca, caKey, cn, ips, client)
	cert, err := tls.X509KeyPair(cPEM, kPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

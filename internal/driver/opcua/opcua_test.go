package opcua

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gopcuasrv "github.com/gopcua/opcua/server"
	"github.com/gopcua/opcua/ua"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }
func boolPtr(b bool) *bool    { return &b }

func findFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startLoopbackOPCUAServer(t *testing.T) (endpointURL string, ns *gopcuasrv.MapNamespace, nsID uint16, stop func()) {
	t.Helper()
	port := findFreeTCPPort(t)
	srv := gopcuasrv.New(
		gopcuasrv.EndPoint("127.0.0.1", port),
		gopcuasrv.ServerName("ThingsLink-Sim-OPCUA"),
		gopcuasrv.EnableSecurity(ua.SecurityPolicyURINone, ua.MessageSecurityModeNone),
		gopcuasrv.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	ns = gopcuasrv.NewMapNamespace(srv, "plant")
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start loopback OPC-UA server: %v", err)
	}
	ns.SetValue("Line1.Temp", float64(42.5))
	ns.SetValue("Line1.Setpoint", float64(50.0))

	epURL := fmt.Sprintf("opc.tcp://127.0.0.1:%d", port)
	// Wait briefly for listener readiness.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	return epURL, ns, ns.ID(), func() {
		cancel()
		_ = srv.Close()
	}
}

func TestOPCUAConnectorReadWriteAndProbeLoopback(t *testing.T) {
	epURL, ns, nsID, stopSrv := startLoopbackOPCUAServer(t)
	defer stopSrv()

	// 1. Verify controlled ProbeEndpoint returns server info & policy.
	srvName, policies, err := ProbeEndpoint(context.Background(), epURL, 3*time.Second)
	if err != nil {
		t.Fatalf("ProbeEndpoint failed: %v", err)
	}
	if srvName == "" || len(policies) == 0 {
		t.Fatalf("expected non-empty serverName and policies, got name=%q policies=%v", srvName, policies)
	}

	// 2. Build connector pointing to loopback OPC-UA server (LAN plaintext explicitly allowed).
	tempNode := fmt.Sprintf("ns=%d;s=Line1.Temp", nsID)
	setpointNode := fmt.Sprintf("ns=%d;s=Line1.Setpoint", nsID)
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000101",
		ConnectorType:     "OPC_UA",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "sim-opcua",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			AllowLanPlaintext: boolPtr(true),
			AuthMode:          strPtr("ANONYMOUS"),
			EndpointURL:       strPtr(epURL),
			SecurityMode:      strPtr("None"),
			SecurityPolicy:    strPtr("None"),
			TimeoutMs:         intPtr(3000),
		},
		Mappings: []canonical.ConnectorMapping{
			{
				ModelVersion: strPtr("1.0.0"),
				NodeID:       strPtr(tempNode),
				PropertyKey:  "temperature",
				SubDeviceKey: "plc_opc_01",
			},
			{
				ModelVersion: strPtr("1.0.0"),
				NodeID:       strPtr(setpointNode),
				PropertyKey:  "setpoint",
				SubDeviceKey: "plc_opc_01",
				Writable:     true,
			},
		},
	}

	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector failed: %v", err)
	}

	var mu sync.Mutex
	var samples []api.PointSample
	sampleCh := make(chan api.PointSample, 8)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Start(ctx, 7, func(_ context.Context, s api.PointSample) {
		mu.Lock()
		samples = append(samples, s)
		mu.Unlock()
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = conn.Stop(context.Background()) }()

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "plc_opc_01" || s.Generation != 7 {
			t.Fatalf("unexpected sample metadata: %+v", s)
		}
		if string(s.Properties["temperature"]) != "42.5" {
			t.Fatalf("expected temperature=42.5, got %s", string(s.Properties["temperature"]))
		}
		if string(s.Properties["setpoint"]) != "50" {
			t.Fatalf("expected setpoint=50, got %s", string(s.Properties["setpoint"]))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for OPC-UA sample; health=%+v", conn.Health())
	}

	// 3. Verify Write write-back updates the OPC-UA server node value.
	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "plc_opc_01",
		PropertyKey:  "setpoint",
		Value:        json.RawMessage(`66.5`),
	}); err != nil {
		t.Fatalf("OPC-UA Write failed: %v", err)
	}

	gotVal := ns.GetValue("Line1.Setpoint")
	if f, ok := gotVal.(float64); !ok || f != 66.5 {
		t.Fatalf("expected server Line1.Setpoint=66.5, got %#v", gotVal)
	}
}

func TestOPCUASecurityGates(t *testing.T) {
	baseMapping := []canonical.ConnectorMapping{{
		NodeID:       strPtr("ns=2;s=Tag1"),
		PropertyKey:  "v",
		SubDeviceKey: "plc_1",
	}}

	// 1. securityPolicy=None without allowLanPlaintext=true must fail.
	_, err := NewConnector(canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000102",
		ConnectorType:     "OPC_UA",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "bad-none",
		PollIntervalMs:    1000,
		Endpoint: canonical.ConnectorEndpoint{
			AllowLanPlaintext: boolPtr(false),
			AuthMode:          strPtr("ANONYMOUS"),
			EndpointURL:       strPtr("opc.tcp://127.0.0.1:4840"),
			SecurityMode:      strPtr("None"),
			SecurityPolicy:    strPtr("None"),
		},
		Mappings: baseMapping,
	}, nil, nil)
	if err == nil {
		t.Fatal("expected securityPolicy=None without allowLanPlaintext=true to be rejected")
	}

	// 2. securityPolicy=None targeting public internet IP must be rejected even with allowLanPlaintext=true.
	_, err = NewConnector(canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000103",
		ConnectorType:     "OPC_UA",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "bad-public-ip",
		PollIntervalMs:    1000,
		Endpoint: canonical.ConnectorEndpoint{
			AllowLanPlaintext: boolPtr(true),
			AuthMode:          strPtr("ANONYMOUS"),
			EndpointURL:       strPtr("opc.tcp://8.8.8.8:4840"),
			SecurityMode:      strPtr("None"),
			SecurityPolicy:    strPtr("None"),
		},
		Mappings: baseMapping,
	}, nil, nil)
	if err == nil {
		t.Fatal("expected securityPolicy=None on public IP 8.8.8.8 to be rejected")
	}

	// 3. X509 clientCertFile symlink escape must be rejected.
	tmpDir := t.TempDir()
	allowedDir := filepath.Join(tmpDir, "etc")
	secretsDir := filepath.Join(allowedDir, "secrets")
	outsideDir := filepath.Join(tmpDir, "outside")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "escaped.crt")
	if err := os.WriteFile(outsideFile, []byte("not-allowed"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(allowedDir, "client.crt")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "opc.key"), []byte("dummy-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = NewConnectorWithBaseDirs(canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000104",
		ConnectorType:     "OPC_UA",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "bad-symlink",
		PollIntervalMs:    1000,
		Endpoint: canonical.ConnectorEndpoint{
			AuthMode:       strPtr("X509"),
			ClientCertFile: strPtr("/etc/thingslink-edge/client.crt"),
			EndpointURL:    strPtr("opc.tcp://127.0.0.1:4840"),
			SecretRef:      strPtr("file:/etc/thingslink-edge/secrets/opc.key"),
			SecurityMode:   strPtr("SignAndEncrypt"),
			SecurityPolicy: strPtr("Basic256Sha256"),
		},
		Mappings: baseMapping,
	}, secretsDir, allowedDir, nil, nil)
	if err == nil {
		t.Fatal("expected symlink-escaping clientCertFile to be rejected")
	}
}

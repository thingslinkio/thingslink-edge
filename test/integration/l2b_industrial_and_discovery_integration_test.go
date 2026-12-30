package integration

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gopcuasrv "github.com/gopcua/opcua/server"
	"github.com/gopcua/opcua/ua"

	"github.com/thingslinkio/thingslink-edge/internal/app"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/syncfsm"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/bacnet"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

// TestL2BIndustrialProtocolsFilterWriteBackAndControlledDiscovery exercises the full Wave L2-B
// software-simulation closed loop (ADR 0829):
//   - Remote EDGE_CONNECTORS v1 hot-load of all 4 L2-B industrial connectors (OPC_UA, SIEMENS_S7, BACNET_IP, RAW_SOCKET)
//   - Remote EDGE_FILTER_POLICY v1 DEADBAND selective telemetry suppression
//   - Southbound collect -> Converter pipeline -> FilterEngine -> northbound up/batch/report
//   - Northbound down/property/set -> PointRouter -> ConnectorHub write-back to all 4 simulated protocols
//   - Controlled allowlist discovery -> P0 SQLite queue -> northbound up/edge/discovery + Prometheus metrics.
func TestL2BIndustrialProtocolsFilterWriteBackAndControlledDiscovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	const (
		projectKey  = "proj-l2b"
		gatewayKey  = "gw-l2b"
		accessToken = "l2b-secret-token-001"
	)

	// 1. Northbound TLS MQTT broker + HTTPS sync-manifest server.
	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte(accessToken), 0o600)

	var (
		receivedMu       sync.Mutex
		configReplies    []envelope.ConfigReplyPayload
		batchItems       []envelope.BatchDeviceItem
		discoveryBatches []envelope.DiscoveryBatchPayload
		propSetReplies   []envelope.PropertySetReplyPayload
	)

	broker, brokerURI, err := newTestTLSBroker(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	}, func(b *testMQTTBroker, topic string, payload []byte) {
		switch {
		case strings.HasSuffix(topic, "/up/time/request"):
			var req envelope.TimeRequestPayload
			if json.Unmarshal(payload, &req) == nil {
				rep, _ := json.Marshal(envelope.TimeReplyPayload{
					RequestID:    req.RequestID,
					ServerTimeMs: time.Now().UTC().UnixMilli(),
					ResolutionMs: 1,
				})
				_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownTimeReply), rep)
			}
		case strings.HasSuffix(topic, "/up/config/reply"):
			var rep envelope.ConfigReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				receivedMu.Lock()
				configReplies = append(configReplies, rep)
				receivedMu.Unlock()
			}
		case strings.HasSuffix(topic, "/up/edge/discovery"):
			var batch envelope.DiscoveryBatchPayload
			if json.Unmarshal(payload, &batch) == nil {
				receivedMu.Lock()
				discoveryBatches = append(discoveryBatches, batch)
				receivedMu.Unlock()
			}
		case strings.HasSuffix(topic, "/up/property/set/reply"):
			var rep envelope.PropertySetReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				receivedMu.Lock()
				propSetReplies = append(propSetReplies, rep)
				receivedMu.Unlock()
			}
		case strings.HasSuffix(topic, "/up/batch/report"), strings.HasSuffix(topic, "/up/batch/backfill"):
			var batch envelope.BatchUplinkPayload
			if json.Unmarshal(payload, &batch) == nil {
				receivedMu.Lock()
				for _, item := range batch.Devices {
					batchItems = append(batchItems, item)
					rcpt, _ := json.Marshal(envelope.UplinkReceiptPayload{
						MessageID:    item.MessageID,
						ModelVersion: item.ModelVersion,
						Kind:         envelope.ReceiptKindProperty,
						Status:       envelope.ReceiptStatusPersisted,
					})
					go func(r []byte) {
						_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownUplinkReceipt), r)
					}(rcpt)
				}
				receivedMu.Unlock()
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestTLSBroker: %v", err)
	}
	defer broker.Close()

	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(envelope.SyncManifest{
			ServerTime:          envelope.FormatRFC3339UTC(now),
			ServerTimeMs:        now.UnixMilli(),
			EdgeProtocolVersion: 2,
			TopologyRevision:    "4",
		})
	}))
	httpsSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	// 2. Start 4 loopback industrial protocol simulators.
	// 2a. OPC-UA loopback server
	opcPort := allocTCPPort(t)
	opcSrv := gopcuasrv.New(
		gopcuasrv.EndPoint("127.0.0.1", opcPort),
		gopcuasrv.ServerName("Sim-OPCUA-Line1"),
		gopcuasrv.EnableSecurity(ua.SecurityPolicyURINone, ua.MessageSecurityModeNone),
		gopcuasrv.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	opcNS := gopcuasrv.NewMapNamespace(opcSrv, "plant")
	opcCtx, opcCancel := context.WithCancel(ctx)
	if err := opcSrv.Start(opcCtx); err != nil {
		opcCancel()
		t.Fatalf("start OPC-UA simulator: %v", err)
	}
	defer func() {
		opcCancel()
		_ = opcSrv.Close()
	}()
	opcNS.SetValue("Line1.Temp", float64(41.2))
	opcNS.SetValue("Line1.Setpoint", float64(50.0))
	opcURL := fmt.Sprintf("opc.tcp://127.0.0.1:%d", opcPort)

	// 2b. Siemens S7 loopback PLC simulator
	s7Sim := startIntegS7PLC(t)
	defer s7Sim.close()
	s7Host, s7Port := s7Sim.addr()

	// 2c. BACnet/IP loopback UDP simulator
	bacSim := startIntegBACnetSlave(t, 3001, 77)
	defer bacSim.close()
	bacHost, bacPort := bacSim.addr()

	// 2d. Raw Socket loopback peer (sends LENGTH_PREFIX_BE JSON telemetry and records write-back bytes)
	rawSim := startIntegRawPeer(t)
	defer rawSim.close()
	rawHost, rawPort := rawSim.addr()

	// 3. Boot ThingsLink Edge runtime with controlled discovery enabled against our 3 explicit allowlist targets.
	cfg := config.DefaultConfig()
	cfg.Edge.NodeName = "edge-l2b-it"
	cfg.Edge.DataDir = dir
	cfg.Cloud.MQTTBrokerURI = brokerURI
	cfg.Cloud.HTTPSBaseURL = httpsSrv.URL
	cfg.Cloud.ProjectKey = projectKey
	cfg.Cloud.GatewayKey = gatewayKey
	cfg.Cloud.Auth.Mode = config.AuthModeToken
	cfg.Cloud.Auth.AccessTokenFile = tokPath
	cfg.Cloud.TLS.CACertFile = caPath
	cfg.Cloud.HeartbeatIntervalSec = 15
	cfg.Storage.SQLitePath = filepath.Join(dir, "edge.db")
	cfg.Observability.ListenAddr = "127.0.0.1:0"
	cfg.Discovery = config.DiscoveryConfig{
		Enabled:         true,
		ScanIntervalSec: 60,
		ProbeTimeoutMs:  1500,
		BACnetTargets:   []string{fmt.Sprintf("%s:%d", bacHost, bacPort)},
		OPCUAEndpoints:  []string{opcURL},
		S7Targets: []config.S7DiscoveryTarget{{
			Address:  fmt.Sprintf("%s:%d", s7Host, s7Port),
			Rack:     0,
			Slot:     1,
			PLCModel: "S7_1200",
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}

	rt, err := app.NewRuntime(ctx, cfg, creds, observability.NewLogger("warn", "text", io.Discard), app.RuntimeOptions{
		PollInterval:      50 * time.Millisecond,
		DiscoveryInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.Start(ctx); err != nil {
		t.Fatalf("Runtime.Start: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = rt.Shutdown(shutCtx)
	}()

	waitUntil(t, 5*time.Second, func() bool {
		return rt.FSM.State() == syncfsm.StateSteadyOnline
	}, "runtime STEADY_ONLINE")

	// 4. Push EDGE_FILTER_POLICY v1 (DEADBAND on plc_opc_01.temperature) & EDGE_CONNECTORS v1 (4 L2-B connectors).
	policies := []canonical.FilterPolicy{{
		PolicyID:             "01944000-0000-7000-8000-000000000901",
		DefinitionVersion:    1,
		Name:                 "opc-temp-deadband",
		Enabled:              true,
		SubDeviceKey:         "plc_opc_01",
		PropertyKey:          "temperature",
		Mode:                 "DEADBAND",
		DeadbandAbs:          strPtr("5"),
		MaxSilenceIntervalMs: intPtr(60000),
		BypassOnLocalAlarm:   true,
	}}
	fpDigest, err := canonical.FilterPolicyDigest(1, policies)
	if err != nil {
		t.Fatal(err)
	}
	fpPayload, err := canonical.FilterPolicyPayloadJSON(1, fpDigest, policies)
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownConfig), []byte(fpPayload)); err != nil {
		t.Fatal(err)
	}

	opcTempNode := fmt.Sprintf("ns=%d;s=Line1.Temp", opcNS.ID())
	opcSpNode := fmt.Sprintf("ns=%d;s=Line1.Setpoint", opcNS.ID())
	connectors := []canonical.Connector{
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000801",
			ConnectorType:     "OPC_UA",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "opc-line1",
			PollIntervalMs:    200,
			Endpoint: canonical.ConnectorEndpoint{
				AllowLanPlaintext: boolPtr(true),
				AuthMode:          strPtr("ANONYMOUS"),
				EndpointURL:       strPtr(opcURL),
				SecurityMode:      strPtr("None"),
				SecurityPolicy:    strPtr("None"),
				TimeoutMs:         intPtr(3000),
			},
			Mappings: []canonical.ConnectorMapping{
				{ModelVersion: strPtr("1.0.0"), NodeID: strPtr(opcTempNode), PropertyKey: "temperature", SubDeviceKey: "plc_opc_01"},
				{ModelVersion: strPtr("1.0.0"), NodeID: strPtr(opcSpNode), PropertyKey: "setpoint", SubDeviceKey: "plc_opc_01", Writable: true},
			},
		},
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000802",
			ConnectorType:     "SIEMENS_S7",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "s7-line1",
			PollIntervalMs:    200,
			Endpoint: canonical.ConnectorEndpoint{
				Host:      strPtr(s7Host),
				PLCModel:  strPtr("S7_1200"),
				Port:      intPtr(s7Port),
				Rack:      intPtr(0),
				Slot:      intPtr(1),
				TimeoutMs: intPtr(2000),
			},
			Mappings: []canonical.ConnectorMapping{
				{DataType: strPtr("FLOAT32"), ModelVersion: strPtr("1.0.0"), PropertyKey: "pressure", S7Address: strPtr("DB1.REAL4"), SubDeviceKey: "plc_s7_01", Writable: true},
			},
		},
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000803",
			ConnectorType:     "BACNET_IP",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "bacnet-hvac",
			PollIntervalMs:    200,
			Endpoint: canonical.ConnectorEndpoint{
				DeviceInstance: intPtr(3001),
				Host:           strPtr(bacHost),
				Port:           intPtr(bacPort),
				TimeoutMs:      intPtr(1500),
			},
			Mappings: []canonical.ConnectorMapping{
				{ModelVersion: strPtr("1.0.0"), ObjectInstance: intPtr(1), ObjectType: strPtr("ANALOG_INPUT"), PropertyID: strPtr("PRESENT_VALUE"), PropertyKey: "room_temp", SubDeviceKey: "hvac_01"},
				{ModelVersion: strPtr("1.0.0"), ObjectInstance: intPtr(2), ObjectType: strPtr("ANALOG_OUTPUT"), PropertyID: strPtr("PRESENT_VALUE"), PropertyKey: "valve_open", SubDeviceKey: "hvac_01", Writable: true, WritePriority: intPtr(8)},
			},
		},
		{
			ConnectorID:       "01944000-0000-7000-8000-000000000804",
			ConnectorType:     "RAW_SOCKET",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "raw-boiler",
			PollIntervalMs:    0,
			Endpoint: canonical.ConnectorEndpoint{
				FrameMode:     strPtr("LENGTH_PREFIX_BE"),
				Host:          strPtr(rawHost),
				MaxFrameBytes: intPtr(256),
				Mode:          strPtr("TCP_CLIENT"),
				Port:          intPtr(rawPort),
				TimeoutMs:     intPtr(3000),
			},
			Mappings: []canonical.ConnectorMapping{{
				Converters: []canonical.ConverterStep{{
					ConverterType: "JSON_PATH",
					Expression:    strPtr("$.boilerTemp"),
				}},
				ModelVersion:    strPtr("1.0.0"),
				PropertyKey:     "boiler_temp",
				SubDeviceKey:    "sock_01",
				Writable:        true,
				WritePayloadHex: strPtr("AABB01"),
			}},
		},
	}
	connDigest, err := canonical.ConnectorsDigest(1, connectors)
	if err != nil {
		t.Fatal(err)
	}
	connPayload, err := canonical.ConnectorsPayloadJSON(1, connDigest, connectors)
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownConfig), []byte(connPayload)); err != nil {
		t.Fatal(err)
	}

	// Wait for both config APPLIED replies.
	waitUntil(t, 5*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		var gotConn, gotFP bool
		for _, r := range configReplies {
			if r.ConfigType == canonical.ConnectorsConfigType && r.Status == "APPLIED" && r.Version == 1 {
				gotConn = true
			}
			if r.ConfigType == canonical.FilterPolicyConfigType && r.Status == "APPLIED" && r.Version == 1 {
				gotFP = true
			}
		}
		return gotConn && gotFP
	}, "EDGE_CONNECTORS v1 and EDGE_FILTER_POLICY v1 APPLIED")

	// 5. Verify all 4 sub-devices deliver telemetry via up/batch/report AND deadband suppresses repeated OPC-UA temps.
	waitUntil(t, 6*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		seen := map[string]bool{}
		for _, item := range batchItems {
			seen[item.DeviceKey] = true
		}
		return seen["plc_opc_01"] && seen["plc_s7_01"] && seen["hvac_01"] && seen["sock_01"]
	}, "telemetry from all 4 L2-B simulated protocols")

	waitUntil(t, 4*time.Second, func() bool {
		c, _ := rt.Store.FilteredOutCount(ctx)
		return c > 0
	}, "DEADBAND filteredOutCount > 0 for unchanged OPC-UA temperature")

	// 6. Downlink property/set write-back to all 4 simulated industrial protocols!
	writeCases := []struct {
		reqID, devKey, prop string
		val                 json.RawMessage
	}{
		{"01944000-0000-7000-8000-000000000701", "plc_opc_01", "setpoint", json.RawMessage(`62.5`)},
		{"01944000-0000-7000-8000-000000000702", "plc_s7_01", "pressure", json.RawMessage(`27.25`)},
		{"01944000-0000-7000-8000-000000000703", "hvac_01", "valve_open", json.RawMessage(`80`)},
		{"01944000-0000-7000-8000-000000000704", "sock_01", "boiler_temp", json.RawMessage(`1`)},
	}
	for _, wc := range writeCases {
		propsRaw, _ := json.Marshal(map[string]json.RawMessage{wc.prop: wc.val})
		rawSet, _ := json.Marshal(envelope.DownlinkPropertySetPayload{
			TargetDeviceKey: wc.devKey,
			RequestID:       wc.reqID,
			Properties:      propsRaw,
			Attempt:         1,
		})
		if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownPropertySet), rawSet); err != nil {
			t.Fatal(err)
		}
	}

	waitUntil(t, 5*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		okCount := 0
		for _, r := range propSetReplies {
			if r.Status == envelope.CommandStatusSuccess {
				okCount++
			}
		}
		return okCount >= 4
	}, "all 4 southbound write-backs succeed")

	if got := opcNS.GetValue("Line1.Setpoint"); got != float64(62.5) {
		t.Fatalf("expected OPC-UA write-back Line1.Setpoint=62.5, got %#v", got)
	}
	if got := s7Sim.readReal4(); got != 27.25 {
		t.Fatalf("expected S7 write-back DB1.REAL4=27.25, got %v", got)
	}
	if val, prio := bacSim.valveState(); val != 80.0 || prio != 8 {
		t.Fatalf("expected BACnet write-back valve_open=80.0 prio=8, got %v prio=%d", val, prio)
	}
	if gotHex := rawSim.lastWriteHex(); gotHex != "AABB01" {
		t.Fatalf("expected RAW_SOCKET write-back AABB01, got %q", gotHex)
	}

	// 7. Verify controlled discovery reported all 3 allowlisted targets on up/edge/discovery.
	waitUntil(t, 6*time.Second, func() bool {
		receivedMu.Lock()
		defer receivedMu.Unlock()
		protos := map[string]bool{}
		for _, b := range discoveryBatches {
			for _, it := range b.Items {
				protos[it.Protocol] = true
			}
		}
		return protos["BACNET_IP"] && protos["OPC_UA"] && protos["SIEMENS_S7"]
	}, "controlled discovery up/edge/discovery reports BACNET_IP + OPC_UA + SIEMENS_S7")

	// 8. Verify Prometheus /metrics exports L2-B active connectors and discovery counters.
	resp, err := http.Get("http://" + rt.ObservabilityAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	mText := string(metricsBody)
	for _, want := range []string{
		"thingslink_edge_connectors_active 4",
		`thingslink_edge_discovery_scans_total{protocol="BACNET_IP",status="ok"}`,
		`thingslink_edge_discovered_devices_reported_total{protocol="OPC_UA"} 1`,
		`thingslink_edge_discovered_devices_reported_total{protocol="SIEMENS_S7"} 1`,
		`thingslink_edge_discovered_devices_reported_total{protocol="BACNET_IP"} 1`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, mText)
		}
	}
}

func allocTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// --- Loopback Simulators for Integration Test ---

type integS7PLC struct {
	mu  sync.Mutex
	db1 [64]byte
	ln  net.Listener
	wg  sync.WaitGroup
}

func startIntegS7PLC(t *testing.T) *integS7PLC {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &integS7PLC{ln: ln}
	binary.BigEndian.PutUint32(p.db1[4:8], math.Float32bits(18.5))
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.wg.Add(1)
			go func(conn net.Conn) {
				defer p.wg.Done()
				defer conn.Close()
				for {
					var hdr [4]byte
					if _, err := io.ReadFull(conn, hdr[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(hdr[2:4])) - 4
					if n < 2 || n > 4096 {
						return
					}
					buf := make([]byte, n)
					if _, err := io.ReadFull(conn, buf); err != nil {
						return
					}
					switch buf[1] {
					case 0xE0: // COTP CR
						writeIntegTPKT(conn, []byte{6, 0xD0, 0x00, 0x01, 0x00, 0x01, 0x00})
					case 0xF0: // COTP DT
						s7 := buf[1+int(buf[0]):]
						ref := binary.BigEndian.Uint16(s7[4:6])
						pLen := int(binary.BigEndian.Uint16(s7[6:8]))
						dLen := int(binary.BigEndian.Uint16(s7[8:10]))
						param := s7[10 : 10+pLen]
						data := s7[10+pLen : 10+pLen+dLen]
						switch param[0] {
						case 0xF0:
							writeIntegS7Ack(conn, ref, []byte{0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0}, nil)
						case 0x04:
							cnt := int(binary.BigEndian.Uint16(param[6:8]))
							off := int(((uint32(param[11]) << 16) | (uint32(param[12]) << 8) | uint32(param[13])) / 8)
							p.mu.Lock()
							rd := make([]byte, 4+cnt)
							rd[0] = 0xFF
							rd[1] = 0x04
							binary.BigEndian.PutUint16(rd[2:4], uint16(cnt*8))
							copy(rd[4:], p.db1[off:off+cnt])
							p.mu.Unlock()
							writeIntegS7Ack(conn, ref, []byte{0x04, 0x01}, rd)
						case 0x05:
							cnt := int(binary.BigEndian.Uint16(param[6:8]))
							off := int(((uint32(param[11]) << 16) | (uint32(param[12]) << 8) | uint32(param[13])) / 8)
							p.mu.Lock()
							copy(p.db1[off:off+cnt], data[4:4+cnt])
							p.mu.Unlock()
							writeIntegS7Ack(conn, ref, []byte{0x05, 0x01}, []byte{0xFF})
						}
					}
				}
			}(c)
		}
	}()
	return p
}

func (p *integS7PLC) addr() (string, int) {
	ta := p.ln.Addr().(*net.TCPAddr)
	return ta.IP.String(), ta.Port
}

func (p *integS7PLC) readReal4() float32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return math.Float32frombits(binary.BigEndian.Uint32(p.db1[4:8]))
}

func (p *integS7PLC) close() {
	_ = p.ln.Close()
	p.wg.Wait()
}

func writeIntegTPKT(conn net.Conn, payload []byte) {
	f := make([]byte, 4+len(payload))
	f[0] = 0x03
	binary.BigEndian.PutUint16(f[2:4], uint16(len(f)))
	copy(f[4:], payload)
	_, _ = conn.Write(f)
}

func writeIntegS7Ack(conn net.Conn, ref uint16, param, data []byte) {
	s7 := make([]byte, 12+len(param)+len(data))
	s7[0] = 0x32
	s7[1] = 0x03
	binary.BigEndian.PutUint16(s7[4:6], ref)
	binary.BigEndian.PutUint16(s7[6:8], uint16(len(param)))
	binary.BigEndian.PutUint16(s7[8:10], uint16(len(data)))
	copy(s7[12:], param)
	copy(s7[12+len(param):], data)
	writeIntegTPKT(conn, append([]byte{0x02, 0xF0, 0x80}, s7...))
}

type integBACnetSlave struct {
	pc       net.PacketConn
	deviceID uint32
	vendorID uint32
	mu       sync.Mutex
	temp     float32
	valve    float32
	prio     uint32
	done     chan struct{}
}

func startIntegBACnetSlave(t *testing.T, deviceID, vendorID uint32) *integBACnetSlave {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &integBACnetSlave{pc: pc, deviceID: deviceID, vendorID: vendorID, temp: 24.5, valve: 30.0, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		buf := make([]byte, 2048)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 8 || buf[0] != bacnet.BVLCTypeBACnetIP {
				continue
			}
			apdu := buf[6:n]
			switch apdu[0] & 0xF0 {
			case bacnet.PDUUnconfirmedReq:
				if apdu[1] == bacnet.SvcWhoIs {
					_, _ = pc.WriteTo(bacnet.EncodeIAmResponse(bacnet.IAmInfo{
						DeviceInstance: s.deviceID, MaxAPDULength: 1476, Segmentation: 3, VendorID: s.vendorID,
					}), peer)
				}
			case bacnet.PDUConfirmedReq:
				inv := apdu[2]
				svc := apdu[3]
				objID := binary.BigEndian.Uint32(apdu[5:9])
				ot, inst := bacnet.DecodeObjectID(objID)
				if svc == bacnet.SvcReadProperty {
					s.mu.Lock()
					v := s.temp
					if ot == bacnet.ObjAnalogOutput && inst == 2 {
						v = s.valve
					}
					s.mu.Unlock()
					resp := []byte{bacnet.PDUComplexACK, inv, bacnet.SvcReadProperty, 0x0C}
					resp = binary.BigEndian.AppendUint32(resp, objID)
					resp = append(resp, 0x19, byte(bacnet.PropPresentValue), 0x3E, 0x44)
					resp = binary.BigEndian.AppendUint32(resp, math.Float32bits(v))
					resp = append(resp, 0x3F)
					pkt := make([]byte, 6+len(resp))
					pkt[0], pkt[1] = bacnet.BVLCTypeBACnetIP, bacnet.BVLCFuncUnicast
					binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
					pkt[4], pkt[5] = bacnet.NPDUVersion, 0x00
					copy(pkt[6:], resp)
					_, _ = pc.WriteTo(pkt, peer)
				} else if svc == bacnet.SvcWriteProperty {
					// Layout: [0..3 hdr] [4:0x0C] [5..8 objID] [9:0x19] [10:propID] [11:0x3E] [12:0x44] [13..16 float32] [17:0x3F] [18:0x49] [19:prio]
					if len(apdu) >= 18 && apdu[12] == 0x44 {
						f := math.Float32frombits(binary.BigEndian.Uint32(apdu[13:17]))
						prio := uint32(0)
						if len(apdu) >= 20 && apdu[18] == 0x49 {
							prio = uint32(apdu[19])
						}
						s.mu.Lock()
						if ot == bacnet.ObjAnalogOutput && inst == 2 {
							s.valve = f
							s.prio = prio
						}
						s.mu.Unlock()
					}
					pkt := []byte{bacnet.BVLCTypeBACnetIP, bacnet.BVLCFuncUnicast, 0x00, 0x09, bacnet.NPDUVersion, 0x00, bacnet.PDUSimpleACK, inv, bacnet.SvcWriteProperty}
					_, _ = pc.WriteTo(pkt, peer)
				}
			}
		}
	}()
	return s
}

func (s *integBACnetSlave) addr() (string, int) {
	ua := s.pc.LocalAddr().(*net.UDPAddr)
	return ua.IP.String(), ua.Port
}

func (s *integBACnetSlave) valveState() (float32, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.valve, s.prio
}

func (s *integBACnetSlave) close() {
	_ = s.pc.Close()
	<-s.done
}

type integRawPeer struct {
	ln        net.Listener
	mu        sync.Mutex
	writeData []byte
	wg        sync.WaitGroup
}

func startIntegRawPeer(t *testing.T) *integRawPeer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rp := &integRawPeer{ln: ln}
	rp.wg.Add(1)
	go func() {
		defer rp.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rp.wg.Add(1)
			go func(conn net.Conn) {
				defer rp.wg.Done()
				defer conn.Close()
				// Push a LENGTH_PREFIX_BE JSON telemetry frame immediately upon connect.
				body := []byte(`{"boilerTemp":85.5}`)
				pkt := make([]byte, 2+len(body))
				binary.BigEndian.PutUint16(pkt[:2], uint16(len(body)))
				copy(pkt[2:], body)
				_, _ = conn.Write(pkt)

				// Read any write-back bytes until closed.
				buf := make([]byte, 64)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						rp.mu.Lock()
						rp.writeData = append(rp.writeData, buf[:n]...)
						rp.mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return rp
}

func (r *integRawPeer) addr() (string, int) {
	ta := r.ln.Addr().(*net.TCPAddr)
	return ta.IP.String(), ta.Port
}

func (r *integRawPeer) lastWriteHex() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.ToUpper(hex.EncodeToString(r.writeData))
}

func (r *integRawPeer) close() {
	_ = r.ln.Close()
	r.wg.Wait()
}

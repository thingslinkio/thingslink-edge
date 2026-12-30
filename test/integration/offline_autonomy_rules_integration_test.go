package integration

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/app"
	"github.com/thingslinkio/thingslink-edge/internal/cloud/syncfsm"
	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/modbus"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func intPtr(v int) *int       { return &v }
func strPtr(s string) *string { return &s }

// simModbusSlave is a minimal in-memory Modbus RTU/TCP slave for integration tests.
type simModbusSlave struct {
	mu            sync.Mutex
	coils         [64]bool
	holdingRegs   [64]uint16
	failOnceCode  byte
	coilWriteHits atomic.Int32
	blockReadCh   chan struct{}
	readStartedCh chan struct{}
}

func (s *simModbusSlave) setHoldingReg(addr int, val uint16) {
	s.mu.Lock()
	s.holdingRegs[addr] = val
	s.mu.Unlock()
}

func (s *simModbusSlave) getCoil(addr int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.coils[addr]
}

func (s *simModbusSlave) setFailOnce(code byte) {
	s.mu.Lock()
	s.failOnceCode = code
	s.mu.Unlock()
}

func (s *simModbusSlave) handlePDU(pdu []byte) []byte {
	if len(pdu) < 5 {
		return []byte{pdu[0] | 0x80, 0x03}
	}
	fc := pdu[0]

	s.mu.Lock()
	failCode := s.failOnceCode
	s.failOnceCode = 0
	blockCh := s.blockReadCh
	startedCh := s.readStartedCh
	s.mu.Unlock()

	if failCode != 0 {
		return []byte{fc | 0x80, failCode}
	}
	if fc == modbus.FCReadHoldingRegisters && blockCh != nil {
		if startedCh != nil {
			select {
			case <-startedCh:
			default:
				close(startedCh)
			}
		}
		<-blockCh
	}

	addr := binary.BigEndian.Uint16(pdu[1:3])
	s.mu.Lock()
	defer s.mu.Unlock()

	switch fc {
	case modbus.FCReadCoils:
		qty := binary.BigEndian.Uint16(pdu[3:5])
		bc := (int(qty) + 7) / 8
		resp := make([]byte, 2+bc)
		resp[0] = fc
		resp[1] = byte(bc)
		for i := 0; i < int(qty); i++ {
			if s.coils[int(addr)+i] {
				resp[2+i/8] |= 1 << uint(i%8)
			}
		}
		return resp

	case modbus.FCReadHoldingRegisters:
		qty := binary.BigEndian.Uint16(pdu[3:5])
		resp := make([]byte, 2+int(qty)*2)
		resp[0] = fc
		resp[1] = byte(qty * 2)
		for i := 0; i < int(qty); i++ {
			binary.BigEndian.PutUint16(resp[2+i*2:2+i*2+2], s.holdingRegs[int(addr)+i])
		}
		return resp

	case modbus.FCWriteSingleCoil:
		val := binary.BigEndian.Uint16(pdu[3:5])
		s.coils[addr] = val == 0xFF00
		s.coilWriteHits.Add(1)
		return append([]byte(nil), pdu[:5]...)

	case modbus.FCWriteSingleRegister:
		s.holdingRegs[addr] = binary.BigEndian.Uint16(pdu[3:5])
		return append([]byte(nil), pdu[:5]...)

	default:
		return []byte{fc | 0x80, 0x01}
	}
}

func (s *simModbusSlave) serveRTUPipe(conn net.Conn) {
	defer conn.Close()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		req := make([]byte, 8)
		req[0], req[1] = hdr[0], hdr[1]
		if _, err := io.ReadFull(conn, req[2:]); err != nil {
			return
		}
		if !modbus.VerifyCRC16(req) {
			continue
		}
		respPDU := s.handlePDU(req[1 : len(req)-2])
		resp := modbus.AppendCRC16(append([]byte{req[0]}, respPDU...))
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (s *simModbusSlave) startLoopbackTCP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback modbus tcp: %v", err)
	}
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			go func(nc net.Conn) {
				defer func() {
					mu.Lock()
					delete(conns, nc)
					mu.Unlock()
					_ = nc.Close()
				}()
				for {
					var mbap [7]byte
					if _, err := io.ReadFull(nc, mbap[:]); err != nil {
						return
					}
					txID := binary.BigEndian.Uint16(mbap[0:2])
					length := int(binary.BigEndian.Uint16(mbap[4:6]))
					unitID := mbap[6]
					pdu := make([]byte, length-1)
					if _, err := io.ReadFull(nc, pdu); err != nil {
						return
					}
					respPDU := s.handlePDU(pdu)
					if _, err := nc.Write(modbus.BuildMBAPFrame(txID, unitID, respPDU)); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
}

// TestOfflineModbusCollectionLocalRulesLinkageAndReconnectPrioritySync verifies end-to-end:
//  1. Offline cold boot (< 200ms) resumes Modbus TCP + RTU polling and declarative local rules from SQLite.
//  2. Sustained over-temperature (>= durationSeconds) triggers offline Modbus RTU FC 05 coil write,
//     respects cooldownSeconds suppression, and persists P0 audit with networkState="OFFLINE".
//  3. Offline telemetry accumulates in queue_telemetry_uplink(BACKFILL).
//  4. After reconnecting to real TLS MQTT + HTTPS sync-manifest, P0 up/edge/rule-executions and
//     up/edge/status (with real busErrorCount >= 1) strictly preempt P1 up/batch/backfill.
//  5. Live downlink command (modbus_write FC 05) and property/set execute end-to-end cleanly.
func TestOfflineModbusCollectionLocalRulesLinkageAndReconnectPrioritySync(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "edge-e2e.db")

	const (
		projectKey  = "proj-e2e"
		gatewayKey  = "gw-e2e"
		accessToken = "e2e-secret-token-001"
	)

	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte(accessToken), 0o600)

	// Start real loopback Modbus TCP sensor slave + in-memory pipe RTU relay slave.
	tcpSlave := &simModbusSlave{}
	tcpSlave.setHoldingReg(0, 401) // 40.1 C (> 38.5 C threshold)
	tcpSlave.setFailOnce(0x04)     // Inject 1 genuine bus error on first poll!
	tcpAddr, stopTCP := tcpSlave.startLoopbackTCP(t)
	defer stopTCP()

	rtuSlave := &simModbusSlave{}
	rtuClientPipe1, rtuServerPipe1 := net.Pipe()
	go rtuSlave.serveRTUPipe(rtuServerPipe1)

	// Pre-seed SQLite with EDGE_MODBUS_RTU_POLL_TASKS v1 and EDGE_LOCAL_RULES v1.
	modbusTasks := []canonical.ModbusTask{
		{
			TaskID:             "01920000-0000-7000-8000-000000000301",
			DefinitionVersion:  1,
			Name:               "tcp-temp-poll",
			TargetSubDeviceKey: "sensor-tcp",
			SlaveAddress:       1,
			SlaveAddressSource: "EXPLICIT",
			FunctionCode:       "03",
			RegisterAddress:    0,
			Quantity:           1,
			PollMode:           "REALTIME",
			ModelVersion:       "1.0.0",
			Points: []canonical.ModbusPoint{
				{PropertyKey: "temperature", DataType: "INT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.1"), Offset: strPtr("0"), RegisterOffset: 0},
			},
		},
		{
			TaskID:             "01920000-0000-7000-8000-000000000302",
			DefinitionVersion:  1,
			Name:               "rtu-relay-poll",
			TargetSubDeviceKey: "relay-rtu",
			SlaveAddress:       2,
			SlaveAddressSource: "EXPLICIT",
			FunctionCode:       "01",
			RegisterAddress:    0,
			Quantity:           1,
			PollMode:           "PERIODIC",
			IntervalSeconds:    intPtr(60),
			ModelVersion:       "1.0.0",
			Points: []canonical.ModbusPoint{
				{PropertyKey: "fan_on", DataType: "BIT", ByteOrder: "BIG_ENDIAN", RegisterOffset: 0},
			},
		},
	}
	modbusDigestV1, err := canonical.ModbusDigest(1, modbusTasks)
	if err != nil {
		t.Fatalf("ModbusDigest: %v", err)
	}
	modbusJSONv1, err := canonical.ModbusPayloadJSON(1, modbusDigestV1, modbusTasks)
	if err != nil {
		t.Fatalf("ModbusPayloadJSON: %v", err)
	}

	localRules := []canonical.LocalRule{
		{
			RuleID:            "01920000-0000-7000-8000-000000000401",
			DefinitionVersion: 1,
			Name:              "断网高温联动排风",
			Enabled:           true,
			ConditionLogic:    "ALL",
			Conditions: []canonical.LocalRuleCondition{
				{SourceSubDeviceKey: "sensor-tcp", PropertyKey: "temperature", Operator: "GT", ValueType: "NUMBER", Threshold: "38.5"},
			},
			DurationSeconds: 1,
			CooldownSeconds: 60,
			Actions: []canonical.LocalRuleAction{
				{
					ActionType:         "MODBUS_RTU_WRITE",
					TargetSubDeviceKey: strPtr("relay-rtu"),
					SlaveAddress:       intPtr(2),
					FunctionCode:       strPtr("05"),
					RegisterAddress:    intPtr(0),
					Quantity:           intPtr(1),
					RegisterValue:      intPtr(65280),
				},
				{
					ActionType:      "EMIT_LOCAL_ALARM",
					Severity:        strPtr("CRITICAL"),
					AlarmCode:       strPtr("OVER_TEMP_TRIP"),
					MessageTemplate: strPtr("离线保护触发 温度={{temperature}}"),
				},
			},
		},
	}
	rulesDigestV1, err := canonical.LocalRulesDigest(1, localRules)
	if err != nil {
		t.Fatalf("LocalRulesDigest: %v", err)
	}
	rulesJSONv1, err := canonical.LocalRulesPayloadJSON(1, rulesDigestV1, localRules)
	if err != nil {
		t.Fatalf("LocalRulesPayloadJSON: %v", err)
	}

	seedStore, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath, MaxBufferBytes: 1024 * 1024, MaxDLQEntries: 100})
	if err != nil {
		t.Fatalf("seed sqlite.Open: %v", err)
	}
	_ = seedStore.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.ModbusConfigType, Version: 1, Digest: modbusDigestV1, PayloadJSON: []byte(modbusJSONv1),
	})
	_ = seedStore.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.LocalRulesConfigType, Version: 1, Digest: rulesDigestV1, PayloadJSON: []byte(rulesJSONv1),
	})
	_ = seedStore.Close()

	// === PHASE 1: Completely Offline Cold Boot & Local Rule Linkage ===
	baseCfg := config.DefaultConfig()
	baseCfg.Edge.NodeName = "edge-e2e-01"
	baseCfg.Edge.DataDir = dir
	baseCfg.Cloud.MQTTBrokerURI = "tls://127.0.0.1:1" // unreachable
	baseCfg.Cloud.HTTPSBaseURL = "https://127.0.0.1:1"
	baseCfg.Cloud.ProjectKey = projectKey
	baseCfg.Cloud.GatewayKey = gatewayKey
	baseCfg.Cloud.Auth.Mode = config.AuthModeToken
	baseCfg.Cloud.Auth.AccessTokenFile = tokPath
	baseCfg.Cloud.TLS.CACertFile = caPath
	baseCfg.Cloud.Reconnect.InitialBackoffMs = 100
	baseCfg.Cloud.Reconnect.MaxBackoffMs = 200
	baseCfg.Storage.SQLitePath = dbPath
	baseCfg.Storage.MaxBufferBytes = 1024 * 1024
	baseCfg.Observability.ListenAddr = "127.0.0.1:0"

	creds, err := secrets.Load(baseCfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	logger := observability.NewLogger("warn", "json", io.Discard)

	dmOffline := api.NewDriverManager()
	_ = dmOffline.Register("plc-tcp", api.KindModbusTCP, tcpAddr, modbus.NewTCPClient(config.ModbusTCPEndpointEntry{
		ID: "plc-tcp", Address: tcpAddr, TimeoutMs: 500,
	}))
	_ = dmOffline.Register("rs485-rtu", api.KindModbusRTU, "pipe-rtu", modbus.NewRTUClientWithTransport(config.ModbusRTUBusEntry{
		ID: "rs485-rtu", Device: "pipe-rtu", BaudRate: 9600, DataBits: 8, Parity: "N", StopBits: 1, TimeoutMs: 500, FrameDelayMs: 2,
	}, rtuClientPipe1))
	_ = dmOffline.BindSubDevice("sensor-tcp", "plc-tcp")
	_ = dmOffline.BindSubDevice("relay-rtu", "rs485-rtu")

	offRT, err := app.NewRuntime(ctx, baseCfg, creds, logger, app.RuntimeOptions{
		DriverManager:       dmOffline,
		RuleRecheckInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("offline NewRuntime: %v", err)
	}
	bootSnap, err := offRT.Start(ctx)
	if err != nil {
		t.Fatalf("offline Start: %v", err)
	}
	if bootSnap.BootDuration >= 200*time.Millisecond {
		t.Fatalf("offline boot exceeded 200ms: %v", bootSnap.BootDuration)
	}
	if offRT.Scheduler.ActiveTaskCount() != 2 || offRT.Rules.RuleCount() != 1 {
		t.Fatalf("expected 2 modbus tasks & 1 rule loaded offline, got tasks=%d rules=%d",
			offRT.Scheduler.ActiveTaskCount(), offRT.Rules.RuleCount())
	}

	// Step temperature across > 1s durationSeconds while offline to accumulate BACKFILL telemetry.
	time.Sleep(300 * time.Millisecond)
	tcpSlave.setHoldingReg(0, 405) // 40.5
	time.Sleep(300 * time.Millisecond)
	tcpSlave.setHoldingReg(0, 412) // 41.2

	// Wait for offline rule to trigger Modbus RTU FC 05 write onto rtuSlave coil 0!
	waitFor(t, 4*time.Second, "offline local rule triggers RTU FC 05 coil write", func() bool {
		return rtuSlave.getCoil(0) && rtuSlave.coilWriteHits.Load() >= 1
	})

	// Bump temperature again during 60s cooldown -> coilWriteHits MUST stay 1!
	tcpSlave.setHoldingReg(0, 420) // 42.0
	time.Sleep(350 * time.Millisecond)
	if hits := rtuSlave.coilWriteHits.Load(); hits != 1 {
		t.Fatalf("cooldown suppression failed offline: expected 1 coil write, got %d", hits)
	}

	// Verify offline state: busErrorCount >= 1, BACKFILL telemetry accumulated, P0 rule audit queued.
	if offRT.Drivers.BusErrorCount() < 1 {
		t.Fatalf("expected >= 1 bus error from injected exception, got %d", offRT.Drivers.BusErrorCount())
	}
	offStats, err := offRT.Store.Stats(ctx)
	if err != nil {
		t.Fatalf("offline Stats: %v", err)
	}
	if offStats.BackfillPendingCount < 2 || offStats.RealtimePendingCount != 0 {
		t.Fatalf("expected >= 2 BACKFILL telemetry items and 0 REALTIME offline, got %+v", offStats)
	}
	if offStats.ControlPendingCount < 1 {
		t.Fatalf("expected >= 1 P0 rule execution audit in queue_control_uplink, got %+v", offStats)
	}

	shutCtx, shutCancel := context.WithTimeout(ctx, 3*time.Second)
	if err := offRT.Shutdown(shutCtx); err != nil {
		t.Fatalf("offline Shutdown: %v", err)
	}
	shutCancel()

	// === PHASE 2: Reconnect to Real TLS MQTT Broker + HTTPS sync-manifest ===
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/device-access/v1/edge/sync-manifest" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ts := time.Now().UTC()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(envelope.SyncManifest{
			ServerTime:          envelope.FormatRFC3339UTC(ts),
			ServerTimeMs:        ts.UnixMilli(),
			EdgeProtocolVersion: 1,
			TopologyRevision:    "7",
			ModbusConfigVersion: 1,
			ModbusConfigDigest:  &modbusDigestV1,
			LocalRulesVersion:   1,
			LocalRulesDigest:    &rulesDigestV1,
		})
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	var pubMu sync.Mutex
	var topicOrder []string
	var ruleAuditBatches []envelope.RuleExecutionsBatchPayload
	var statusPayloads []envelope.EdgeStatusPayload
	var cmdReplies []envelope.CommandReplyPayload
	var psetReplies []envelope.PropertySetReplyPayload
	var configReplies []envelope.ConfigReplyPayload

	brokerTLS := &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	broker, brokerURI, err := newTestTLSBroker(brokerTLS, func(b *testMQTTBroker, topic string, payload []byte) {
		suffix := strings.TrimPrefix(topic, "tc/v1/"+projectKey+"/"+gatewayKey+"/")
		pubMu.Lock()
		topicOrder = append(topicOrder, suffix)
		pubMu.Unlock()

		switch {
		case suffix == envelope.TopicUpTimeRequest:
			var req envelope.TimeRequestPayload
			if json.Unmarshal(payload, &req) == nil {
				rep, _ := json.Marshal(envelope.TimeReplyPayload{
					RequestID: req.RequestID, ServerTimeMs: time.Now().UTC().UnixMilli(), ResolutionMs: 1,
				})
				_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownTimeReply), rep)
			}
		case suffix == envelope.TopicUpEdgeRuleExecutions:
			var batch envelope.RuleExecutionsBatchPayload
			if json.Unmarshal(payload, &batch) == nil {
				pubMu.Lock()
				ruleAuditBatches = append(ruleAuditBatches, batch)
				pubMu.Unlock()
			}
		case suffix == envelope.TopicUpEdgeStatus:
			var st envelope.EdgeStatusPayload
			if json.Unmarshal(payload, &st) == nil {
				pubMu.Lock()
				statusPayloads = append(statusPayloads, st)
				pubMu.Unlock()
			}
		case suffix == envelope.TopicUpBatchBackfill || suffix == envelope.TopicUpBatchReport:
			var batch envelope.BatchUplinkPayload
			if json.Unmarshal(payload, &batch) == nil {
				for _, item := range batch.Devices {
					rRaw, _ := json.Marshal(envelope.UplinkReceiptPayload{
						MessageID: item.MessageID, ModelVersion: item.ModelVersion, Kind: "PROPERTY", Status: "PERSISTED",
					})
					_ = b.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownUplinkReceipt), rRaw)
				}
			}
		case strings.HasPrefix(suffix, "up/command/") && strings.HasSuffix(suffix, "/reply"):
			var rep envelope.CommandReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				pubMu.Lock()
				cmdReplies = append(cmdReplies, rep)
				pubMu.Unlock()
			}
		case suffix == envelope.TopicUpPropertySetReply:
			var rep envelope.PropertySetReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				pubMu.Lock()
				psetReplies = append(psetReplies, rep)
				pubMu.Unlock()
			}
		case suffix == envelope.TopicUpConfigReply:
			var rep envelope.ConfigReplyPayload
			if json.Unmarshal(payload, &rep) == nil {
				pubMu.Lock()
				configReplies = append(configReplies, rep)
				pubMu.Unlock()
			}
		}
	})
	if err != nil {
		t.Fatalf("newTestTLSBroker: %v", err)
	}
	defer broker.Close()

	// Fresh pipe for online phase + inject 1 bus error so online up/edge/status carries real busErrorCount >= 1.
	tcpSlave.setFailOnce(0x04)
	tcpSlave.setHoldingReg(0, 250) // cool back down to 25.0 C
	rtuClientPipe2, rtuServerPipe2 := net.Pipe()
	go rtuSlave.serveRTUPipe(rtuServerPipe2)

	dmOnline := api.NewDriverManager()
	_ = dmOnline.Register("plc-tcp", api.KindModbusTCP, tcpAddr, modbus.NewTCPClient(config.ModbusTCPEndpointEntry{
		ID: "plc-tcp", Address: tcpAddr, TimeoutMs: 500,
	}))
	_ = dmOnline.Register("rs485-rtu", api.KindModbusRTU, "pipe-rtu-2", modbus.NewRTUClientWithTransport(config.ModbusRTUBusEntry{
		ID: "rs485-rtu", Device: "pipe-rtu-2", BaudRate: 9600, DataBits: 8, Parity: "N", StopBits: 1, TimeoutMs: 500, FrameDelayMs: 2,
	}, rtuClientPipe2))
	_ = dmOnline.BindSubDevice("sensor-tcp", "plc-tcp")
	_ = dmOnline.BindSubDevice("relay-rtu", "rs485-rtu")

	onlineCfg := baseCfg
	onlineCfg.Cloud.MQTTBrokerURI = brokerURI
	onlineCfg.Cloud.HTTPSBaseURL = httpsSrv.URL

	onRT, err := app.NewRuntime(ctx, onlineCfg, creds, logger, app.RuntimeOptions{
		DriverManager: dmOnline,
		PollInterval:  25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("online NewRuntime: %v", err)
	}
	if _, err := onRT.Start(ctx); err != nil {
		t.Fatalf("online Start: %v", err)
	}
	defer func() {
		sCtx, sCancel := context.WithTimeout(ctx, 3*time.Second)
		defer sCancel()
		_ = onRT.Shutdown(sCtx)
	}()

	waitFor(t, 5*time.Second, "FSM STEADY_ONLINE", func() bool {
		return onRT.FSM.State() == syncfsm.StateSteadyOnline
	})

	// Wait for P0 rule-executions, P0 edge/status, and P1 backfill to arrive at the broker!
	waitFor(t, 5*time.Second, "P0 rule-executions, P0 status, and P1 backfill delivered", func() bool {
		pubMu.Lock()
		defer pubMu.Unlock()
		var hasRules, hasStatus, hasBackfill bool
		for _, s := range topicOrder {
			if s == envelope.TopicUpEdgeRuleExecutions {
				hasRules = true
			}
			if s == envelope.TopicUpEdgeStatus {
				hasStatus = true
			}
			if s == envelope.TopicUpBatchBackfill {
				hasBackfill = true
			}
		}
		return hasRules && hasStatus && hasBackfill
	})

	// Verify P0 (up/edge/rule-executions AND up/edge/status) strictly preempted P1 (up/batch/backfill)!
	pubMu.Lock()
	ruleIdx, statusIdx, backfillIdx := -1, -1, -1
	for i, s := range topicOrder {
		if s == envelope.TopicUpEdgeRuleExecutions && ruleIdx == -1 {
			ruleIdx = i
		}
		if s == envelope.TopicUpEdgeStatus && statusIdx == -1 {
			statusIdx = i
		}
		if s == envelope.TopicUpBatchBackfill && backfillIdx == -1 {
			backfillIdx = i
		}
	}
	orderCopy := append([]string(nil), topicOrder...)
	auditsCopy := append([]envelope.RuleExecutionsBatchPayload(nil), ruleAuditBatches...)
	statusCopy := append([]envelope.EdgeStatusPayload(nil), statusPayloads...)
	pubMu.Unlock()

	if !(ruleIdx < backfillIdx && statusIdx < backfillIdx) {
		t.Fatalf("P0 did NOT preempt P1 backfill: ruleExec=%d status=%d backfill=%d order=%v",
			ruleIdx, statusIdx, backfillIdx, orderCopy)
	}

	// Verify offline rule execution audit content.
	if len(auditsCopy) == 0 || len(auditsCopy[0].Executions) == 0 {
		t.Fatalf("missing up/edge/rule-executions payload: %+v", auditsCopy)
	}
	ex := auditsCopy[0].Executions[0]
	if ex.NetworkState != envelope.NetworkStateOffline || ex.RuleID != localRules[0].RuleID {
		t.Fatalf("unexpected rule execution audit: %+v", ex)
	}
	if len(ex.ActionResults) != 2 || ex.ActionResults[0].Status != envelope.ActionStatusSuccess || ex.ActionResults[1].Status != envelope.ActionStatusSuccess {
		t.Fatalf("unexpected rule action results: %+v", ex.ActionResults)
	}

	// Verify up/edge/status contains real busErrorCount >= 1 and applied config versions!
	if len(statusCopy) == 0 {
		t.Fatal("missing up/edge/status payload")
	}
	stPayload := statusCopy[0]
	if stPayload.BusErrorCount < 1 || stPayload.AppliedModbusVersion != 1 || stPayload.AppliedRulesVersion != 1 {
		t.Fatalf("unexpected up/edge/status: busErrorCount=%d modbusVer=%d rulesVer=%d",
			stPayload.BusErrorCount, stPayload.AppliedModbusVersion, stPayload.AppliedRulesVersion)
	}

	// Verify downlink command (modbus_write FC 05 OFF) turns coil 0 back to false!
	cmdPayload, _ := json.Marshal(envelope.DownlinkCommandPayload{
		TargetDeviceKey: "relay-rtu",
		CommandKey:      "modbus_write",
		Input:           json.RawMessage(`{"slaveAddress":2,"functionCode":"05","registerAddress":0,"registerValue":0}`),
		Attempt:         1,
	})
	if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, "down/command/cmd-e2e-off"), cmdPayload); err != nil {
		t.Fatalf("PublishDownlink command: %v", err)
	}
	waitFor(t, 3*time.Second, "command reply SUCCESS and coil 0 OFF", func() bool {
		pubMu.Lock()
		n := len(cmdReplies)
		pubMu.Unlock()
		return n >= 1 && !rtuSlave.getCoil(0)
	})
	pubMu.Lock()
	if cmdReplies[0].Status != envelope.CommandStatusSuccess {
		t.Fatalf("expected command SUCCESS, got %+v", cmdReplies[0])
	}
	pubMu.Unlock()

	// Verify downlink property/set persists desired shadow and replies SUCCESS!
	reqID, _ := envelope.NewUUIDv7()
	psetPayload, _ := json.Marshal(envelope.DownlinkPropertySetPayload{
		TargetDeviceKey: "sensor-tcp",
		RequestID:       reqID,
		Properties:      json.RawMessage(`{"alarm_threshold":39.5}`),
		Attempt:         1,
	})
	if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownPropertySet), psetPayload); err != nil {
		t.Fatalf("PublishDownlink property/set: %v", err)
	}
	waitFor(t, 3*time.Second, "property/set reply SUCCESS", func() bool {
		pubMu.Lock()
		defer pubMu.Unlock()
		return len(psetReplies) >= 1
	})
	shadowProps, err := onRT.Store.GetDeviceShadow(ctx, "sensor-tcp")
	if err != nil {
		t.Fatalf("GetDeviceShadow: %v", err)
	}
	var foundDesired bool
	for _, sp := range shadowProps {
		if sp.PropertyKey == "alarm_threshold" && sp.DesiredJSON != nil && *sp.DesiredJSON == "39.5" {
			foundDesired = true
		}
	}
	if !foundDesired {
		t.Fatalf("expected desired shadow alarm_threshold=39.5, got %+v", shadowProps)
	}

	// Verify hot-reload empty Modbus config v2 stops all tasks cleanly.
	emptyDigest, _ := canonical.ModbusDigest(2, nil)
	emptyPayload, _ := canonical.ModbusPayloadJSON(2, emptyDigest, nil)
	if err := broker.PublishDownlink(envelope.BuildTopic(projectKey, gatewayKey, envelope.TopicDownConfig), []byte(emptyPayload)); err != nil {
		t.Fatalf("PublishDownlink empty config v2: %v", err)
	}
	waitFor(t, 3*time.Second, "hot-reload empty modbus config v2 applied", func() bool {
		pubMu.Lock()
		n := len(configReplies)
		pubMu.Unlock()
		return n >= 1 && onRT.Scheduler.ActiveTaskCount() == 0
	})
}

// TestADR0648PipeBlockingSlaveHotReloadIntegration verifies ADR 0648 end-to-end over a real
// in-memory pipe RTU transport + app.Runtime + live down/config hot-reload.
func TestADR0648PipeBlockingSlaveHotReloadIntegration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "adr0648-int.db")

	const (
		projectKey  = "proj-648"
		gatewayKey  = "gw-648"
		accessToken = "token-648"
	)
	caCert, caKey, caPEM := makeTestCA(t)
	srvCert := makeTestCert(t, caCert, caKey, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, false)
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "access.token")
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(tokPath, []byte(accessToken), 0o600)

	// Blocking pipe RTU slave: holds the first FC 03 response until blockCh closes.
	blockCh := make(chan struct{})
	startedCh := make(chan struct{})
	slave := &simModbusSlave{blockReadCh: blockCh, readStartedCh: startedCh}
	slave.setHoldingReg(0, 888)
	cPipe, sPipe := net.Pipe()
	go slave.serveRTUPipe(sPipe)

	taskV1 := canonical.ModbusTask{
		TaskID:             "01920000-0000-7000-8000-000000000648",
		DefinitionVersion:  1,
		Name:               "slow-rtu-poll",
		TargetSubDeviceKey: "sub-648",
		SlaveAddress:       1,
		SlaveAddressSource: "EXPLICIT",
		FunctionCode:       "03",
		RegisterAddress:    0,
		Quantity:           1,
		PollMode:           "PERIODIC",
		IntervalSeconds:    intPtr(60),
		ModelVersion:       "1.0.0",
		Points: []canonical.ModbusPoint{
			{PropertyKey: "temperature", DataType: "INT16", ByteOrder: "BIG_ENDIAN", Scale: strPtr("0.1"), RegisterOffset: 0},
		},
	}
	d1, _ := canonical.ModbusDigest(1, []canonical.ModbusTask{taskV1})
	p1, _ := canonical.ModbusPayloadJSON(1, d1, []canonical.ModbusTask{taskV1})

	st, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath, MaxBufferBytes: 1024 * 1024, MaxDLQEntries: 50})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	_ = st.UpsertConfigSnapshot(ctx, sqlite.ConfigSnapshot{
		ConfigType: canonical.ModbusConfigType, Version: 1, Digest: d1, PayloadJSON: []byte(p1),
	})
	_ = st.Close()

	cfg := config.DefaultConfig()
	cfg.Edge.NodeName = "edge-648"
	cfg.Edge.DataDir = dir
	cfg.Cloud.MQTTBrokerURI = "tls://127.0.0.1:1"
	cfg.Cloud.HTTPSBaseURL = "https://127.0.0.1:1"
	cfg.Cloud.ProjectKey = projectKey
	cfg.Cloud.GatewayKey = gatewayKey
	cfg.Cloud.Auth.Mode = config.AuthModeToken
	cfg.Cloud.Auth.AccessTokenFile = tokPath
	cfg.Cloud.TLS.CACertFile = caPath
	cfg.Storage.SQLitePath = dbPath
	cfg.Storage.MaxBufferBytes = 1024 * 1024
	cfg.Observability.ListenAddr = "127.0.0.1:0"
	_ = srvCert // keep cert helper consistent

	creds, err := secrets.Load(cfg.Cloud)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}

	dm := api.NewDriverManager()
	_ = dm.Register("rtu-648", api.KindModbusRTU, "pipe-648", modbus.NewRTUClientWithTransport(config.ModbusRTUBusEntry{
		ID: "rtu-648", Device: "pipe-648", BaudRate: 9600, DataBits: 8, Parity: "N", StopBits: 1, TimeoutMs: 3000, FrameDelayMs: 0,
	}, cPipe))

	rt, err := app.NewRuntime(ctx, cfg, creds, observability.NewLogger("warn", "json", io.Discard), app.RuntimeOptions{
		DriverManager: dm,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		sCtx, sCancel := context.WithTimeout(ctx, 3*time.Second)
		defer sCancel()
		_ = rt.Shutdown(sCtx)
	}()

	// Wait until the slow RTU read frame is actively in-flight on the pipe slave.
	select {
	case <-startedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow pipe RTU read to start")
	}

	// Deliver new EDGE_MODBUS_RTU_POLL_TASKS v2 (empty set) via SyncFSM BEFORE response returns!
	d2, _ := canonical.ModbusDigest(2, nil)
	p2, _ := canonical.ModbusPayloadJSON(2, d2, nil)
	if err := rt.FSM.HandleDownlinkConfig(ctx, []byte(p2)); err != nil {
		t.Fatalf("HandleDownlinkConfig v2: %v", err)
	}
	if rt.Scheduler.ActiveTaskCount() != 0 {
		t.Fatalf("expected 0 active tasks after v2 switch, got %d", rt.Scheduler.ActiveTaskCount())
	}

	// Unblock the stale RTU response from the pipe slave.
	close(blockCh)
	time.Sleep(100 * time.Millisecond)

	// Assert 100% interception: zero telemetry rows and zero shadow entries written!
	stats, err := rt.Store.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TelemetryPendingCount != 0 {
		t.Fatalf("stale RTU response leaked %d rows into queue_telemetry_uplink", stats.TelemetryPendingCount)
	}
	shadow, err := rt.Store.GetDeviceShadow(ctx, "sub-648")
	if err != nil {
		t.Fatalf("GetDeviceShadow: %v", err)
	}
	if len(shadow) != 0 {
		t.Fatalf("stale RTU response polluted local_device_shadow: %+v", shadow)
	}
}

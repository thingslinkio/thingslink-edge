package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/bacnet"
	"github.com/thingslinkio/thingslink-edge/internal/driver/opcua"
	"github.com/thingslinkio/thingslink-edge/internal/driver/s7"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	// MinProductionScanInterval is the hard 60-second anti-scan floor (ADR 0829).
	MinProductionScanInterval = 60 * time.Second
	// maxSeenEntries caps the local discovery deduplication cache to bounded O(1) memory.
	maxSeenEntries = 1024
)

var nonKeyCharsRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// Options configures optional test/runtime overrides for Scanner.
type Options struct {
	Metrics *observability.Metrics
	Logger  *slog.Logger
	NowFn   func() time.Time
	// TestIntervalOverride allows fast deterministic testing while production strictly enforces >= 60s.
	TestIntervalOverride time.Duration
}

// Scanner performs controlled low-frequency sub-device discovery exclusively against
// explicit administrator-configured targets in edge.yaml, deduplicates unchanged devices
// locally, and enqueues bounded up/edge/discovery batches onto the P0 SQLite control queue.
type Scanner struct {
	cfg     config.DiscoveryConfig
	store   *sqlite.Store
	clock   *envelope.ClockGuard
	metrics *observability.Metrics
	logger  *slog.Logger
	nowFn   func() time.Time

	scanInterval time.Duration
	probeTimeout time.Duration

	mu      sync.Mutex
	seen    map[string]string // protocol + "\x00" + fingerprint -> item sha256 digest
	running bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// New creates a controlled discovery Scanner. If cfg.Enabled is false, Start is a no-op.
func New(cfg config.DiscoveryConfig, store *sqlite.Store, clock *envelope.ClockGuard, opts Options) *Scanner {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		if clock != nil {
			nowFn = clock.NowUTC
		} else {
			nowFn = func() time.Time { return time.Now().UTC() }
		}
	}

	interval := time.Duration(cfg.ScanIntervalSec) * time.Second
	if interval < MinProductionScanInterval {
		interval = MinProductionScanInterval
	}
	if opts.TestIntervalOverride > 0 {
		interval = opts.TestIntervalOverride
	}

	timeout := time.Duration(cfg.ProbeTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	return &Scanner{
		cfg:          cfg,
		store:        store,
		clock:        clock,
		metrics:      opts.Metrics,
		logger:       logger,
		nowFn:        nowFn,
		scanInterval: interval,
		probeTimeout: timeout,
		seen:         make(map[string]string),
	}
}

// Start launches the controlled low-frequency discovery loop if cfg.Enabled is true.
func (s *Scanner) Start(ctx context.Context) {
	if !s.cfg.Enabled {
		return
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.running = true
	s.cancel = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	go s.loop(runCtx)
}

// Stop halts the discovery scanner and waits for any active probe to finish.
func (s *Scanner) Stop(ctx context.Context) {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	cancel := s.cancel
	s.cancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ScanOnce runs one controlled scan pass across all configured allowlist targets and enqueues
// only newly discovered or changed candidates onto P0 up/edge/discovery.
func (s *Scanner) ScanOnce(ctx context.Context) (reported int, err error) {
	if !s.cfg.Enabled {
		return 0, nil
	}
	var all []envelope.DiscoveryItem

	// 1. BACnet/IP explicit targets
	if len(s.cfg.BACnetTargets) > 0 {
		items := s.probeBACnet(ctx)
		all = append(all, items...)
	}
	// 2. OPC-UA explicit endpoints
	if len(s.cfg.OPCUAEndpoints) > 0 {
		items := s.probeOPCUA(ctx)
		all = append(all, items...)
	}
	// 3. Siemens S7 explicit targets
	if len(s.cfg.S7Targets) > 0 {
		items := s.probeS7(ctx)
		all = append(all, items...)
	}
	// 4. Modbus TCP explicit targets
	if len(s.cfg.ModbusTCPTargets) > 0 {
		items := s.probeModbusTCP(ctx)
		all = append(all, items...)
	}

	fresh := s.filterChanged(all)
	if len(fresh) == 0 {
		return 0, nil
	}

	// Chunk into <= 32 item batches matching ADR 0829 wire contract.
	for start := 0; start < len(fresh); start += envelope.MaxDiscoveryItemsPerBatch {
		end := min(start+envelope.MaxDiscoveryItemsPerBatch, len(fresh))
		chunk := fresh[start:end]
		now := s.nowFn().UTC()
		msgID, err := envelope.NewUUIDv7At(now)
		if err != nil {
			return reported, fmt.Errorf("generate discovery batch UUIDv7: %w", err)
		}
		batch := envelope.DiscoveryBatchPayload{
			MessageID:  msgID,
			ReportedAt: envelope.FormatRFC3339UTC(now),
			Items:      chunk,
		}
		raw, err := batch.Encode()
		if err != nil {
			s.logger.Warn("discovery batch encoding failed", "error", err)
			continue
		}
		if s.store != nil {
			if _, err := s.store.EnqueueControl(ctx, sqlite.ControlMessage{
				MessageID:    msgID,
				TopicSuffix:  envelope.TopicUpEdgeDiscovery,
				PayloadBytes: raw,
				CreatedAtMs:  now.UnixMilli(),
			}); err != nil {
				return reported, fmt.Errorf("enqueue discovery batch: %w", err)
			}
		}
		s.markSeen(chunk)
		reported += len(chunk)
		if s.metrics != nil {
			for _, it := range chunk {
				s.metrics.DiscoveredDevicesReportedTotal.WithLabelValues(it.Protocol).Inc()
			}
		}
	}
	return reported, nil
}

func (s *Scanner) loop(ctx context.Context) {
	defer s.wg.Done()
	if n, err := s.ScanOnce(ctx); err != nil {
		s.logger.Warn("initial controlled discovery scan error", "error", err)
	} else if n > 0 {
		s.logger.Info("controlled discovery reported candidates", "count", n)
	}

	ticker := time.NewTicker(s.scanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n, err := s.ScanOnce(ctx); err != nil {
				s.logger.Warn("controlled discovery scan error", "error", err)
			} else if n > 0 {
				s.logger.Info("controlled discovery reported candidates", "count", n)
			}
		}
	}
}

func (s *Scanner) probeBACnet(ctx context.Context) []envelope.DiscoveryItem {
	var out []envelope.DiscoveryItem
	for _, target := range s.cfg.BACnetTargets {
		if ctx.Err() != nil {
			break
		}
		devs, err := bacnet.WhoIs(ctx, target, s.probeTimeout)
		if err != nil {
			s.recordScanMetric("BACNET_IP", "error")
			continue
		}
		s.recordScanMetric("BACNET_IP", "ok")
		for _, dev := range devs {
			host, _, _ := net.SplitHostPort(dev.RemoteAddr)
			if host == "" {
				host = dev.RemoteAddr
			}
			fp := fmt.Sprintf("bacnet:%d:%s", dev.Info.DeviceInstance, host)
			out = append(out, envelope.DiscoveryItem{
				Protocol:           "BACNET_IP",
				Fingerprint:        fp,
				EndpointHint:       dev.RemoteAddr,
				SuggestedDeviceKey: sanitizeKey(fmt.Sprintf("bacnet_%d", dev.Info.DeviceInstance)),
				SuggestedName:      fmt.Sprintf("BACnet Device %d", dev.Info.DeviceInstance),
				Metadata: map[string]any{
					"deviceInstance": int(dev.Info.DeviceInstance),
					"vendorId":       int(dev.Info.VendorID),
					"maxApdu":        int(dev.Info.MaxAPDULength),
				},
			})
		}
	}
	return out
}

func (s *Scanner) probeOPCUA(ctx context.Context) []envelope.DiscoveryItem {
	var out []envelope.DiscoveryItem
	for _, ep := range s.cfg.OPCUAEndpoints {
		if ctx.Err() != nil {
			break
		}
		srvName, policies, err := opcua.ProbeEndpoint(ctx, ep, s.probeTimeout)
		if err != nil {
			s.recordScanMetric("OPC_UA", "error")
			continue
		}
		s.recordScanMetric("OPC_UA", "ok")
		u, err := url.Parse(ep)
		if err != nil || u.Host == "" {
			continue
		}
		if srvName == "" {
			srvName = "OPC-UA " + u.Host
		}
		meta := map[string]any{
			"serverName": srvName,
		}
		if len(policies) > 0 {
			meta["securityPolicies"] = strings.Join(policies, ",")
		}
		out = append(out, envelope.DiscoveryItem{
			Protocol:           "OPC_UA",
			Fingerprint:        "opcua:" + u.Host,
			EndpointHint:       ep,
			SuggestedDeviceKey: sanitizeKey("opcua_" + u.Host),
			SuggestedName:      truncateRunes(srvName, 128),
			Metadata:           meta,
		})
	}
	return out
}

func (s *Scanner) probeS7(ctx context.Context) []envelope.DiscoveryItem {
	var out []envelope.DiscoveryItem
	for _, target := range s.cfg.S7Targets {
		if ctx.Err() != nil {
			break
		}
		host, portStr, err := net.SplitHostPort(target.Address)
		if err != nil {
			s.recordScanMetric("SIEMENS_S7", "error")
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			s.recordScanMetric("SIEMENS_S7", "error")
			continue
		}
		model := target.PLCModel
		if model == "" {
			model = "S7_1200"
		}
		pduLen, err := s7.Probe(ctx, host, port, target.Rack, target.Slot, model, s.probeTimeout)
		if err != nil {
			s.recordScanMetric("SIEMENS_S7", "error")
			continue
		}
		s.recordScanMetric("SIEMENS_S7", "ok")
		fp := fmt.Sprintf("s7:%s:r%d:s%d", target.Address, target.Rack, target.Slot)
		out = append(out, envelope.DiscoveryItem{
			Protocol:           "SIEMENS_S7",
			Fingerprint:        fp,
			EndpointHint:       target.Address,
			SuggestedDeviceKey: sanitizeKey(fmt.Sprintf("s7_%s_r%ds%d", host, target.Rack, target.Slot)),
			SuggestedName:      fmt.Sprintf("Siemens %s (%s)", model, host),
			Metadata: map[string]any{
				"rack":      target.Rack,
				"slot":      target.Slot,
				"plcModel":  model,
				"pduLength": int(pduLen),
			},
		})
	}
	return out
}

func (s *Scanner) probeModbusTCP(ctx context.Context) []envelope.DiscoveryItem {
	var out []envelope.DiscoveryItem
	for _, target := range s.cfg.ModbusTCPTargets {
		if ctx.Err() != nil {
			break
		}
		if err := probeModbusTCPEndpoint(ctx, target, s.probeTimeout); err != nil {
			s.recordScanMetric("MODBUS_TCP", "error")
			continue
		}
		s.recordScanMetric("MODBUS_TCP", "ok")
		host, _, _ := net.SplitHostPort(target)
		out = append(out, envelope.DiscoveryItem{
			Protocol:           "MODBUS_TCP",
			Fingerprint:        "modbus-tcp:" + target,
			EndpointHint:       target,
			SuggestedDeviceKey: sanitizeKey("modbus_" + host),
			SuggestedName:      fmt.Sprintf("Modbus TCP (%s)", target),
			Metadata: map[string]any{
				"address": target,
			},
		})
	}
	return out
}

// probeModbusTCPEndpoint sends one minimal MBAP FC03 read request (unit 1, addr 0, qty 1)
// and verifies a valid MBAP header echo (same TxID & ProtocolID 0x0000) even on Modbus exception.
func probeModbusTCPEndpoint(ctx context.Context, addr string, timeout time.Duration) error {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// MBAP: TxID=0x4242, ProtoID=0x0000, Len=6, Unit=1, FC=0x03, Addr=0x0000, Qty=0x0001
	req := []byte{0x42, 0x42, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var hdr [7]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x42 || hdr[1] != 0x42 || hdr[2] != 0x00 || hdr[3] != 0x00 {
		return fmt.Errorf("non-Modbus MBAP response header")
	}
	rem := int(binary.BigEndian.Uint16(hdr[4:6])) - 1
	if rem < 1 || rem > 260 {
		return fmt.Errorf("invalid Modbus response length %d", rem)
	}
	body := make([]byte, rem)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	return nil
}

func (s *Scanner) filterChanged(items []envelope.DiscoveryItem) []envelope.DiscoveryItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fresh []envelope.DiscoveryItem
	batchSeen := make(map[string]struct{}, len(items))
	for _, it := range items {
		if err := it.Validate(); err != nil {
			continue
		}
		key := it.Protocol + "\x00" + it.Fingerprint
		if _, dup := batchSeen[key]; dup {
			continue
		}
		batchSeen[key] = struct{}{}
		digest := itemDigest(it)
		if prev, ok := s.seen[key]; ok && prev == digest {
			continue
		}
		fresh = append(fresh, it)
	}
	return fresh
}

func (s *Scanner) markSeen(items []envelope.DiscoveryItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		key := it.Protocol + "\x00" + it.Fingerprint
		if _, exists := s.seen[key]; !exists && len(s.seen) >= maxSeenEntries {
			s.seen = make(map[string]string, maxSeenEntries)
		}
		s.seen[key] = itemDigest(it)
	}
}

func itemDigest(it envelope.DiscoveryItem) string {
	b, _ := json.Marshal(it)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Scanner) recordScanMetric(protocol, status string) {
	if s.metrics != nil {
		s.metrics.DiscoveryScansTotal.WithLabelValues(protocol, status).Inc()
	}
}

func sanitizeKey(raw string) string {
	cleaned := nonKeyCharsRe.ReplaceAllString(raw, "_")
	cleaned = strings.Trim(cleaned, "_-")
	if cleaned == "" {
		cleaned = "dev"
	}
	if len(cleaned) > 64 {
		cleaned = cleaned[:64]
	}
	// Ensure first char is alphanumeric.
	if c := cleaned[0]; !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		cleaned = "d" + cleaned
		if len(cleaned) > 64 {
			cleaned = cleaned[:64]
		}
	}
	return cleaned
}

func truncateRunes(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max])
}

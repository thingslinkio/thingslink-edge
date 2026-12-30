package bacnet

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

type parsedMapping struct {
	cfg            canonical.ConnectorMapping
	objType        uint16
	objectInstance uint32
	propID         uint32
	writePriority  int
}

// Connector implements a pure-Go standard-library UDP BACnet/IP southbound connector
// supporting ReadProperty polling and WriteProperty write-back with priority (1..16).
type Connector struct {
	cfg          canonical.Connector
	onError      func(errCode string)
	logger       *slog.Logger
	targetAddr   string
	timeout      time.Duration
	pollInterval time.Duration

	mappings []parsedMapping
	writeMap map[string]parsedMapping

	ioMu     sync.Mutex
	invokeID byte

	runMu      sync.Mutex
	running    bool
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	generation uint64
	emit       api.SampleHandler

	healthMu     sync.RWMutex
	errorCount   atomic.Uint64
	lastError    string
	lastErrorAt  time.Time
	lastSampleAt time.Time
}

// NewConnector creates a validated BACnet/IP connector.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "BACNET_IP" {
		return nil, fmt.Errorf("expected connectorType BACNET_IP, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}

	port := 47808
	if valid.Endpoint.Port != nil && *valid.Endpoint.Port > 0 {
		port = *valid.Endpoint.Port
	}
	timeout := 3 * time.Second
	if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
		timeout = time.Duration(*valid.Endpoint.TimeoutMs) * time.Millisecond
	}

	c := &Connector{
		cfg:          valid,
		onError:      onError,
		logger:       logger,
		targetAddr:   net.JoinHostPort(*valid.Endpoint.Host, strconv.Itoa(port)),
		timeout:      timeout,
		pollInterval: time.Duration(valid.PollIntervalMs) * time.Millisecond,
		writeMap:     make(map[string]parsedMapping),
	}

	c.mappings = make([]parsedMapping, 0, len(valid.Mappings))
	for i, m := range valid.Mappings {
		if m.ObjectType == nil || m.ObjectInstance == nil {
			return nil, fmt.Errorf("mappings[%d]: objectType and objectInstance are required", i)
		}
		ot, err := ObjectTypeCode(*m.ObjectType)
		if err != nil {
			return nil, fmt.Errorf("mappings[%d]: %w", i, err)
		}
		propName := "PRESENT_VALUE"
		if m.PropertyID != nil && *m.PropertyID != "" {
			propName = *m.PropertyID
		}
		pid, err := PropertyIDCode(propName)
		if err != nil {
			return nil, fmt.Errorf("mappings[%d]: %w", i, err)
		}
		prio := 8
		if m.WritePriority != nil && *m.WritePriority >= 1 && *m.WritePriority <= 16 {
			prio = *m.WritePriority
		}
		pm := parsedMapping{
			cfg:            m,
			objType:        ot,
			objectInstance: uint32(*m.ObjectInstance),
			propID:         pid,
			writePriority:  prio,
		}
		c.mappings = append(c.mappings, pm)
		if m.Writable {
			c.writeMap[m.SubDeviceKey+"\x00"+m.PropertyKey] = pm
		}
	}

	return c, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// Start begins periodic BACnet/IP ReadProperty polling.
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	if c.running {
		c.runMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.running = true
	c.cancel = cancel
	c.generation = generation
	c.emit = emit
	c.wg.Add(1)
	c.runMu.Unlock()

	go c.pollLoop(runCtx, generation, emit)
	return nil
}

// Stop cancels polling and waits for the loop to exit cleanly.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	if !c.running {
		c.runMu.Unlock()
		return nil
	}
	c.running = false
	cancel := c.cancel
	c.cancel = nil
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

// Health returns thread-safe health status for this BACnet/IP connector.
func (c *Connector) Health() api.ConnectorHealth {
	c.runMu.Lock()
	running := c.running
	c.runMu.Unlock()

	c.healthMu.RLock()
	lastErr := c.lastError
	lastErrAt := c.lastErrorAt
	lastSampleAt := c.lastSampleAt
	c.healthMu.RUnlock()

	return api.ConnectorHealth{
		ID:           c.cfg.ConnectorID,
		Name:         c.cfg.Name,
		Type:         c.cfg.ConnectorType,
		Running:      running,
		ErrorCount:   c.errorCount.Load(),
		LastError:    lastErr,
		LastErrorAt:  lastErrAt,
		LastSampleAt: lastSampleAt,
	}
}

// Write issues a confirmed BACnet/IP WriteProperty request with configured priority (1..16).
func (c *Connector) Write(ctx context.Context, cmd api.WriteCommand) error {
	pm, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok {
		return fmt.Errorf("BACNET_IP mapping for %s.%s is not writable", cmd.SubDeviceKey, cmd.PropertyKey)
	}

	c.ioMu.Lock()
	c.invokeID++
	inv := c.invokeID
	c.ioMu.Unlock()

	req, err := EncodeWritePropertyRequest(inv, pm.objType, pm.objectInstance, pm.propID, cmd.Value, pm.writePriority)
	if err != nil {
		c.recordErr("BACNET_ENCODE_ERROR", err)
		return err
	}
	resp, err := c.exchangeUDP(ctx, req)
	if err != nil {
		c.recordErr("BACNET_WRITE_ERROR", err)
		return err
	}
	if err := DecodeSimpleAck(resp, inv, SvcWriteProperty); err != nil {
		c.recordErr("BACNET_WRITE_REJECTED", err)
		return err
	}
	return nil
}

func (c *Connector) pollLoop(ctx context.Context, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	c.pollOnce(ctx, generation, emit)

	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pollOnce(ctx, generation, emit)
		}
	}
}

func (c *Connector) pollOnce(ctx context.Context, generation uint64, emit api.SampleHandler) {
	now := time.Now().UTC()
	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for _, pm := range c.mappings {
		if ctx.Err() != nil {
			return
		}
		c.ioMu.Lock()
		c.invokeID++
		inv := c.invokeID
		c.ioMu.Unlock()

		req := EncodeReadPropertyRequest(inv, pm.objType, pm.objectInstance, pm.propID)
		resp, err := c.exchangeUDP(ctx, req)
		if err != nil {
			c.recordErr("BACNET_READ_ERROR", err)
			continue
		}
		val, err := DecodeReadPropertyAck(resp, inv)
		if err != nil {
			c.recordErr("BACNET_DECODE_ERROR", err)
			continue
		}
		// Normalize binary object enum (0/1) cleanly for converter pipeline.
		if (pm.objType == ObjBinaryInput || pm.objType == ObjBinaryOutput || pm.objType == ObjBinaryValue) && pm.propID == PropPresentValue {
			if n, ok := val.(int64); ok {
				val = n != 0
			}
		}
		outJSON, err := converter.Pipeline(val, pm.cfg.Converters)
		if err != nil {
			c.recordErr("BACNET_CONVERTER_ERROR", err)
			continue
		}
		mv := "1.0.0"
		if pm.cfg.ModelVersion != nil && *pm.cfg.ModelVersion != "" {
			mv = *pm.cfg.ModelVersion
		}
		gk := groupKey{subDeviceKey: pm.cfg.SubDeviceKey, modelVersion: mv}
		if grouped[gk] == nil {
			grouped[gk] = make(map[string]json.RawMessage)
		}
		grouped[gk][pm.cfg.PropertyKey] = outJSON
	}

	for gk, props := range grouped {
		if len(props) == 0 {
			continue
		}
		c.healthMu.Lock()
		c.lastSampleAt = now
		c.healthMu.Unlock()
		if emit != nil {
			emit(ctx, api.PointSample{
				ConnectorID:   c.cfg.ConnectorID,
				ConnectorType: c.cfg.ConnectorType,
				SubDeviceKey:  gk.subDeviceKey,
				ModelVersion:  gk.modelVersion,
				Properties:    props,
				ObservedAt:    now,
				Generation:    generation,
			})
		}
	}
}

func (c *Connector) exchangeUDP(ctx context.Context, req []byte) ([]byte, error) {
	dialer := net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "udp", c.targetAddr)
	if err != nil {
		return nil, fmt.Errorf("bacnet dial %s: %w", c.targetAddr, err)
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()

	dl := time.Now().Add(c.timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	if err := conn.SetDeadline(dl); err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("bacnet write: %w", err)
	}
	buf := make([]byte, MaxBACnetPacketLen)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("bacnet read: %w", err)
	}
	return buf[:n], nil
}

func (c *Connector) recordErr(code string, err error) {
	c.errorCount.Add(1)
	c.healthMu.Lock()
	c.lastError = err.Error()
	c.lastErrorAt = time.Now().UTC()
	c.healthMu.Unlock()
	if c.onError != nil {
		c.onError(code)
	}
	c.logger.Warn("bacnet connector error", "connectorId", c.cfg.ConnectorID, "code", code, "error", err)
}

// DiscoveredDevice holds one BACnet device responding to Who-Is with I-Am.
type DiscoveredDevice struct {
	RemoteAddr string
	Info       IAmInfo
}

// WhoIs sends a controlled BACnet Who-Is probe to a single explicit target (unicast or explicit subnet broadcast)
// and collects bounded I-Am responses within timeout (max 64 responses).
func WhoIs(ctx context.Context, targetAddr string, timeout time.Duration) ([]DiscoveredDevice, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	udpAddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve bacnet target %q: %w", targetAddr, err)
	}
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, fmt.Errorf("open bacnet discovery socket: %w", err)
	}
	defer pc.Close()

	stopCancel := context.AfterFunc(ctx, func() { _ = pc.SetDeadline(time.Now()) })
	defer stopCancel()

	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	if err := pc.SetDeadline(dl); err != nil {
		return nil, err
	}

	isBroadcast := udpAddr.IP != nil && len(udpAddr.IP.To4()) == 4 && udpAddr.IP.To4()[3] == 255
	req := EncodeWhoIsRequest(isBroadcast)
	if _, err := pc.WriteTo(req, udpAddr); err != nil {
		return nil, fmt.Errorf("send Who-Is to %s: %w", targetAddr, err)
	}

	var out []DiscoveredDevice
	seen := make(map[string]struct{})
	buf := make([]byte, MaxBACnetPacketLen)
	for len(out) < 64 {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			if ctx.Err() != nil {
				break
			}
			return out, err
		}
		info, decErr := DecodeIAmResponse(buf[:n])
		if decErr != nil {
			continue
		}
		key := fmt.Sprintf("%d@%s", info.DeviceInstance, addr.String())
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, DiscoveredDevice{
			RemoteAddr: addr.String(),
			Info:       info,
		})
	}
	return out, nil
}

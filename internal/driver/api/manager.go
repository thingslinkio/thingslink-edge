package api

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type managedBus struct {
	id       string
	kind     string
	endpoint string
	client   ModbusClient

	mu            sync.RWMutex
	healthy       bool
	errorCount    uint64
	lastError     string
	lastErrorAt   time.Time
	lastSuccessAt time.Time
}

func (b *managedBus) recordSuccess(now time.Time) {
	b.mu.Lock()
	b.healthy = true
	b.lastSuccessAt = now
	b.mu.Unlock()
}

func (b *managedBus) recordError(now time.Time, err error) {
	b.mu.Lock()
	b.healthy = false
	b.errorCount++
	b.lastError = err.Error()
	b.lastErrorAt = now
	b.mu.Unlock()
}

func (b *managedBus) snapshot() BusHealth {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return BusHealth{
		ID:            b.id,
		Kind:          b.kind,
		Endpoint:      b.endpoint,
		Healthy:       b.healthy,
		ErrorCount:    b.errorCount,
		LastError:     b.lastError,
		LastErrorAt:   b.lastErrorAt,
		LastSuccessAt: b.lastSuccessAt,
	}
}

// DriverManager routes southbound Modbus requests across configured RTU buses and TCP endpoints,
// tracks per-bus health, and exposes thread-safe cumulative BusErrorCount() for heartbeats and Prometheus.
type DriverManager struct {
	mu           sync.RWMutex
	buses        map[string]*managedBus
	order        []string
	subDeviceBus map[string]string
	defaultBusID string
	observers    []func(busID, errCode string)
	closed       bool

	totalBusErrors atomic.Uint64
}

// NewDriverManager constructs an empty DriverManager with optional bus error observers.
func NewDriverManager(observers ...func(busID, errCode string)) *DriverManager {
	var obs []func(busID, errCode string)
	for _, fn := range observers {
		if fn != nil {
			obs = append(obs, fn)
		}
	}
	return &DriverManager{
		buses:        make(map[string]*managedBus),
		subDeviceBus: make(map[string]string),
		observers:    obs,
	}
}

// AddBusErrorObserver attaches an additional callback invoked whenever a southbound bus error occurs.
func (m *DriverManager) AddBusErrorObserver(fn func(busID, errCode string)) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.observers = append(m.observers, fn)
	m.mu.Unlock()
}

// Register registers a southbound Modbus RTU bus or Modbus TCP endpoint under a unique ID.
func (m *DriverManager) Register(id, kind, endpoint string, client ModbusClient) error {
	if id == "" {
		return fmt.Errorf("driver bus id is required")
	}
	if client == nil {
		return fmt.Errorf("driver client for %q is nil", id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("driver manager is closed")
	}
	if _, exists := m.buses[id]; exists {
		return fmt.Errorf("duplicate driver bus id %q", id)
	}
	m.buses[id] = &managedBus{
		id:       id,
		kind:     kind,
		endpoint: endpoint,
		client:   client,
		healthy:  true,
	}
	m.order = append(m.order, id)
	if m.defaultBusID == "" {
		m.defaultBusID = id
	}
	return nil
}

// BindSubDevice pins a subDeviceKey to a specific registered bus/endpoint ID.
func (m *DriverManager) BindSubDevice(subDeviceKey, busID string) error {
	if subDeviceKey == "" || busID == "" {
		return fmt.Errorf("subDeviceKey and busID are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.buses[busID]; !ok {
		return &ModbusError{
			Code:    ErrCodeBusNotFound,
			BusID:   busID,
			Message: fmt.Sprintf("cannot bind sub-device %q to unknown bus %q", subDeviceKey, busID),
		}
	}
	m.subDeviceBus[subDeviceKey] = busID
	return nil
}

// SetDefaultBus sets the default fallback bus/endpoint ID used when a request omits BusID
// and no sub-device binding exists.
func (m *DriverManager) SetDefaultBus(busID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.buses[busID]; !ok {
		return &ModbusError{
			Code:    ErrCodeBusNotFound,
			BusID:   busID,
			Message: fmt.Sprintf("unknown default bus %q", busID),
		}
	}
	m.defaultBusID = busID
	return nil
}

// HasClients returns true if at least one southbound bus or endpoint is registered.
func (m *DriverManager) HasClients() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.buses) > 0
}

// BusErrorCount returns the cumulative thread-safe southbound bus error count.
func (m *DriverManager) BusErrorCount() uint64 {
	return m.totalBusErrors.Load()
}

// Read routes a read request to the target bus/endpoint and records health and bus error metrics.
func (m *DriverManager) Read(ctx context.Context, req ReadRequest) (ReadResult, error) {
	bus, err := m.resolveBus(req.BusID, req.TargetSubDeviceKey)
	if err != nil {
		m.recordManagerError(req.BusID, err)
		return ReadResult{}, err
	}
	req.BusID = bus.id
	start := time.Now()
	res, err := bus.client.Read(ctx, req)
	if err != nil {
		if !isCleanCancel(ctx, err) {
			bus.recordError(time.Now().UTC(), err)
			m.recordManagerError(bus.id, err)
		}
		return ReadResult{}, err
	}
	res.BusID = bus.id
	if res.Latency == 0 {
		res.Latency = time.Since(start)
	}
	bus.recordSuccess(time.Now().UTC())
	return res, nil
}

// Write routes a write request to the target bus/endpoint and records health and bus error metrics.
func (m *DriverManager) Write(ctx context.Context, req WriteRequest) error {
	bus, err := m.resolveBus(req.BusID, req.TargetSubDeviceKey)
	if err != nil {
		m.recordManagerError(req.BusID, err)
		return err
	}
	req.BusID = bus.id
	if err := bus.client.Write(ctx, req); err != nil {
		if !isCleanCancel(ctx, err) {
			bus.recordError(time.Now().UTC(), err)
			m.recordManagerError(bus.id, err)
		}
		return err
	}
	bus.recordSuccess(time.Now().UTC())
	return nil
}

// Health returns a deterministic snapshot of all registered buses in registration order.
func (m *DriverManager) Health() []BusHealth {
	m.mu.RLock()
	ordered := make([]*managedBus, 0, len(m.order))
	for _, id := range m.order {
		if b, ok := m.buses[id]; ok {
			ordered = append(ordered, b)
		}
	}
	m.mu.RUnlock()

	out := make([]BusHealth, len(ordered))
	for i, b := range ordered {
		out[i] = b.snapshot()
	}
	return out
}

// Close closes every registered southbound client idempotently.
func (m *DriverManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	clients := make([]ModbusClient, 0, len(m.order))
	for _, id := range m.order {
		if b, ok := m.buses[id]; ok {
			clients = append(clients, b.client)
		}
	}
	m.mu.Unlock()

	var errs []error
	for _, c := range clients {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *DriverManager) resolveBus(explicitBusID, subDeviceKey string) (*managedBus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.buses) == 0 {
		return nil, &ModbusError{
			Code:    ErrCodeDriverNotConfigured,
			BusID:   explicitBusID,
			Message: "no southbound modbus bus or endpoint registered",
		}
	}
	if explicitBusID != "" {
		b, ok := m.buses[explicitBusID]
		if !ok {
			return nil, &ModbusError{
				Code:    ErrCodeBusNotFound,
				BusID:   explicitBusID,
				Message: fmt.Sprintf("bus %q not found", explicitBusID),
			}
		}
		return b, nil
	}
	if subDeviceKey != "" {
		if boundID, ok := m.subDeviceBus[subDeviceKey]; ok {
			if b, exists := m.buses[boundID]; exists {
				return b, nil
			}
		}
	}
	if b, ok := m.buses[m.defaultBusID]; ok {
		return b, nil
	}
	return m.buses[m.order[0]], nil
}

func (m *DriverManager) recordManagerError(busID string, err error) {
	m.totalBusErrors.Add(1)
	code := ErrorCode(err)
	m.mu.RLock()
	obs := append([]func(string, string){}, m.observers...)
	m.mu.RUnlock()
	for _, fn := range obs {
		fn(busID, code)
	}
}

func isCleanCancel(ctx context.Context, err error) bool {
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) && errors.Is(err, context.Canceled) {
		return true
	}
	return false
}

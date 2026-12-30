package alarms

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

const (
	defaultMinPublishInterval = 10 * time.Second
	defaultPollInterval       = 1 * time.Second
)

var (
	detailKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	secretKeys  = map[string]struct{}{
		"password": {}, "passwd": {}, "pwd": {}, "pw": {}, "secret": {},
		"token": {}, "accesstoken": {}, "access_token": {}, "apikey": {},
		"api_key": {}, "authorization": {}, "privatekey": {}, "private_key": {},
		"clientsecret": {}, "client_secret": {}, "bearer": {}, "hmacsecret": {}, "hmac_secret": {},
	}
)

// Options configures the stateful edge local alarm manager & up/edge/alarms batch publisher.
type Options struct {
	OnlineFn            func() bool
	NowFn               func() time.Time
	MinPublishInterval  time.Duration // Defaults to 10s matching cloud EdgeLocalAlarmService rate limit.
	PollInterval        time.Duration
	OnActiveCountChange func(active int)
	Logger              *slog.Logger
}

type activeAlarm struct {
	row sqlite.LocalAlarmRow
}

// Manager maintains stateful edge local alarm instances (ACTIVE -> CLEARED) persisted in
// SQLite edge_local_alarms and flushes batched up/edge/alarms payloads over the P0 control
// channel at <= 1 batch per 10s once online (ADR 0830).
type Manager struct {
	store              *sqlite.Store
	clock              *envelope.ClockGuard
	onlineFn           func() bool
	nowFn              func() time.Time
	minPublishInterval time.Duration
	pollInterval       time.Duration
	onActiveChange     func(active int)
	logger             *slog.Logger

	mu            sync.Mutex
	active        map[string]*activeAlarm // compositeKey(ruleID, subDeviceKey, alarmCode) -> activeAlarm
	episodeSeq    map[string]int          // compositeKey -> highest episode sequence used
	lastPublishAt time.Time

	runMu     sync.Mutex
	running   bool
	runCancel context.CancelFunc
	wg        sync.WaitGroup
}

// New constructs a stateful edge local alarm Manager.
func New(store *sqlite.Store, clock *envelope.ClockGuard, opts Options) *Manager {
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	minPub := opts.MinPublishInterval
	if minPub <= 0 {
		minPub = defaultMinPublishInterval
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		store:              store,
		clock:              clock,
		onlineFn:           opts.OnlineFn,
		nowFn:              nowFn,
		minPublishInterval: minPub,
		pollInterval:       poll,
		onActiveChange:     opts.OnActiveCountChange,
		logger:             logger,
		active:             make(map[string]*activeAlarm),
		episodeSeq:         make(map[string]int),
	}
}

// LoadFromStore hydrates all ACTIVE alarms from SQLite edge_local_alarms on cold start.
func (m *Manager) LoadFromStore(ctx context.Context) error {
	if m == nil || m.store == nil {
		return nil
	}
	rows, err := m.store.ListActiveLocalAlarms(ctx)
	if err != nil {
		return fmt.Errorf("hydrate active local alarms: %w", err)
	}
	m.mu.Lock()
	m.active = make(map[string]*activeAlarm, len(rows))
	for _, r := range rows {
		cp := r
		key := compositeKey(r.EdgeRuleID, r.SubDeviceKey, r.AlarmCode)
		m.active[key] = &activeAlarm{row: cp}
		if seq := parseEpisodeSeq(r.EdgeAlarmID); seq > m.episodeSeq[key] {
			m.episodeSeq[key] = seq
		}
	}
	activeCount := len(m.active)
	m.mu.Unlock()

	if m.onActiveChange != nil {
		m.onActiveChange(activeCount)
	}
	return nil
}

// ActiveCount returns the current number of ACTIVE local alarms.
func (m *Manager) ActiveCount() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}

// Start launches the background periodic batch publisher for up/edge/alarms.
func (m *Manager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	m.runMu.Lock()
	defer m.runMu.Unlock()
	if m.running {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.runCancel = cancel
	m.running = true
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(m.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = m.FlushOnce(runCtx)
			}
		}
	}()
}

// Stop terminates the background publisher loop cleanly.
func (m *Manager) Stop(ctx context.Context) {
	if m == nil {
		return
	}
	m.runMu.Lock()
	cancel := m.runCancel
	m.runCancel = nil
	m.running = false
	m.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Raise transitions (ruleID, subDeviceKey, alarmCode) into ACTIVE state (idempotently).
// While already ACTIVE, repeated hits keep the same deterministic edgeAlarmId and do NOT flood.
func (m *Manager) Raise(
	ctx context.Context,
	ruleID string,
	subDeviceKey string,
	alarmCode string,
	severity string,
	message string,
	detail map[string]any,
	now time.Time,
) (string, bool, error) {
	if m == nil || subDeviceKey == "" || alarmCode == "" {
		return "", false, nil
	}
	if now.IsZero() {
		now = m.currentTimeUTC()
	}
	nowMs := now.UnixMilli()
	key := compositeKey(ruleID, subDeviceKey, alarmCode)

	m.mu.Lock()
	if existing, ok := m.active[key]; ok {
		// Sustained hit on an already ACTIVE alarm: retain same edgeAlarmId, zero flood.
		id := existing.row.EdgeAlarmID
		m.mu.Unlock()
		return id, false, nil
	}

	seq := m.episodeSeq[key] + 1
	m.episodeSeq[key] = seq
	edgeAlarmID := deterministicAlarmID(ruleID, subDeviceKey, alarmCode, seq)

	row := sqlite.LocalAlarmRow{
		EdgeAlarmID:    edgeAlarmID,
		SubDeviceKey:   subDeviceKey,
		AlarmCode:      sanitizeAlarmID(alarmCode),
		Severity:       normalizeSeverity(severity),
		ConditionState: "ACTIVE",
		EdgeRuleID:     strings.TrimSpace(ruleID),
		Message:        sanitizeMessage(message, alarmCode),
		DetailJSON:     encodeSanitizedDetail(detail),
		TriggeredAtMs:  nowMs,
		ClearedAtMs:    nil,
		SyncState:      sqlite.AlarmSyncPending,
		UpdatedAtMs:    nowMs,
	}
	m.active[key] = &activeAlarm{row: row}
	activeCount := len(m.active)
	m.mu.Unlock()

	if m.store != nil {
		if err := m.store.UpsertLocalAlarm(ctx, row); err != nil {
			return edgeAlarmID, true, fmt.Errorf("persist active local alarm: %w", err)
		}
	}
	if m.onActiveChange != nil {
		m.onActiveChange(activeCount)
	}
	return edgeAlarmID, true, nil
}

// Clear transitions an ACTIVE alarm for (ruleID, subDeviceKey, alarmCode) to CLEARED with clearedAt.
// If no ACTIVE alarm exists for that key, Clear is a no-op returning ("", false, nil).
func (m *Manager) Clear(
	ctx context.Context,
	ruleID string,
	subDeviceKey string,
	alarmCode string,
	now time.Time,
) (string, bool, error) {
	if m == nil || subDeviceKey == "" || alarmCode == "" {
		return "", false, nil
	}
	if now.IsZero() {
		now = m.currentTimeUTC()
	}
	key := compositeKey(ruleID, subDeviceKey, alarmCode)

	m.mu.Lock()
	existing, ok := m.active[key]
	if !ok {
		m.mu.Unlock()
		return "", false, nil
	}
	row := existing.row
	delete(m.active, key)
	activeCount := len(m.active)
	m.mu.Unlock()

	clearedMs := now.UnixMilli()
	if clearedMs < row.TriggeredAtMs {
		clearedMs = row.TriggeredAtMs
	}
	row.ConditionState = "CLEARED"
	row.ClearedAtMs = &clearedMs
	row.SyncState = sqlite.AlarmSyncPending
	row.UpdatedAtMs = clearedMs

	if m.store != nil {
		if err := m.store.UpsertLocalAlarm(ctx, row); err != nil {
			return row.EdgeAlarmID, true, fmt.Errorf("persist cleared local alarm: %w", err)
		}
	}
	if m.onActiveChange != nil {
		m.onActiveChange(activeCount)
	}
	return row.EdgeAlarmID, true, nil
}

// FlushOnce publishes up to 32 PENDING local alarms as one validated up/edge/alarms batch
// into the P0 control queue, respecting the >= 10s publish rate limit and online state.
func (m *Manager) FlushOnce(ctx context.Context) (int, error) {
	if m == nil || m.store == nil {
		return 0, nil
	}
	if m.onlineFn != nil && !m.onlineFn() {
		return 0, nil
	}

	now := m.currentTimeUTC()
	m.mu.Lock()
	if !m.lastPublishAt.IsZero() && now.Sub(m.lastPublishAt) < m.minPublishInterval {
		m.mu.Unlock()
		return 0, nil
	}
	m.mu.Unlock()

	rows, err := m.store.ListUnsyncedLocalAlarms(ctx, envelope.MaxLocalAlarmItemsPerBatch)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}

	msgID, err := envelope.NewUUIDv7At(now)
	if err != nil {
		return 0, fmt.Errorf("generate uuidv7 for local alarm batch: %w", err)
	}

	items := make([]envelope.LocalAlarmItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, rowToWireItem(r))
	}

	// Adaptively trim batch count if serialized bytes exceed 64 KiB cap.
	var encoded []byte
	count := len(items)
	for count > 0 {
		batch := envelope.LocalAlarmBatchPayload{
			MessageID:  msgID,
			ReportedAt: envelope.FormatRFC3339UTC(now),
			Items:      items[:count],
		}
		raw, encErr := batch.Encode()
		if encErr == nil {
			encoded = raw
			break
		}
		if count == 1 {
			return 0, fmt.Errorf("encode single local alarm item failed: %w", encErr)
		}
		count /= 2
	}

	if _, err := m.store.EnqueueControl(ctx, sqlite.ControlMessage{
		MessageID:    msgID,
		TopicSuffix:  envelope.TopicUpEdgeAlarms,
		PayloadBytes: encoded,
		CreatedAtMs:  now.UnixMilli(),
	}); err != nil {
		return 0, fmt.Errorf("enqueue up/edge/alarms to P0 control queue: %w", err)
	}

	synced := make(map[string]int64, count)
	for i := 0; i < count; i++ {
		synced[rows[i].EdgeAlarmID] = rows[i].UpdatedAtMs
	}
	if err := m.store.MarkLocalAlarmsSynced(ctx, synced); err != nil {
		return 0, fmt.Errorf("mark local alarms synced: %w", err)
	}

	m.mu.Lock()
	m.lastPublishAt = now
	m.mu.Unlock()
	return count, nil
}

func (m *Manager) currentTimeUTC() time.Time {
	if m.clock != nil {
		return m.clock.NowUTC()
	}
	return m.nowFn().UTC()
}

func rowToWireItem(r sqlite.LocalAlarmRow) envelope.LocalAlarmItem {
	it := envelope.LocalAlarmItem{
		EdgeAlarmID:    r.EdgeAlarmID,
		SubDeviceKey:   r.SubDeviceKey,
		AlarmCode:      r.AlarmCode,
		Severity:       normalizeSeverity(r.Severity),
		ConditionState: r.ConditionState,
		Message:        sanitizeMessage(r.Message, r.AlarmCode),
		TriggeredAt:    envelope.FormatRFC3339UTC(time.UnixMilli(r.TriggeredAtMs).UTC()),
	}
	if strings.TrimSpace(r.EdgeRuleID) != "" {
		id := strings.TrimSpace(r.EdgeRuleID)
		it.EdgeRuleID = &id
	}
	if r.ConditionState == "CLEARED" && r.ClearedAtMs != nil {
		c := envelope.FormatRFC3339UTC(time.UnixMilli(*r.ClearedAtMs).UTC())
		it.ClearedAt = &c
	}
	if strings.TrimSpace(r.DetailJSON) != "" && strings.TrimSpace(r.DetailJSON) != "{}" {
		var d map[string]any
		if json.Unmarshal([]byte(r.DetailJSON), &d) == nil && len(d) > 0 {
			it.Detail = sanitizeDetailMap(d)
		}
	}
	return it
}

func compositeKey(ruleID, subDeviceKey, alarmCode string) string {
	return strings.TrimSpace(ruleID) + "\x00" + strings.TrimSpace(subDeviceKey) + "\x00" + strings.TrimSpace(alarmCode)
}

func deterministicAlarmID(ruleID, subDeviceKey, alarmCode string, seq int) string {
	sum := sha256.Sum256([]byte(ruleID + "|" + subDeviceKey + "|" + alarmCode))
	prefix := hex.EncodeToString(sum[:8])
	if seq <= 1 {
		return "ea-" + prefix
	}
	return fmt.Sprintf("ea-%s-%d", prefix, seq)
}

func parseEpisodeSeq(edgeAlarmID string) int {
	// Format: "ea-<16hex>" (seq 1) or "ea-<16hex>-<seq>"
	parts := strings.Split(edgeAlarmID, "-")
	if len(parts) == 2 {
		return 1
	}
	if len(parts) == 3 {
		if n, err := strconv.Atoi(parts[2]); err == nil && n >= 1 {
			return n
		}
	}
	return 1
}

func normalizeSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return "CRITICAL"
	case "MAJOR", "ERROR":
		return "MAJOR"
	case "MINOR":
		return "MINOR"
	case "WARNING", "WARN":
		return "WARNING"
	case "INFO":
		return "INFO"
	default:
		return "WARNING"
	}
}

func sanitizeAlarmID(code string) string {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return "LOCAL_ALARM"
	}
	var b strings.Builder
	for _, r := range trimmed {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == ':' || r == '@' || r == '/' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := b.String()
	if out == "" {
		return "LOCAL_ALARM"
	}
	return out
}

func sanitizeMessage(msg, fallbackCode string) string {
	var b strings.Builder
	count := 0
	for _, r := range msg {
		if unicode.IsControl(r) {
			r = ' '
		}
		if count >= 512 {
			break
		}
		b.WriteRune(r)
		count++
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "local alarm " + sanitizeAlarmID(fallbackCode)
	}
	return out
}

func sanitizeDetailMap(raw map[string]any) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]any)
	for k, v := range raw {
		if len(out) >= envelope.MaxLocalAlarmDetailEntries {
			break
		}
		if !detailKeyRe.MatchString(k) {
			continue
		}
		if _, bad := secretKeys[strings.ToLower(k)]; bad {
			continue
		}
		switch val := v.(type) {
		case nil, bool:
			out[k] = val
		case string:
			out[k] = sanitizeScalarString(val, 256)
		case float64:
			if !math.IsNaN(val) && !math.IsInf(val, 0) {
				out[k] = val
			}
		case float32:
			if !math.IsNaN(float64(val)) && !math.IsInf(float64(val), 0) {
				out[k] = float64(val)
			}
		case int, int64, int32, uint, uint64, uint32, json.Number:
			out[k] = val
		default:
			if b, err := json.Marshal(val); err == nil {
				out[k] = sanitizeScalarString(string(b), 256)
			}
		}
	}
	// Ensure <= 4 KiB JSON budget.
	if b, err := json.Marshal(out); err != nil || len(b) > envelope.MaxLocalAlarmDetailBytes {
		return map[string]any{"truncated": true}
	}
	return out
}

func encodeSanitizedDetail(raw map[string]any) string {
	clean := sanitizeDetailMap(raw)
	if len(clean) == 0 {
		return "{}"
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func sanitizeScalarString(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > maxRunes {
		return string([]rune(out)[:maxRunes])
	}
	return out
}

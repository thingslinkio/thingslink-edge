package pacer

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/cloud/https"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

// Publisher abstracts the MQTT uplink channel for testability and decoupling.
type Publisher interface {
	IsReady() bool
	Publish(ctx context.Context, topicSuffix string, payload []byte) error
}

// HTTPBackfillSender abstracts POST /device-access/v1/edge/backfill/batch (Content-Encoding: gzip).
type HTTPBackfillSender interface {
	SendBackfillBatchGzip(
		ctx context.Context,
		req envelope.HTTPBackfillBatchRequest,
		maxRawBytes int,
		maxCompressedBytes int,
	) (envelope.HTTPBackfillBatchResponse, error)
}

// HTTPBackfillConfig configures client-side adaptive batching for HTTPS gzip backfill.
type HTTPBackfillConfig struct {
	Enabled            bool
	MaxItemsPerBatch   int
	MaxRawBytes        int
	MaxCompressedBytes int
}

// Hooks receives observability callbacks for Prometheus counters and gauges.
type Hooks struct {
	OnReceiptDisposition func(disposition string)
	OnReceiptQuerySent   func()
	OnQuotaBackoff       func(reason string, duration time.Duration)
	OnHTTPBackfillBatch  func(result string) // "ok" | "fallback_mqtt" | "error"
}

// Config configures dual-priority scheduling, P1 token-bucket rate limiting, and receipt timeouts.
type Config struct {
	MaxBatchesPerSec    int
	MaxItemsPerBatch    int
	MaxBatchBytes       int
	QuotaBackoffInitial time.Duration
	QuotaBackoffMax     time.Duration
	ReceiptTimeout      time.Duration
	PollInterval        time.Duration
	NowFn               func() time.Time
}

type inFlightRecord struct {
	messageID    string
	modelVersion string
	kind         string
	deliveryMode string
	sentAt       time.Time
	queried      bool
	queriedAt    time.Time
}

// Pacer implements dual-priority P0 (control + REALTIME) / P1 (BACKFILL) uplink scheduling
// with token-bucket rate limiting, strict PERSISTED receipt dequeue, receipt-query timeout,
// retryable quota backoff freeze, and permanent DLQ routing.
type Pacer struct {
	store  *sqlite.Store
	pub    Publisher
	cfg    Config
	hooks  Hooks
	logger *slog.Logger
	nowFn  func() time.Time

	mu                      sync.Mutex
	tokens                  float64
	lastRefill              time.Time
	inFlight                map[string]*inFlightRecord
	backfillFrozenUntil     time.Time
	quotaBackoffAttempt     int
	lastBackpressureCode    string
	httpSender              HTTPBackfillSender
	httpCfg                 HTTPBackfillConfig
	httpBackfillUnsupported bool
	cloudSupportsHTTP       bool
}

// SetHTTPBackfill attaches the optional HTTPS gzip bulk backfill sender (ADR 0830).
// When enabled and supported by cloud (edgeProtocolVersion >= 3), P1 BACKFILL prefers
// POST /device-access/v1/edge/backfill/batch and automatically falls back to MQTT
// up/batch/backfill if cloud returns HTTP 404.
func (p *Pacer) SetHTTPBackfill(sender HTTPBackfillSender, cfg HTTPBackfillConfig) {
	if cfg.MaxItemsPerBatch <= 0 || cfg.MaxItemsPerBatch > envelope.HTTPBackfillMaxItems {
		cfg.MaxItemsPerBatch = envelope.HTTPBackfillMaxItems
	}
	if cfg.MaxRawBytes <= 0 || cfg.MaxRawBytes > envelope.HTTPBackfillSafeRawBytes {
		cfg.MaxRawBytes = envelope.HTTPBackfillSafeRawBytes
	}
	if cfg.MaxCompressedBytes <= 0 || cfg.MaxCompressedBytes > envelope.HTTPBackfillSafeCompressedBytes {
		cfg.MaxCompressedBytes = envelope.HTTPBackfillSafeCompressedBytes
	}
	p.mu.Lock()
	p.httpSender = sender
	p.httpCfg = cfg
	p.httpBackfillUnsupported = false
	p.cloudSupportsHTTP = true
	p.mu.Unlock()
}

// SetCloudSupportsHTTPBackfill updates whether the connected cloud sync-manifest announced
// edgeProtocolVersion >= 3 (supporting POST /device-access/v1/edge/backfill/batch).
func (p *Pacer) SetCloudSupportsHTTPBackfill(supported bool) {
	p.mu.Lock()
	p.cloudSupportsHTTP = supported
	if supported {
		p.httpBackfillUnsupported = false
	}
	p.mu.Unlock()
}

// New constructs a Pacer bound to store and pub.
func New(store *sqlite.Store, pub Publisher, cfg Config, hooks Hooks, logger *slog.Logger) *Pacer {
	if cfg.MaxBatchesPerSec <= 0 {
		cfg.MaxBatchesPerSec = 10
	}
	if cfg.MaxItemsPerBatch <= 0 || cfg.MaxItemsPerBatch > envelope.MaxBatchItems {
		cfg.MaxItemsPerBatch = envelope.MaxBatchItems
	}
	if cfg.MaxBatchBytes <= 0 || cfg.MaxBatchBytes > envelope.MaxBatchBytes {
		cfg.MaxBatchBytes = envelope.MaxBatchBytes
	}
	if cfg.QuotaBackoffInitial <= 0 {
		cfg.QuotaBackoffInitial = 30 * time.Second
	}
	if cfg.QuotaBackoffMax < cfg.QuotaBackoffInitial {
		cfg.QuotaBackoffMax = cfg.QuotaBackoffInitial
	}
	if cfg.ReceiptTimeout <= 0 {
		cfg.ReceiptTimeout = 15 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 50 * time.Millisecond
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := nowFn()
	return &Pacer{
		store:      store,
		pub:        pub,
		cfg:        cfg,
		hooks:      hooks,
		logger:     logger,
		nowFn:      nowFn,
		tokens:     float64(cfg.MaxBatchesPerSec),
		lastRefill: now,
		inFlight:   make(map[string]*inFlightRecord),
	}
}

// Run executes the scheduler loop until ctx is canceled.
func (p *Pacer) Run(ctx context.Context) {
	ticker := time.NewTicker(p.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for {
				didWork, err := p.Step(ctx)
				if err != nil {
					p.logger.Warn("pacer step error", "error", err)
					break
				}
				if !didWork || ctx.Err() != nil {
					break
				}
			}
		}
	}
}

// Step performs one prioritized dispatch cycle:
//  1. Sweep receipt timeouts (publish up/uplink/receipt/query, or requeue after second timeout).
//  2. P0a: drain queue_control_uplink (preempts P1).
//  3. P0b: drain queue_telemetry_uplink REALTIME -> up/batch/report (preempts P1).
//  4. P1: drain queue_telemetry_uplink BACKFILL -> up/batch/backfill under token bucket & backoff freeze.
func (p *Pacer) Step(ctx context.Context) (bool, error) {
	if err := p.sweepReceiptTimeouts(ctx); err != nil {
		return false, err
	}
	if !p.pub.IsReady() {
		return false, nil
	}

	now := p.nowFn().UTC()
	nowMs := now.UnixMilli()

	// P0a: High-priority control & audit uplink queue (Config ACK, command replies, status, rule-executions).
	ctrlMsgs, err := p.store.ClaimReadyControl(ctx, 10, nowMs)
	if err != nil {
		return false, err
	}
	if len(ctrlMsgs) > 0 {
		for _, m := range ctrlMsgs {
			if err := p.pub.Publish(ctx, m.TopicSuffix, m.PayloadBytes); err != nil {
				_ = p.store.RequeueControlRetry(ctx, m.MessageID, now.Add(2*time.Second).UnixMilli())
				return false, err
			}
			// Control uplinks do not receive down/uplink/receipt; QoS 1 PUBACK completes delivery.
			if err := p.store.AckControl(ctx, m.MessageID); err != nil {
				return false, err
			}
		}
		return true, nil
	}

	// P0b: Real-time telemetry always preempts historical backfill.
	rtRows, err := p.store.ClaimReadyTelemetry(ctx, envelope.DeliveryModeRealtime, p.cfg.MaxItemsPerBatch, p.cfg.MaxBatchBytes, nowMs)
	if err != nil {
		return false, err
	}
	if len(rtRows) > 0 {
		if err := p.publishTelemetryBatch(ctx, envelope.TopicUpBatchReport, rtRows, now); err != nil {
			return false, err
		}
		return true, nil
	}

	// P1: Backfill telemetry (strictly subject to backoff freeze and token bucket).
	if p.isBackfillFrozen(now) {
		return false, nil
	}
	if !p.tryTakeBackfillToken(now) {
		return false, nil
	}

	p.mu.Lock()
	httpSender := p.httpSender
	httpCfg := p.httpCfg
	useHTTP := httpSender != nil && httpCfg.Enabled && p.cloudSupportsHTTP && !p.httpBackfillUnsupported
	p.mu.Unlock()

	if useHTTP {
		bfRows, err := p.store.ClaimReadyTelemetry(ctx, envelope.DeliveryModeBackfill, httpCfg.MaxItemsPerBatch, httpCfg.MaxRawBytes, nowMs)
		if err != nil {
			p.refundBackfillToken()
			return false, err
		}
		if len(bfRows) == 0 {
			p.refundBackfillToken()
			return false, nil
		}
		if err := p.sendHTTPBackfillBatch(ctx, httpSender, httpCfg, bfRows, now); err != nil {
			return false, err
		}
		return true, nil
	}

	bfRows, err := p.store.ClaimReadyTelemetry(ctx, envelope.DeliveryModeBackfill, p.cfg.MaxItemsPerBatch, p.cfg.MaxBatchBytes, nowMs)
	if err != nil {
		p.refundBackfillToken()
		return false, err
	}
	if len(bfRows) == 0 {
		p.refundBackfillToken()
		return false, nil
	}
	if err := p.publishTelemetryBatch(ctx, envelope.TopicUpBatchBackfill, bfRows, now); err != nil {
		return false, err
	}
	return true, nil
}

func (p *Pacer) sendHTTPBackfillBatch(
	ctx context.Context,
	sender HTTPBackfillSender,
	cfg HTTPBackfillConfig,
	rows []sqlite.TelemetryMessage,
	now time.Time,
) error {
	batchID, err := envelope.NewUUIDv7At(now)
	if err != nil {
		return err
	}

	// Adaptively trim batch size so raw JSON <= MaxRawBytes (1.8 MiB) AND gzip <= MaxCompressedBytes (480 KiB).
	selectedCount := len(rows)
	var req envelope.HTTPBackfillBatchRequest
	for selectedCount > 0 {
		items := make([]envelope.HTTPBackfillItem, 0, selectedCount)
		for i := 0; i < selectedCount; i++ {
			r := rows[i]
			items = append(items, envelope.HTTPBackfillItem{
				MessageID:    r.MessageID,
				SubDeviceKey: r.SubDeviceKey,
				ModelVersion: r.ModelVersion,
				OccurredAt:   envelope.FormatRFC3339UTC(time.UnixMilli(r.OccurredAtMs).UTC()),
				Properties:   json.RawMessage(r.PayloadBytes),
			})
		}
		req = envelope.HTTPBackfillBatchRequest{BatchID: batchID, Items: items}
		_, _, encErr := https.EncodeBackfillBatchGzip(req, cfg.MaxRawBytes, cfg.MaxCompressedBytes)
		if encErr == nil {
			break
		}
		if selectedCount == 1 {
			// Single item still violates safe bounds -> route to DLQ so queue never stalls.
			_, _ = p.store.MoveTelemetryToDLQ(ctx, rows[0].MessageID, envelope.BackfillBatchPath(), envelope.RejectionSchemaInvalid, encErr.Error())
			if len(rows) > 1 {
				rest := make([]string, 0, len(rows)-1)
				for _, r := range rows[1:] {
					rest = append(rest, r.MessageID)
				}
				_ = p.store.RequeueTelemetryBatch(ctx, rest, now.UnixMilli())
			}
			return encErr
		}
		selectedCount = selectedCount / 2
	}

	// Requeue trimmed tail rows immediately for the next pacing slot.
	if selectedCount < len(rows) {
		rest := make([]string, 0, len(rows)-selectedCount)
		for _, r := range rows[selectedCount:] {
			rest = append(rest, r.MessageID)
		}
		_ = p.store.RequeueTelemetryBatch(ctx, rest, now.UnixMilli())
		rows = rows[:selectedCount]
	}

	resp, err := sender.SendBackfillBatchGzip(ctx, req, cfg.MaxRawBytes, cfg.MaxCompressedBytes)
	if err != nil {
		ids := make([]string, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.MessageID)
		}
		if errors.Is(err, https.ErrNotFound) {
			p.logger.Warn("cloud returned 404 for HTTPS gzip backfill; falling back to MQTT up/batch/backfill")
			p.mu.Lock()
			p.httpBackfillUnsupported = true
			p.mu.Unlock()
			if p.hooks.OnHTTPBackfillBatch != nil {
				p.hooks.OnHTTPBackfillBatch("fallback_mqtt")
			}
			mqttLimit := p.cfg.MaxItemsPerBatch
			if mqttLimit <= 0 || mqttLimit > len(rows) {
				mqttLimit = len(rows)
			}
			if mqttLimit < len(rows) {
				rest := make([]string, 0, len(rows)-mqttLimit)
				for _, r := range rows[mqttLimit:] {
					rest = append(rest, r.MessageID)
				}
				_ = p.store.RequeueTelemetryBatch(ctx, rest, now.UnixMilli())
			}
			return p.publishTelemetryBatch(ctx, envelope.TopicUpBatchBackfill, rows[:mqttLimit], now)
		}
		_ = p.store.RequeueTelemetryBatch(ctx, ids, now.Add(2*time.Second).UnixMilli())
		if p.hooks.OnHTTPBackfillBatch != nil {
			p.hooks.OnHTTPBackfillBatch("error")
		}
		return err
	}

	handled := make(map[string]struct{}, len(resp.Results))
	for _, res := range resp.Results {
		handled[res.MessageID] = struct{}{}
		switch res.Status {
		case envelope.ReceiptStatusPersisted:
			if _, err := p.store.AckTelemetryPersisted(ctx, res.MessageID); err != nil {
				return err
			}
			if p.hooks.OnReceiptDisposition != nil {
				p.hooks.OnReceiptDisposition("persisted")
			}
		case envelope.ReceiptStatusRejected:
			retryable := res.Retryable != nil && *res.Retryable
			if retryable {
				delay := p.recordQuotaBackoff(now, res.RejectionCode)
				if _, err := p.store.RequeueTelemetryRetry(ctx, res.MessageID, now.Add(delay).UnixMilli()); err != nil {
					return err
				}
				if p.hooks.OnReceiptDisposition != nil {
					p.hooks.OnReceiptDisposition("retryable")
				}
				if p.hooks.OnQuotaBackoff != nil {
					p.hooks.OnQuotaBackoff(res.RejectionCode, delay)
				}
			} else {
				code := res.RejectionCode
				if code == "" {
					code = "PERMANENT_REJECTED"
				}
				if _, err := p.store.MoveTelemetryToDLQ(ctx, res.MessageID, envelope.BackfillBatchPath(), code, "rejected by cloud HTTPS backfill"); err != nil {
					return err
				}
				if p.hooks.OnReceiptDisposition != nil {
					p.hooks.OnReceiptDisposition("permanent")
				}
			}
		}
	}

	// Requeue any claimed item omitted from cloud results so nothing can be silently lost.
	var missing []string
	for _, r := range rows {
		if _, ok := handled[r.MessageID]; !ok {
			missing = append(missing, r.MessageID)
		}
	}
	if len(missing) > 0 {
		_ = p.store.RequeueTelemetryBatch(ctx, missing, now.Add(2*time.Second).UnixMilli())
	}

	if p.hooks.OnHTTPBackfillBatch != nil {
		p.hooks.OnHTTPBackfillBatch("ok")
	}
	return nil
}

func (p *Pacer) publishTelemetryBatch(ctx context.Context, topicSuffix string, rows []sqlite.TelemetryMessage, now time.Time) error {
	items := make([]envelope.BatchDeviceItem, 0, len(rows))
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		items = append(items, envelope.BatchDeviceItem{
			MessageID:    r.MessageID,
			DeviceKey:    r.SubDeviceKey,
			OccurredAt:   envelope.FormatRFC3339UTC(time.UnixMilli(r.OccurredAtMs).UTC()),
			ModelVersion: r.ModelVersion,
			Payload:      json.RawMessage(r.PayloadBytes),
		})
		ids = append(ids, r.MessageID)
	}

	encoded, err := (envelope.BatchUplinkPayload{Devices: items}).Encode()
	if err != nil {
		// Move malformed local items to DLQ so they don't loop forever.
		for _, r := range rows {
			_, _ = p.store.MoveTelemetryToDLQ(ctx, r.MessageID, topicSuffix, envelope.RejectionSchemaInvalid, err.Error())
		}
		return err
	}

	if err := p.pub.Publish(ctx, topicSuffix, encoded); err != nil {
		_ = p.store.RequeueTelemetryBatch(ctx, ids, now.Add(2*time.Second).UnixMilli())
		return err
	}

	// IMPORTANT: PUBACK does NOT dequeue! Rows remain IN_FLIGHT in SQLite until down/uplink/receipt PERSISTED.
	p.mu.Lock()
	for _, r := range rows {
		p.inFlight[r.MessageID] = &inFlightRecord{
			messageID:    r.MessageID,
			modelVersion: r.ModelVersion,
			kind:         envelope.ReceiptKindProperty,
			deliveryMode: r.DeliveryMode,
			sentAt:       now,
		}
	}
	p.mu.Unlock()
	return nil
}

// HandleReceipt processes down/uplink/receipt according to frozen ADR 0827 disposition rules.
func (p *Pacer) HandleReceipt(ctx context.Context, receipt envelope.UplinkReceiptPayload) error {
	now := p.nowFn().UTC()

	p.mu.Lock()
	delete(p.inFlight, receipt.MessageID)
	p.mu.Unlock()

	switch receipt.Disposition() {
	case envelope.DispositionPersisted:
		if _, err := p.store.AckTelemetryPersisted(ctx, receipt.MessageID); err != nil {
			return err
		}
		// Only clear quota backoff state once any active freeze window has elapsed
		// (prevents out-of-order sibling PERSISTED receipts from clearing an active PAYG freeze).
		p.mu.Lock()
		if !now.Before(p.backfillFrozenUntil) {
			p.quotaBackoffAttempt = 0
			p.lastBackpressureCode = ""
		}
		p.mu.Unlock()
		if p.hooks.OnReceiptDisposition != nil {
			p.hooks.OnReceiptDisposition("persisted")
		}
		return nil

	case envelope.DispositionRetryable:
		delay := p.recordQuotaBackoff(now, receipt.RejectionCode)
		if _, err := p.store.RequeueTelemetryRetry(ctx, receipt.MessageID, now.Add(delay).UnixMilli()); err != nil {
			return err
		}
		if p.hooks.OnReceiptDisposition != nil {
			p.hooks.OnReceiptDisposition("retryable")
		}
		if p.hooks.OnQuotaBackoff != nil {
			p.hooks.OnQuotaBackoff(receipt.RejectionCode, delay)
		}
		return nil

	case envelope.DispositionPermanent:
		reason := receipt.RejectionCode
		if reason == "" {
			reason = "PERMANENT_REJECTED"
		}
		p.logger.Warn("uplink telemetry permanently rejected by cloud; moved to local DLQ",
			"messageId", receipt.MessageID,
			"rejectionCode", reason,
			"message", receipt.Message,
		)
		if _, err := p.store.MoveTelemetryToDLQ(ctx, receipt.MessageID, "", reason, receipt.Message); err != nil {
			return err
		}
		if p.hooks.OnReceiptDisposition != nil {
			p.hooks.OnReceiptDisposition("permanent")
		}
		return nil

	default:
		return nil
	}
}

// OnDisconnected clears volatile in-flight timers and resets SQLite IN_FLIGHT rows back to PENDING
// so reconnecting replays unconfirmed messages safely with exact original message_id and payload_bytes.
func (p *Pacer) OnDisconnected(ctx context.Context) {
	p.mu.Lock()
	p.inFlight = make(map[string]*inFlightRecord)
	p.mu.Unlock()
	_, _, _ = p.store.RecoverInFlight(ctx)
}

// BackpressureStatus returns whether backfill is currently frozen and the last rejection reason.
func (p *Pacer) BackpressureStatus() (frozen bool, reason string, until time.Time) {
	now := p.nowFn().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.backfillFrozenUntil) {
		return true, p.lastBackpressureCode, p.backfillFrozenUntil
	}
	return false, "", time.Time{}
}

// InFlightCount returns the number of messages currently awaiting down/uplink/receipt.
func (p *Pacer) InFlightCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.inFlight)
}

func (p *Pacer) sweepReceiptTimeouts(ctx context.Context) error {
	now := p.nowFn().UTC()
	var toQuery []*inFlightRecord
	var toRequeue []string

	p.mu.Lock()
	for id, rec := range p.inFlight {
		if !rec.queried && now.Sub(rec.sentAt) >= p.cfg.ReceiptTimeout {
			rec.queried = true
			rec.queriedAt = now
			copied := *rec
			toQuery = append(toQuery, &copied)
		} else if rec.queried && now.Sub(rec.queriedAt) >= p.cfg.ReceiptTimeout {
			delete(p.inFlight, id)
			toRequeue = append(toRequeue, id)
		}
	}
	p.mu.Unlock()

	if p.pub.IsReady() {
		for _, rec := range toQuery {
			qBytes, err := (envelope.UplinkReceiptQueryPayload{
				MessageID:    rec.messageID,
				ModelVersion: rec.modelVersion,
				Kind:         rec.kind,
			}).Encode()
			if err != nil {
				continue
			}
			if err := p.pub.Publish(ctx, envelope.TopicUpUplinkReceiptQuery, qBytes); err == nil {
				if p.hooks.OnReceiptQuerySent != nil {
					p.hooks.OnReceiptQuerySent()
				}
			}
		}
	}

	if len(toRequeue) > 0 {
		if err := p.store.RequeueTelemetryBatch(ctx, toRequeue, now.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pacer) recordQuotaBackoff(now time.Time, code string) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()

	shift := p.quotaBackoffAttempt
	if shift > 10 {
		shift = 10
	}
	delay := p.cfg.QuotaBackoffInitial << shift
	if delay > p.cfg.QuotaBackoffMax || delay <= 0 {
		delay = p.cfg.QuotaBackoffMax
	}
	p.quotaBackoffAttempt++
	p.lastBackpressureCode = code
	candidateUntil := now.Add(delay)
	if candidateUntil.After(p.backfillFrozenUntil) {
		p.backfillFrozenUntil = candidateUntil
	}
	return delay
}

func (p *Pacer) isBackfillFrozen(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return now.Before(p.backfillFrozenUntil)
}

func (p *Pacer) tryTakeBackfillToken(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	elapsed := now.Sub(p.lastRefill).Seconds()
	if elapsed > 0 {
		p.tokens += elapsed * float64(p.cfg.MaxBatchesPerSec)
		maxBurst := float64(p.cfg.MaxBatchesPerSec)
		if p.tokens > maxBurst {
			p.tokens = maxBurst
		}
		p.lastRefill = now
	}
	if p.tokens < 1.0 {
		return false
	}
	p.tokens -= 1.0
	return true
}

func (p *Pacer) refundBackfillToken() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens += 1.0
	if maxBurst := float64(p.cfg.MaxBatchesPerSec); p.tokens > maxBurst {
		p.tokens = maxBurst
	}
}

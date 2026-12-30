package envelope

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxBatchItems is the frozen L1 item limit for up/batch/backfill and up/edge/rule-executions.
	MaxBatchItems = 50
	// MaxBatchBytes is the frozen L1 64 KiB wire frame limit for batch uplinks.
	MaxBatchBytes = 65536
	// MaxEdgeStatusBytes is the frozen L1 8 KiB wire frame limit for up/edge/status.
	MaxEdgeStatusBytes = 8192
	// MaxReceiptQueryBytes is the frozen L1 256-byte limit for up/uplink/receipt/query.
	MaxReceiptQueryBytes = 256
)

const (
	DeliveryModeRealtime = "REALTIME"
	DeliveryModeBackfill = "BACKFILL"

	ReceiptStatusPersisted = "PERSISTED"
	ReceiptStatusRejected  = "REJECTED"

	ReceiptKindProperty = "PROPERTY"
	ReceiptKindEvent    = "EVENT"

	ConfigStatusApplied  = "APPLIED"
	ConfigStatusRejected = "REJECTED"

	CommandStatusAck     = "ACK"
	CommandStatusSuccess = "SUCCESS"
	CommandStatusFailed  = "FAILED"

	NetworkStateOnline  = "ONLINE"
	NetworkStateOffline = "OFFLINE"

	ActionStatusSuccess = "SUCCESS"
	ActionStatusFailed  = "FAILED"
)

// Frozen retryable rejection codes from ADR 0827 / down/uplink/receipt.
const (
	RejectionPaygInsufficientBalance = "PAYG_INSUFFICIENT_BALANCE"
	RejectionQuotaExceeded           = "QUOTA_EXCEEDED"
	RejectionRateLimited             = "RATE_LIMITED"
	RejectionTransientUnavailable    = "TRANSIENT_UNAVAILABLE"
)

// Frozen permanent rejection codes from ADR 0827 / down/uplink/receipt.
const (
	RejectionSchemaInvalid        = "SCHEMA_INVALID"
	RejectionLookbackExpired      = "LOOKBACK_EXPIRED"
	RejectionDeviceUnbound        = "DEVICE_UNBOUND"
	RejectionModelVersionRejected = "MODEL_VERSION_REJECTED"
)

// ReceiptDisposition classifies how the edge queue must act on a down/uplink/receipt.
type ReceiptDisposition int

const (
	DispositionUnknown ReceiptDisposition = iota
	DispositionPersisted
	DispositionRetryable
	DispositionPermanent
)

var (
	semverRe        = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})$`)
	requestIDHexRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	deviceKeyWireRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	digestWireRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	decimalRevRe    = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,19})$`)
)

// FormatRFC3339UTC formats a timestamp in canonical UTC RFC3339 millisecond precision.
func FormatRFC3339UTC(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// ParseRFC3339UTC parses an RFC3339 timestamp and normalizes it to UTC.
func ParseRFC3339UTC(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, fmt.Errorf("timestamp is empty")
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid RFC3339 timestamp %q: %w", raw, err)
	}
	return parsed.UTC(), nil
}

// NewRequestIDHex generates a CSPRNG 32-character lowercase hex requestId for up/time/request.
func NewRequestIDHex() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("read csprng bytes for requestId: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ValidateRequestIDHex verifies 32 lowercase hex characters.
func ValidateRequestIDHex(id string) error {
	if !requestIDHexRe.MatchString(id) {
		return fmt.Errorf("requestId must be 32 lowercase hex characters")
	}
	return nil
}

// ValidateModelVersion validates the frozen SemVer pattern matching UplinkReceiptQueryHandler.
func ValidateModelVersion(version string) error {
	if !semverRe.MatchString(version) {
		return fmt.Errorf("invalid modelVersion %q", version)
	}
	return nil
}

// BatchDeviceItem is a single entry inside up/batch/report or up/batch/backfill.
type BatchDeviceItem struct {
	MessageID    string          `json:"messageId"`
	DeviceKey    string          `json:"deviceKey"`
	OccurredAt   string          `json:"occurredAt"`
	ModelVersion string          `json:"modelVersion"`
	Payload      json.RawMessage `json:"payload"`
}

// BatchUplinkPayload is the wire payload for up/batch/report and up/batch/backfill.
type BatchUplinkPayload struct {
	Devices []BatchDeviceItem `json:"devices"`
}

// Validate checks all wire invariants for a batch uplink.
func (p BatchUplinkPayload) Validate() error {
	if len(p.Devices) < 1 || len(p.Devices) > MaxBatchItems {
		return fmt.Errorf("batch devices count must be in 1..%d, got %d", MaxBatchItems, len(p.Devices))
	}
	for i, d := range p.Devices {
		if err := ValidateUUIDv7(d.MessageID); err != nil {
			return fmt.Errorf("devices[%d].messageId: %w", i, err)
		}
		if !deviceKeyWireRe.MatchString(d.DeviceKey) {
			return fmt.Errorf("devices[%d].deviceKey invalid", i)
		}
		if _, err := ParseRFC3339UTC(d.OccurredAt); err != nil {
			return fmt.Errorf("devices[%d].occurredAt: %w", i, err)
		}
		if err := ValidateModelVersion(d.ModelVersion); err != nil {
			return fmt.Errorf("devices[%d].modelVersion: %w", i, err)
		}
		if !isJSONObject(d.Payload) {
			return fmt.Errorf("devices[%d].payload must be a valid JSON object", i)
		}
	}
	return nil
}

// Encode validates and marshals BatchUplinkPayload, enforcing the <= 64 KiB frame limit.
func (p BatchUplinkPayload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBatchBytes {
		return nil, fmt.Errorf("batch uplink payload size %d exceeds max %d bytes", len(raw), MaxBatchBytes)
	}
	return raw, nil
}

// ConfigReplyPayload is the wire payload for up/config/reply.
// ErrorCode and Message are included ONLY when Status == "REJECTED" and omitted when Status == "APPLIED".
type ConfigReplyPayload struct {
	MessageID      string  `json:"messageId"`
	ConfigType     string  `json:"configType"`
	Version        int64   `json:"version"`
	Status         string  `json:"status"`
	OccurredAt     string  `json:"occurredAt"`
	Digest         string  `json:"digest,omitempty"`
	AppliedVersion int64   `json:"appliedVersion"`
	AppliedDigest  *string `json:"appliedDigest,omitempty"`
	ErrorCode      string  `json:"errorCode,omitempty"`
	Message        string  `json:"message,omitempty"`
}

// Validate enforces frozen up/config/reply invariants.
func (p ConfigReplyPayload) Validate() error {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return fmt.Errorf("messageId: %w", err)
	}
	if p.ConfigType == "" {
		return fmt.Errorf("configType is required")
	}
	if p.Version < 1 {
		return fmt.Errorf("version must be positive")
	}
	if _, err := ParseRFC3339UTC(p.OccurredAt); err != nil {
		return fmt.Errorf("occurredAt: %w", err)
	}
	if p.Digest != "" && !digestWireRe.MatchString(p.Digest) {
		return fmt.Errorf("digest must match sha256:<64 hex>")
	}
	if p.AppliedVersion < 0 {
		return fmt.Errorf("appliedVersion must be non-negative")
	}
	if p.AppliedDigest != nil && !digestWireRe.MatchString(*p.AppliedDigest) {
		return fmt.Errorf("appliedDigest must match sha256:<64 hex>")
	}
	switch p.Status {
	case ConfigStatusApplied:
		if p.ErrorCode != "" || p.Message != "" {
			return fmt.Errorf("APPLIED config reply must omit errorCode and message")
		}
		if p.Digest == "" {
			return fmt.Errorf("APPLIED config reply requires digest")
		}
	case ConfigStatusRejected:
		if p.ErrorCode == "" {
			return fmt.Errorf("REJECTED config reply requires errorCode")
		}
	default:
		return fmt.Errorf("invalid config reply status %q", p.Status)
	}
	return nil
}

// Encode validates and marshals ConfigReplyPayload.
func (p ConfigReplyPayload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

// EdgeStatusPayload is the wire payload for up/edge/status (64-bit counters as decimal strings, <= 8 KiB).
type EdgeStatusPayload struct {
	MessageID                  string          `json:"messageId"`
	OccurredAt                 string          `json:"occurredAt"`
	EdgeVersion                string          `json:"edgeVersion"`
	OSArch                     string          `json:"osArch"`
	UptimeSeconds              uint64          `json:"uptimeSeconds,string"`
	AppliedModbusVersion       int64           `json:"appliedModbusVersion"`
	AppliedModbusDigest        *string         `json:"appliedModbusDigest"`
	AppliedRulesVersion        int64           `json:"appliedRulesVersion"`
	AppliedRulesDigest         *string         `json:"appliedRulesDigest"`
	AppliedConnectorsVersion   int64           `json:"appliedConnectorsVersion"`
	AppliedConnectorsDigest    *string         `json:"appliedConnectorsDigest"`
	AppliedFilterPolicyVersion int64           `json:"appliedFilterPolicyVersion"`
	AppliedFilterPolicyDigest  *string         `json:"appliedFilterPolicyDigest"`
	ActiveConnectorCount       int             `json:"activeConnectorCount"`
	FilteredOutCount           uint64          `json:"filteredOutCount,string"`
	BufferPendingCount         uint64          `json:"bufferPendingCount,string"`
	BufferPendingBytes         uint64          `json:"bufferPendingBytes,string"`
	BufferCapacityBytes        uint64          `json:"bufferCapacityBytes,string"`
	OldestPendingAt            *string         `json:"oldestPendingAt"`
	DroppedTelemetryCount      uint64          `json:"droppedTelemetryCount,string"`
	ClockSkewStatus            ClockSkewStatus `json:"clockSkewStatus"`
	BusErrorCount              uint64          `json:"busErrorCount,string"`
}

// Validate enforces frozen up/edge/status invariants.
func (p EdgeStatusPayload) Validate() error {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return fmt.Errorf("messageId: %w", err)
	}
	if _, err := ParseRFC3339UTC(p.OccurredAt); err != nil {
		return fmt.Errorf("occurredAt: %w", err)
	}
	if p.EdgeVersion == "" || p.OSArch == "" {
		return fmt.Errorf("edgeVersion and osArch are required")
	}
	if p.AppliedModbusVersion < 0 || p.AppliedRulesVersion < 0 ||
		p.AppliedConnectorsVersion < 0 || p.AppliedFilterPolicyVersion < 0 ||
		p.ActiveConnectorCount < 0 {
		return fmt.Errorf("applied config versions and activeConnectorCount must be non-negative")
	}
	if p.AppliedModbusDigest != nil && !digestWireRe.MatchString(*p.AppliedModbusDigest) {
		return fmt.Errorf("appliedModbusDigest invalid")
	}
	if p.AppliedRulesDigest != nil && !digestWireRe.MatchString(*p.AppliedRulesDigest) {
		return fmt.Errorf("appliedRulesDigest invalid")
	}
	if p.AppliedConnectorsDigest != nil && !digestWireRe.MatchString(*p.AppliedConnectorsDigest) {
		return fmt.Errorf("appliedConnectorsDigest invalid")
	}
	if p.AppliedFilterPolicyDigest != nil && !digestWireRe.MatchString(*p.AppliedFilterPolicyDigest) {
		return fmt.Errorf("appliedFilterPolicyDigest invalid")
	}
	if p.OldestPendingAt != nil {
		if _, err := ParseRFC3339UTC(*p.OldestPendingAt); err != nil {
			return fmt.Errorf("oldestPendingAt: %w", err)
		}
	}
	if !p.ClockSkewStatus.Valid() {
		return fmt.Errorf("invalid clockSkewStatus %q", p.ClockSkewStatus)
	}
	return nil
}

// Encode validates and marshals EdgeStatusPayload, enforcing the <= 8 KiB frame limit.
func (p EdgeStatusPayload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxEdgeStatusBytes {
		return nil, fmt.Errorf("edge status payload size %d exceeds max %d bytes", len(raw), MaxEdgeStatusBytes)
	}
	return raw, nil
}

// RuleActionResult records a single action outcome inside up/edge/rule-executions.
type RuleActionResult struct {
	ActionType         string  `json:"actionType"`
	TargetSubDeviceKey *string `json:"targetSubDeviceKey,omitempty"`
	Status             string  `json:"status"`
	ErrorCode          *string `json:"errorCode"`
	Message            *string `json:"message"`
}

// RuleExecutionRecord records a single local edge rule execution for audit upload.
type RuleExecutionRecord struct {
	ExecutionID           string             `json:"executionId"`
	RuleID                string             `json:"ruleId"`
	RuleDefinitionVersion int64              `json:"ruleDefinitionVersion"`
	TriggeredAt           string             `json:"triggeredAt"`
	NetworkState          string             `json:"networkState"`
	MatchedSnapshot       json.RawMessage    `json:"matchedSnapshot"`
	ActionResults         []RuleActionResult `json:"actionResults"`
}

// RuleExecutionsBatchPayload is the wire payload for up/edge/rule-executions (max 50 items / max 64 KiB).
type RuleExecutionsBatchPayload struct {
	Executions []RuleExecutionRecord `json:"executions"`
}

// Validate checks all wire invariants for up/edge/rule-executions.
func (p RuleExecutionsBatchPayload) Validate() error {
	if len(p.Executions) < 1 || len(p.Executions) > MaxBatchItems {
		return fmt.Errorf("executions count must be in 1..%d, got %d", MaxBatchItems, len(p.Executions))
	}
	for i, ex := range p.Executions {
		if err := ValidateUUIDv7(ex.ExecutionID); err != nil {
			return fmt.Errorf("executions[%d].executionId: %w", i, err)
		}
		if err := ValidateUUIDv7(ex.RuleID); err != nil {
			return fmt.Errorf("executions[%d].ruleId: %w", i, err)
		}
		if ex.RuleDefinitionVersion < 1 {
			return fmt.Errorf("executions[%d].ruleDefinitionVersion must be positive", i)
		}
		if _, err := ParseRFC3339UTC(ex.TriggeredAt); err != nil {
			return fmt.Errorf("executions[%d].triggeredAt: %w", i, err)
		}
		if ex.NetworkState != NetworkStateOnline && ex.NetworkState != NetworkStateOffline {
			return fmt.Errorf("executions[%d].networkState invalid: %q", i, ex.NetworkState)
		}
		if !isJSONObject(ex.MatchedSnapshot) {
			return fmt.Errorf("executions[%d].matchedSnapshot must be a JSON object", i)
		}
		if len(ex.ActionResults) < 1 {
			return fmt.Errorf("executions[%d].actionResults must not be empty", i)
		}
		for j, ar := range ex.ActionResults {
			if ar.ActionType != "MODBUS_RTU_WRITE" && ar.ActionType != "EMIT_LOCAL_ALARM" {
				return fmt.Errorf("executions[%d].actionResults[%d].actionType invalid: %q", i, j, ar.ActionType)
			}
			if ar.Status != ActionStatusSuccess && ar.Status != ActionStatusFailed {
				return fmt.Errorf("executions[%d].actionResults[%d].status invalid: %q", i, j, ar.Status)
			}
		}
	}
	return nil
}

// Encode validates and marshals RuleExecutionsBatchPayload, enforcing <= 64 KiB.
func (p RuleExecutionsBatchPayload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBatchBytes {
		return nil, fmt.Errorf("rule executions batch size %d exceeds max %d bytes", len(raw), MaxBatchBytes)
	}
	return raw, nil
}

// TimeRequestPayload is the wire payload for up/time/request.
type TimeRequestPayload struct {
	RequestID string `json:"requestId"`
}

// Encode validates and marshals TimeRequestPayload.
func (p TimeRequestPayload) Encode() ([]byte, error) {
	if err := ValidateRequestIDHex(p.RequestID); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

// TimeReplyPayload is the wire payload for down/time/reply.
type TimeReplyPayload struct {
	RequestID    string `json:"requestId"`
	ServerTimeMs int64  `json:"serverTimeMs"`
	ResolutionMs int64  `json:"resolutionMs"`
}

// DecodeTimeReply decodes and validates down/time/reply.
func DecodeTimeReply(data []byte) (TimeReplyPayload, error) {
	var p TimeReplyPayload
	if err := decodeStrictJSON(data, &p); err != nil {
		return TimeReplyPayload{}, err
	}
	if err := ValidateRequestIDHex(p.RequestID); err != nil {
		return TimeReplyPayload{}, err
	}
	if p.ServerTimeMs <= 0 {
		return TimeReplyPayload{}, fmt.Errorf("serverTimeMs must be positive")
	}
	if p.ResolutionMs < 1 {
		return TimeReplyPayload{}, fmt.Errorf("resolutionMs must be >= 1")
	}
	return p, nil
}

// UplinkReceiptPayload is the wire payload for down/uplink/receipt.
type UplinkReceiptPayload struct {
	MessageID     string `json:"messageId"`
	ModelVersion  string `json:"modelVersion"`
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	RejectionCode string `json:"rejectionCode,omitempty"`
	Retryable     bool   `json:"retryable,omitempty"`
	Message       string `json:"message,omitempty"`
}

// DecodeUplinkReceipt decodes and validates down/uplink/receipt.
// Only Status == "PERSISTED" enforces strict SemVer modelVersion; Status == "REJECTED"
// permits empty or non-SemVer modelVersion (up to 64 runes, no control characters).
func DecodeUplinkReceipt(data []byte) (UplinkReceiptPayload, error) {
	var p UplinkReceiptPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return UplinkReceiptPayload{}, err
	}
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return UplinkReceiptPayload{}, fmt.Errorf("messageId: %w", err)
	}
	if p.Kind != ReceiptKindProperty && p.Kind != ReceiptKindEvent {
		return UplinkReceiptPayload{}, fmt.Errorf("invalid kind %q", p.Kind)
	}
	switch p.Status {
	case ReceiptStatusPersisted:
		if err := ValidateModelVersion(p.ModelVersion); err != nil {
			return UplinkReceiptPayload{}, fmt.Errorf("modelVersion: %w", err)
		}
	case ReceiptStatusRejected:
		if err := validateOptionalReceiptModelVersion(p.ModelVersion); err != nil {
			return UplinkReceiptPayload{}, fmt.Errorf("modelVersion: %w", err)
		}
	default:
		return UplinkReceiptPayload{}, fmt.Errorf("invalid status %q", p.Status)
	}
	return p, nil
}

func validateOptionalReceiptModelVersion(version string) error {
	if version == "" {
		return nil
	}
	if !utf8.ValidString(version) {
		return fmt.Errorf("must be valid UTF-8")
	}
	if utf8.RuneCountInString(version) > 64 {
		return fmt.Errorf("exceeds 64 characters")
	}
	for _, r := range version {
		if unicode.IsControl(r) {
			return fmt.Errorf("must not contain control characters")
		}
	}
	return nil
}

// Disposition classifies how the edge pacer must process this receipt.
func (r UplinkReceiptPayload) Disposition() ReceiptDisposition {
	if r.Status == ReceiptStatusPersisted {
		return DispositionPersisted
	}
	if r.Status != ReceiptStatusRejected {
		return DispositionUnknown
	}
	switch r.RejectionCode {
	case RejectionPaygInsufficientBalance,
		RejectionQuotaExceeded,
		RejectionRateLimited,
		RejectionTransientUnavailable:
		return DispositionRetryable
	case RejectionSchemaInvalid,
		RejectionLookbackExpired,
		RejectionDeviceUnbound,
		RejectionModelVersionRejected:
		return DispositionPermanent
	default:
		if r.Retryable {
			return DispositionRetryable
		}
		return DispositionPermanent
	}
}

// UplinkReceiptQueryPayload is the wire payload for up/uplink/receipt/query (exact 3 fields, <= 256 bytes).
type UplinkReceiptQueryPayload struct {
	MessageID    string `json:"messageId"`
	ModelVersion string `json:"modelVersion"`
	Kind         string `json:"kind"`
}

// Encode validates and marshals UplinkReceiptQueryPayload, enforcing <= 256 bytes.
func (p UplinkReceiptQueryPayload) Encode() ([]byte, error) {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return nil, fmt.Errorf("messageId: %w", err)
	}
	if err := ValidateModelVersion(p.ModelVersion); err != nil {
		return nil, fmt.Errorf("modelVersion: %w", err)
	}
	if p.Kind != ReceiptKindProperty && p.Kind != ReceiptKindEvent {
		return nil, fmt.Errorf("invalid kind %q", p.Kind)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxReceiptQueryBytes {
		return nil, fmt.Errorf("receipt query size %d exceeds max %d bytes", len(raw), MaxReceiptQueryBytes)
	}
	return raw, nil
}

// DownlinkCommandPayload is the wire payload for down/command/{commandId}.
type DownlinkCommandPayload struct {
	TargetDeviceKey string          `json:"targetDeviceKey"`
	CommandKey      string          `json:"commandKey"`
	Input           json.RawMessage `json:"input"`
	Attempt         int             `json:"attempt"`
}

// DecodeDownlinkCommand decodes and validates down/command/{commandId}.
func DecodeDownlinkCommand(data []byte) (DownlinkCommandPayload, error) {
	var p DownlinkCommandPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return DownlinkCommandPayload{}, err
	}
	if !deviceKeyWireRe.MatchString(p.TargetDeviceKey) {
		return DownlinkCommandPayload{}, fmt.Errorf("invalid targetDeviceKey")
	}
	if p.CommandKey == "" || len(p.CommandKey) > 64 {
		return DownlinkCommandPayload{}, fmt.Errorf("invalid commandKey")
	}
	if len(p.Input) > 0 && !isJSONObject(p.Input) {
		return DownlinkCommandPayload{}, fmt.Errorf("input must be a JSON object")
	}
	if p.Attempt < 1 {
		return DownlinkCommandPayload{}, fmt.Errorf("attempt must be >= 1")
	}
	return p, nil
}

// CommandReplyPayload is the wire payload for up/command/{commandId}/reply.
type CommandReplyPayload struct {
	MessageID  string          `json:"messageId"`
	OccurredAt string          `json:"occurredAt"`
	Status     string          `json:"status"`
	Output     json.RawMessage `json:"output,omitempty"`
	ErrorCode  string          `json:"errorCode,omitempty"`
	Message    string          `json:"message,omitempty"`
}

// Encode validates and marshals CommandReplyPayload.
func (p CommandReplyPayload) Encode() ([]byte, error) {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return nil, fmt.Errorf("messageId: %w", err)
	}
	if _, err := ParseRFC3339UTC(p.OccurredAt); err != nil {
		return nil, fmt.Errorf("occurredAt: %w", err)
	}
	if p.Status != CommandStatusAck && p.Status != CommandStatusSuccess && p.Status != CommandStatusFailed {
		return nil, fmt.Errorf("invalid command reply status %q", p.Status)
	}
	return json.Marshal(p)
}

// DownlinkPropertySetPayload is the wire payload for down/property/set.
type DownlinkPropertySetPayload struct {
	TargetDeviceKey string          `json:"targetDeviceKey"`
	RequestID       string          `json:"requestId"`
	Properties      json.RawMessage `json:"properties"`
	Attempt         int             `json:"attempt"`
}

// DecodeDownlinkPropertySet decodes and validates down/property/set.
func DecodeDownlinkPropertySet(data []byte) (DownlinkPropertySetPayload, error) {
	var p DownlinkPropertySetPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return DownlinkPropertySetPayload{}, err
	}
	if !deviceKeyWireRe.MatchString(p.TargetDeviceKey) {
		return DownlinkPropertySetPayload{}, fmt.Errorf("invalid targetDeviceKey")
	}
	if err := ValidateUUIDv7(p.RequestID); err != nil {
		return DownlinkPropertySetPayload{}, fmt.Errorf("requestId: %w", err)
	}
	if !isJSONObject(p.Properties) {
		return DownlinkPropertySetPayload{}, fmt.Errorf("properties must be a JSON object")
	}
	if p.Attempt < 1 {
		return DownlinkPropertySetPayload{}, fmt.Errorf("attempt must be >= 1")
	}
	return p, nil
}

// PropertySetReplyPayload is the wire payload for up/property/set/reply.
type PropertySetReplyPayload struct {
	MessageID  string          `json:"messageId"`
	RequestID  string          `json:"requestId"`
	OccurredAt string          `json:"occurredAt"`
	Status     string          `json:"status"`
	Output     json.RawMessage `json:"output,omitempty"`
	ErrorCode  string          `json:"errorCode,omitempty"`
	Message    string          `json:"message,omitempty"`
}

// Encode validates and marshals PropertySetReplyPayload.
func (p PropertySetReplyPayload) Encode() ([]byte, error) {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return nil, fmt.Errorf("messageId: %w", err)
	}
	if err := ValidateUUIDv7(p.RequestID); err != nil {
		return nil, fmt.Errorf("requestId: %w", err)
	}
	if _, err := ParseRFC3339UTC(p.OccurredAt); err != nil {
		return nil, fmt.Errorf("occurredAt: %w", err)
	}
	if p.Status != CommandStatusAck && p.Status != CommandStatusSuccess && p.Status != CommandStatusFailed {
		return nil, fmt.Errorf("invalid property set reply status %q", p.Status)
	}
	return json.Marshal(p)
}

// DownlinkConfigHeader inspects the envelope header of a down/config snapshot before type dispatch.
type DownlinkConfigHeader struct {
	ConfigType    string `json:"configType"`
	Version       int64  `json:"version"`
	Digest        string `json:"digest"`
	SchemaVersion int    `json:"schemaVersion,omitempty"`
}

// PeekDownlinkConfigHeader parses the common configType/version header without requiring digest,
// allowing legacy config types (such as MODBUS_POINT_MAPPING) to be cleanly rejected with their
// real configType/version and omitted digest instead of failing Java DeviceConfigReply validation.
func PeekDownlinkConfigHeader(data []byte) (DownlinkConfigHeader, error) {
	var h DownlinkConfigHeader
	if err := json.Unmarshal(data, &h); err != nil {
		return DownlinkConfigHeader{}, err
	}
	if h.ConfigType == "" {
		return DownlinkConfigHeader{}, fmt.Errorf("configType is required")
	}
	if h.Version < 1 {
		return DownlinkConfigHeader{}, fmt.Errorf("version must be positive")
	}
	return h, nil
}

// DecodeDownlinkConfigHeader parses the common header fields of down/config.
func DecodeDownlinkConfigHeader(data []byte) (DownlinkConfigHeader, error) {
	h, err := PeekDownlinkConfigHeader(data)
	if err != nil {
		return DownlinkConfigHeader{}, err
	}
	if !digestWireRe.MatchString(h.Digest) {
		return DownlinkConfigHeader{}, fmt.Errorf("digest must match sha256:<64 hex>")
	}
	return h, nil
}

// SyncManifest is the wire response for GET /device-access/v1/edge/sync-manifest (v1, v2 & v3 backward-compatible).
type SyncManifest struct {
	ServerTime               string  `json:"serverTime"`
	ServerTimeMs             int64   `json:"serverTimeMs"`
	EdgeProtocolVersion      int     `json:"edgeProtocolVersion"`
	TopologyRevision         string  `json:"topologyRevision"`
	ModbusConfigVersion      int64   `json:"modbusConfigVersion"`
	ModbusConfigDigest       *string `json:"modbusConfigDigest"`
	LocalRulesVersion        int64   `json:"localRulesVersion"`
	LocalRulesDigest         *string `json:"localRulesDigest"`
	ConnectorsConfigVersion  int64   `json:"connectorsConfigVersion,omitempty"`
	ConnectorsConfigDigest   *string `json:"connectorsConfigDigest,omitempty"`
	FilterPolicyVersion      int64   `json:"filterPolicyVersion,omitempty"`
	FilterPolicyDigest       *string `json:"filterPolicyDigest,omitempty"`
	LocalCredentialsRevision string  `json:"localCredentialsRevision,omitempty"`
	DesiredShadowRevision    string  `json:"desiredShadowRevision,omitempty"`
	ThingModelsRevision      string  `json:"thingModelsRevision,omitempty"`
}

// DecodeSyncManifest decodes and validates GET /device-access/v1/edge/sync-manifest JSON.
func DecodeSyncManifest(data []byte) (SyncManifest, error) {
	var m SyncManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return SyncManifest{}, err
	}
	if _, err := ParseRFC3339UTC(m.ServerTime); err != nil {
		return SyncManifest{}, fmt.Errorf("serverTime: %w", err)
	}
	if m.ServerTimeMs <= 0 {
		return SyncManifest{}, fmt.Errorf("serverTimeMs must be positive")
	}
	if m.EdgeProtocolVersion < 1 {
		return SyncManifest{}, fmt.Errorf("edgeProtocolVersion must be positive")
	}
	if !decimalRevRe.MatchString(m.TopologyRevision) {
		return SyncManifest{}, fmt.Errorf("topologyRevision must be a non-negative decimal integer string")
	}
	if m.ModbusConfigVersion < 0 || m.LocalRulesVersion < 0 ||
		m.ConnectorsConfigVersion < 0 || m.FilterPolicyVersion < 0 {
		return SyncManifest{}, fmt.Errorf("config versions must be non-negative")
	}
	if m.ModbusConfigDigest != nil && !digestWireRe.MatchString(*m.ModbusConfigDigest) {
		return SyncManifest{}, fmt.Errorf("modbusConfigDigest invalid")
	}
	if m.LocalRulesDigest != nil && !digestWireRe.MatchString(*m.LocalRulesDigest) {
		return SyncManifest{}, fmt.Errorf("localRulesDigest invalid")
	}
	if m.ConnectorsConfigDigest != nil && !digestWireRe.MatchString(*m.ConnectorsConfigDigest) {
		return SyncManifest{}, fmt.Errorf("connectorsConfigDigest invalid")
	}
	if m.FilterPolicyDigest != nil && !digestWireRe.MatchString(*m.FilterPolicyDigest) {
		return SyncManifest{}, fmt.Errorf("filterPolicyDigest invalid")
	}
	for _, rev := range []struct {
		name string
		val  string
	}{
		{"localCredentialsRevision", m.LocalCredentialsRevision},
		{"desiredShadowRevision", m.DesiredShadowRevision},
		{"thingModelsRevision", m.ThingModelsRevision},
	} {
		if rev.val != "" && rev.val != "0" && !digestWireRe.MatchString(rev.val) && !decimalRevRe.MatchString(rev.val) {
			return SyncManifest{}, fmt.Errorf("%s invalid", rev.name)
		}
	}
	return m, nil
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(trimmed, &m) == nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

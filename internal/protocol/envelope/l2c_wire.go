package envelope

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxLocalAlarmBatchBytes is the frozen 64 KiB frame limit for up/edge/alarms (ADR 0830).
	MaxLocalAlarmBatchBytes = 65536
	// MaxLocalAlarmItemsPerBatch is the frozen max items per up/edge/alarms batch.
	MaxLocalAlarmItemsPerBatch = 32
	// MaxLocalAlarmDetailBytes is the frozen 4 KiB max JSON size per item.detail.
	MaxLocalAlarmDetailBytes = 4096
	// MaxLocalAlarmDetailEntries is the frozen max entries per item.detail.
	MaxLocalAlarmDetailEntries = 32

	// HTTPBackfillMaxItems is the frozen max items per POST /device-access/v1/edge/backfill/batch.
	HTTPBackfillMaxItems = 500
	// HTTPBackfillSafeRawBytes stays strictly under the server 2 MiB decompression cap.
	HTTPBackfillSafeRawBytes = 1887436 // ~1.8 MiB
	// HTTPBackfillSafeCompressedBytes stays strictly under the server 512 KiB body cap.
	HTTPBackfillSafeCompressedBytes = 491520 // 480 KiB
)

var (
	alarmSafeIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,63}$`)
	alarmDetailKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	validAlarmSevs   = map[string]struct{}{
		"CRITICAL": {}, "MAJOR": {}, "MINOR": {}, "WARNING": {}, "INFO": {},
	}
	validAlarmStates = map[string]struct{}{
		"ACTIVE": {}, "CLEARED": {},
	}
	forbiddenAlarmDetailKeys = map[string]struct{}{
		"password": {}, "passwd": {}, "pwd": {}, "pw": {}, "secret": {},
		"token": {}, "accesstoken": {}, "access_token": {}, "apikey": {},
		"api_key": {}, "authorization": {}, "privatekey": {}, "private_key": {},
		"clientsecret": {}, "client_secret": {}, "bearer": {}, "hmacsecret": {}, "hmac_secret": {},
	}
)

// TopologySnapshot mirrors GET /device-access/v1/edge/snapshots/topology (ADR 0830).
type TopologySnapshot struct {
	GatewayID        string                  `json:"gatewayId"`
	TopologyRevision string                  `json:"topologyRevision"`
	SubDevices       []TopologySubDeviceItem `json:"subDevices"`
}

// TopologySubDeviceItem represents one managed sub-device and its active local PBKDF2 hashes.
type TopologySubDeviceItem struct {
	SubDeviceID      string                    `json:"subDeviceId"`
	SubDeviceKey     string                    `json:"subDeviceKey"`
	DeviceTypeID     string                    `json:"deviceTypeId"`
	ModelVersion     string                    `json:"modelVersion"`
	Enabled          bool                      `json:"enabled"`
	LocalCredentials []LocalCredentialHashView `json:"localCredentials"`
}

// LocalCredentialHashView holds PBKDF2-HMAC-SHA256 verification metadata (never plaintext).
type LocalCredentialHashView struct {
	CredentialID     string  `json:"credentialId"`
	CredentialPrefix string  `json:"credentialPrefix"`
	HashAlgorithm    string  `json:"hashAlgorithm"`
	HashIterations   int     `json:"hashIterations"`
	SaltB64          string  `json:"saltB64"`
	SecretHashB64    string  `json:"secretHashB64"`
	ExpiresAt        *string `json:"expiresAt,omitempty"`
}

// ThingModelsSnapshot mirrors GET /device-access/v1/edge/snapshots/thing-models (ADR 0830).
type ThingModelsSnapshot struct {
	GatewayID string                 `json:"gatewayId"`
	Models    []ThingModelSchemaItem `json:"models"`
}

// ThingModelSchemaItem describes one immutable published thing model concise schema.
type ThingModelSchemaItem struct {
	DeviceTypeID string                   `json:"deviceTypeId"`
	TypeKey      string                   `json:"typeKey"`
	ModelVersion string                   `json:"modelVersion"`
	SchemaDigest string                   `json:"schemaDigest"`
	Properties   []ThingModelPropertyItem `json:"properties"`
	Commands     []ThingModelCommandItem  `json:"commands"`
}

// ThingModelPropertyItem describes one property constraint entry.
type ThingModelPropertyItem struct {
	Identifier string         `json:"identifier"`
	DataType   string         `json:"dataType"`
	AccessMode string         `json:"accessMode"`
	Specs      map[string]any `json:"specs"`
}

// ThingModelCommandItem describes one whitelisted command identifier.
type ThingModelCommandItem struct {
	Identifier string `json:"identifier"`
}

// GatewayShadowsSnapshot mirrors GET /device-access/v1/edge/snapshots/shadows (ADR 0830).
type GatewayShadowsSnapshot struct {
	GatewayID string                       `json:"gatewayId"`
	Shadows   []SubDeviceDesiredShadowItem `json:"shadows"`
}

// SubDeviceDesiredShadowItem describes one active unexpired PENDING desired shadow.
type SubDeviceDesiredShadowItem struct {
	SubDeviceID    string          `json:"subDeviceId"`
	SubDeviceKey   string          `json:"subDeviceKey"`
	DesiredVersion int64           `json:"desiredVersion"`
	Desired        json.RawMessage `json:"desired"`
	ExpiresAt      *string         `json:"expiresAt,omitempty"`
	UpdatedAt      *string         `json:"updatedAt,omitempty"`
}

// HTTPBackfillBatchRequest matches POST /device-access/v1/edge/backfill/batch.
type HTTPBackfillBatchRequest struct {
	BatchID string             `json:"batchId"`
	Items   []HTTPBackfillItem `json:"items"`
}

// HTTPBackfillItem represents a single telemetry item inside an HTTPS gzip backfill batch.
type HTTPBackfillItem struct {
	MessageID    string          `json:"messageId"`
	SubDeviceKey string          `json:"subDeviceKey"`
	ModelVersion string          `json:"modelVersion,omitempty"`
	OccurredAt   string          `json:"occurredAt"`
	Properties   json.RawMessage `json:"properties"`
}

// HTTPBackfillBatchResponse matches the synchronous 200 OK response from /device-access/v1/edge/backfill/batch.
type HTTPBackfillBatchResponse struct {
	BatchID    string                   `json:"batchId"`
	ServerTime string                   `json:"serverTime"`
	Results    []HTTPBackfillItemResult `json:"results"`
}

// HTTPBackfillItemResult represents the per-item disposition returned by /device-access/v1/edge/backfill/batch.
type HTTPBackfillItemResult struct {
	MessageID     string `json:"messageId"`
	Status        string `json:"status"`
	RejectionCode string `json:"rejectionCode,omitempty"`
	Retryable     *bool  `json:"retryable,omitempty"`
}

// LocalAlarmBatchPayload is the wire payload for tc/v1/{projectKey}/{gatewayKey}/up/edge/alarms (ADR 0830).
type LocalAlarmBatchPayload struct {
	MessageID  string           `json:"messageId"`
	ReportedAt string           `json:"reportedAt"`
	Items      []LocalAlarmItem `json:"items"`
}

// LocalAlarmItem represents a single stateful edge local alarm entry matching EdgeLocalAlarmBatch.java.
type LocalAlarmItem struct {
	EdgeAlarmID    string         `json:"edgeAlarmId"`
	SubDeviceKey   string         `json:"subDeviceKey"`
	AlarmCode      string         `json:"alarmCode"`
	Severity       string         `json:"severity"`
	ConditionState string         `json:"conditionState"`
	EdgeRuleID     *string        `json:"edgeRuleId,omitempty"`
	Message        string         `json:"message"`
	Detail         map[string]any `json:"detail,omitempty"`
	TriggeredAt    string         `json:"triggeredAt"`
	ClearedAt      *string        `json:"clearedAt,omitempty"`
}

// Validate enforces 100% parity with EdgeLocalAlarmBatch.java validation rules.
func (p LocalAlarmBatchPayload) Validate() error {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return fmt.Errorf("messageId: %w", err)
	}
	if _, err := ParseRFC3339UTC(p.ReportedAt); err != nil {
		return fmt.Errorf("reportedAt: %w", err)
	}
	if len(p.Items) < 1 || len(p.Items) > MaxLocalAlarmItemsPerBatch {
		return fmt.Errorf("items count must be in 1..%d, got %d", MaxLocalAlarmItemsPerBatch, len(p.Items))
	}
	for i, it := range p.Items {
		if err := it.Validate(); err != nil {
			return fmt.Errorf("items[%d]: %w", i, err)
		}
	}
	return nil
}

// Validate validates a single LocalAlarmItem against ADR 0830 closed sets and anti-leak rules.
func (it LocalAlarmItem) Validate() error {
	if !alarmSafeIDRe.MatchString(it.EdgeAlarmID) {
		return fmt.Errorf("edgeAlarmId invalid")
	}
	if !deviceKeyWireRe.MatchString(it.SubDeviceKey) {
		return fmt.Errorf("subDeviceKey invalid")
	}
	if !alarmSafeIDRe.MatchString(it.AlarmCode) {
		return fmt.Errorf("alarmCode invalid")
	}
	sev := strings.ToUpper(strings.TrimSpace(it.Severity))
	if _, ok := validAlarmSevs[sev]; !ok {
		return fmt.Errorf("severity %q unsupported", it.Severity)
	}
	state := strings.ToUpper(strings.TrimSpace(it.ConditionState))
	if _, ok := validAlarmStates[state]; !ok {
		return fmt.Errorf("conditionState %q unsupported", it.ConditionState)
	}
	if strings.TrimSpace(it.Message) == "" || utf8.RuneCountInString(it.Message) > 512 {
		return fmt.Errorf("message must be 1..512 characters")
	}
	for _, r := range it.Message {
		if unicode.IsControl(r) {
			return fmt.Errorf("message must not contain control characters")
		}
	}
	trigAt, err := ParseRFC3339UTC(it.TriggeredAt)
	if err != nil {
		return fmt.Errorf("triggeredAt: %w", err)
	}
	if state == "CLEARED" {
		if it.ClearedAt == nil || strings.TrimSpace(*it.ClearedAt) == "" {
			return fmt.Errorf("CLEARED alarm requires clearedAt")
		}
		clrAt, err := ParseRFC3339UTC(*it.ClearedAt)
		if err != nil {
			return fmt.Errorf("clearedAt: %w", err)
		}
		if clrAt.Before(trigAt) {
			return fmt.Errorf("clearedAt must not be earlier than triggeredAt")
		}
	} else if it.ClearedAt != nil && strings.TrimSpace(*it.ClearedAt) != "" {
		return fmt.Errorf("ACTIVE alarm must not include clearedAt")
	}
	if len(it.Detail) > MaxLocalAlarmDetailEntries {
		return fmt.Errorf("detail entries exceed %d", MaxLocalAlarmDetailEntries)
	}
	for k, v := range it.Detail {
		if !alarmDetailKeyRe.MatchString(k) {
			return fmt.Errorf("detail key %q invalid", k)
		}
		if _, bad := forbiddenAlarmDetailKeys[strings.ToLower(k)]; bad {
			return fmt.Errorf("detail key %q is a forbidden plaintext secret field", k)
		}
		switch val := v.(type) {
		case nil, bool:
		case string:
			if utf8.RuneCountInString(val) > 256 {
				return fmt.Errorf("detail string %q exceeds 256 runes", k)
			}
			for _, r := range val {
				if unicode.IsControl(r) {
					return fmt.Errorf("detail string %q contains control characters", k)
				}
			}
		case float64:
			if math.IsNaN(val) || math.IsInf(val, 0) {
				return fmt.Errorf("detail number %q must be finite", k)
			}
		case float32:
			if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
				return fmt.Errorf("detail number %q must be finite", k)
			}
		case int, int64, int32, uint, uint64, uint32, json.Number:
		default:
			return fmt.Errorf("detail value %q must be a flat scalar", k)
		}
	}
	if len(it.Detail) > 0 {
		rawDetail, err := json.Marshal(it.Detail)
		if err != nil {
			return fmt.Errorf("marshal detail: %w", err)
		}
		if len(rawDetail) > MaxLocalAlarmDetailBytes {
			return fmt.Errorf("detail JSON exceeds %d bytes", MaxLocalAlarmDetailBytes)
		}
	}
	return nil
}

// Encode validates and marshals LocalAlarmBatchPayload enforcing the <= 64 KiB limit.
func (p LocalAlarmBatchPayload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxLocalAlarmBatchBytes {
		return nil, fmt.Errorf("local alarm batch exceeds %d bytes (got %d)", MaxLocalAlarmBatchBytes, len(raw))
	}
	return raw, nil
}

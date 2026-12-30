package envelope

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxDiscoveryPayloadBytes bounds a single up/edge/discovery batch frame (64 KiB).
	MaxDiscoveryPayloadBytes = 65536
	// MaxDiscoveryItemsPerBatch bounds candidate items per batch.
	MaxDiscoveryItemsPerBatch = 32
	// MaxDiscoveryMetadataBytes bounds serialized metadata object per candidate (4 KiB).
	MaxDiscoveryMetadataBytes = 4096
)

var (
	discoveryFingerprintRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/=-]{0,127}$`)
	discoveryDeviceKeyRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	discoveryMetadataKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	discoveryProtocols     = map[string]struct{}{
		"MODBUS_RTU": {}, "MODBUS_TCP": {}, "DLT645_2007": {}, "HJ212_2017": {}, "MQTT_BRIDGE": {},
		"HTTP_REST": {}, "OPC_UA": {}, "SIEMENS_S7": {}, "BACNET_IP": {}, "RAW_SOCKET": {},
	}
	forbiddenDiscoveryMetaKeys = map[string]struct{}{
		"password": {}, "passwd": {}, "pwd": {}, "pw": {}, "secret": {}, "token": {},
		"accesstoken": {}, "access_token": {}, "apikey": {}, "api_key": {}, "authorization": {},
		"privatekey": {}, "private_key": {}, "bearertoken": {}, "bearer_token": {},
		"hmacsecret": {}, "hmac_secret": {}, "clientsecret": {}, "client_secret": {},
	}
)

// DiscoveryItem represents one controlled discovered sub-device candidate reported on up/edge/discovery.
type DiscoveryItem struct {
	Protocol           string         `json:"protocol"`
	Fingerprint        string         `json:"fingerprint"`
	EndpointHint       string         `json:"endpointHint"`
	SuggestedDeviceKey string         `json:"suggestedDeviceKey"`
	SuggestedName      string         `json:"suggestedName"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// DiscoveryBatchPayload is the wire payload for up/edge/discovery (1..32 items, <= 64 KiB, ADR 0829).
type DiscoveryBatchPayload struct {
	MessageID  string          `json:"messageId"`
	ReportedAt string          `json:"reportedAt"`
	Items      []DiscoveryItem `json:"items"`
}

// Validate enforces all ADR 0829 up/edge/discovery batch invariants and zero-plaintext secret guards.
func (p DiscoveryBatchPayload) Validate() error {
	if err := ValidateUUIDv7(p.MessageID); err != nil {
		return fmt.Errorf("messageId: %w", err)
	}
	if _, err := ParseRFC3339UTC(p.ReportedAt); err != nil {
		return fmt.Errorf("reportedAt: %w", err)
	}
	if len(p.Items) < 1 || len(p.Items) > MaxDiscoveryItemsPerBatch {
		return fmt.Errorf("items count must be in 1..%d", MaxDiscoveryItemsPerBatch)
	}
	for i, it := range p.Items {
		if err := it.Validate(); err != nil {
			return fmt.Errorf("items[%d]: %w", i, err)
		}
	}
	return nil
}

// Validate checks a single discovery candidate item.
func (it DiscoveryItem) Validate() error {
	proto := strings.ToUpper(strings.TrimSpace(it.Protocol))
	if _, ok := discoveryProtocols[proto]; !ok {
		return fmt.Errorf("unsupported protocol %q", it.Protocol)
	}
	if !discoveryFingerprintRe.MatchString(strings.TrimSpace(it.Fingerprint)) {
		return fmt.Errorf("invalid fingerprint %q", it.Fingerprint)
	}
	hint := strings.TrimSpace(it.EndpointHint)
	if hint == "" || utf8.RuneCountInString(hint) > 256 || hasControlRune(hint) {
		return fmt.Errorf("invalid endpointHint")
	}
	if strings.Contains(hint, "://") {
		u, err := url.Parse(hint)
		if err != nil || u.User != nil || strings.Contains(u.Host, "@") {
			return fmt.Errorf("endpointHint must not contain URI userinfo credentials")
		}
	} else if strings.Contains(hint, "@") {
		return fmt.Errorf("endpointHint must not contain '@'")
	}
	if !discoveryDeviceKeyRe.MatchString(strings.TrimSpace(it.SuggestedDeviceKey)) {
		return fmt.Errorf("invalid suggestedDeviceKey %q", it.SuggestedDeviceKey)
	}
	name := strings.TrimSpace(it.SuggestedName)
	if name == "" || utf8.RuneCountInString(name) > 128 || hasControlRune(name) {
		return fmt.Errorf("invalid suggestedName")
	}
	if len(it.Metadata) > 32 {
		return fmt.Errorf("metadata exceeds 32 entries")
	}
	for k, v := range it.Metadata {
		if !discoveryMetadataKeyRe.MatchString(k) {
			return fmt.Errorf("invalid metadata key %q", k)
		}
		if _, bad := forbiddenDiscoveryMetaKeys[strings.ToLower(k)]; bad {
			return fmt.Errorf("metadata key %q is forbidden", k)
		}
		switch val := v.(type) {
		case nil, bool, int, int32, int64, uint, uint32, uint64, float32, float64:
		case string:
			if utf8.RuneCountInString(val) > 256 || hasControlRune(val) {
				return fmt.Errorf("metadata string value invalid for key %q", k)
			}
		default:
			return fmt.Errorf("metadata value for key %q must be a flat scalar", k)
		}
	}
	if len(it.Metadata) > 0 {
		rawMeta, err := json.Marshal(it.Metadata)
		if err != nil || len(rawMeta) > MaxDiscoveryMetadataBytes {
			return fmt.Errorf("metadata exceeds %d bytes", MaxDiscoveryMetadataBytes)
		}
	}
	return nil
}

// Encode validates and marshals DiscoveryBatchPayload, enforcing the <= 64 KiB frame ceiling.
func (p DiscoveryBatchPayload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxDiscoveryPayloadBytes {
		return nil, fmt.Errorf("discovery payload size %d exceeds max %d bytes", len(raw), MaxDiscoveryPayloadBytes)
	}
	return raw, nil
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

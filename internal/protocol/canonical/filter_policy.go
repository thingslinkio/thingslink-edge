package canonical

import (
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

const (
	// FilterPolicyConfigType is the ADR 0828 configType for selective cloud telemetry filtering.
	FilterPolicyConfigType = "EDGE_FILTER_POLICY"
	// FilterPolicySchemaVersion is the frozen L2-A wire schema version.
	FilterPolicySchemaVersion = 1
	// MaxFilterPoliciesPerGateway bounds filter policies per gateway.
	MaxFilterPoliciesPerGateway = 128
	// MaxFilterPolicyPayloadBytes enforces the 64 KiB wire snapshot ceiling.
	MaxFilterPolicyPayloadBytes = 65536
)

var (
	filterModes    = map[string]struct{}{"PASSTHROUGH": {}, "DEADBAND": {}, "WINDOW_AGGREGATE": {}}
	aggregateFuncs = map[string]struct{}{"AVG": {}, "MIN": {}, "MAX": {}, "LAST": {}}
	ratZero        = big.NewRat(0, 1)
	ratHundred     = big.NewRat(100, 1)
)

// FilterPolicy defines one selective cloud telemetry filtering/downsampling policy.
type FilterPolicy struct {
	AggregateFunc        *string `json:"aggregateFunc,omitempty"`
	BypassOnLocalAlarm   bool    `json:"bypassOnLocalAlarm"`
	DeadbandAbs          *string `json:"deadbandAbs,omitempty"`
	DeadbandPercent      *string `json:"deadbandPercent,omitempty"`
	DefinitionVersion    int64   `json:"definitionVersion"`
	Enabled              bool    `json:"enabled"`
	MaxSilenceIntervalMs *int    `json:"maxSilenceIntervalMs,omitempty"`
	MinReportIntervalMs  *int    `json:"minReportIntervalMs,omitempty"`
	Mode                 string  `json:"mode"`
	Name                 string  `json:"name"`
	PolicyID             string  `json:"policyId"`
	PropertyKey          string  `json:"propertyKey"`
	SubDeviceKey         string  `json:"subDeviceKey"`
	WindowSeconds        *int    `json:"windowSeconds,omitempty"`
}

// ValidateAndNormalize checks all ADR 0828 invariants and normalizes decimal strings.
func (p FilterPolicy) ValidateAndNormalize() (FilterPolicy, error) {
	if err := envelope.ValidateUUIDv7(p.PolicyID); err != nil {
		return FilterPolicy{}, fmt.Errorf("policyId: %w", err)
	}
	if p.DefinitionVersion < 1 {
		return FilterPolicy{}, fmt.Errorf("definitionVersion must be positive")
	}
	if err := ValidateRequiredText(p.Name, "name", 128); err != nil {
		return FilterPolicy{}, err
	}
	out := p
	out.Name = strings.TrimSpace(p.Name)

	out.SubDeviceKey = strings.TrimSpace(p.SubDeviceKey)
	if out.SubDeviceKey != "*" {
		if err := ValidateDeviceKey(out.SubDeviceKey, "subDeviceKey"); err != nil {
			return FilterPolicy{}, err
		}
	}
	out.PropertyKey = strings.TrimSpace(p.PropertyKey)
	if out.PropertyKey != "*" {
		if err := ValidatePropertyKey(out.PropertyKey, "propertyKey"); err != nil {
			return FilterPolicy{}, err
		}
	}

	out.Mode = strings.ToUpper(strings.TrimSpace(p.Mode))
	if _, ok := filterModes[out.Mode]; !ok {
		return FilterPolicy{}, fmt.Errorf("invalid mode %q", p.Mode)
	}
	if out.MinReportIntervalMs != nil && (*out.MinReportIntervalMs < 0 || *out.MinReportIntervalMs > 86400000) {
		return FilterPolicy{}, fmt.Errorf("minReportIntervalMs out of range")
	}
	if out.MaxSilenceIntervalMs != nil && (*out.MaxSilenceIntervalMs < 0 || *out.MaxSilenceIntervalMs > 86400000) {
		return FilterPolicy{}, fmt.Errorf("maxSilenceIntervalMs out of range")
	}
	if out.MinReportIntervalMs != nil && out.MaxSilenceIntervalMs != nil &&
		*out.MinReportIntervalMs > 0 && *out.MaxSilenceIntervalMs > 0 &&
		*out.MaxSilenceIntervalMs < *out.MinReportIntervalMs {
		return FilterPolicy{}, fmt.Errorf("maxSilenceIntervalMs must be >= minReportIntervalMs")
	}

	switch out.Mode {
	case "PASSTHROUGH":
		if out.DeadbandAbs != nil || out.DeadbandPercent != nil ||
			out.WindowSeconds != nil || out.AggregateFunc != nil {
			return FilterPolicy{}, fmt.Errorf("PASSTHROUGH must not carry deadband or window parameters")
		}
	case "DEADBAND":
		if out.WindowSeconds != nil || out.AggregateFunc != nil {
			return FilterPolicy{}, fmt.Errorf("DEADBAND must not carry window parameters")
		}
		if out.DeadbandAbs == nil && out.DeadbandPercent == nil {
			return FilterPolicy{}, fmt.Errorf("DEADBAND requires deadbandAbs or deadbandPercent")
		}
		if out.DeadbandAbs != nil {
			norm, err := NormalizeDecimal(*out.DeadbandAbs, MaxDecimalIntegerDigits)
			if err != nil {
				return FilterPolicy{}, fmt.Errorf("deadbandAbs: %w", err)
			}
			r, ok := new(big.Rat).SetString(norm)
			if !ok || r.Cmp(ratZero) <= 0 {
				return FilterPolicy{}, fmt.Errorf("deadbandAbs must be > 0")
			}
			out.DeadbandAbs = &norm
		}
		if out.DeadbandPercent != nil {
			norm, err := NormalizeDecimal(*out.DeadbandPercent, MaxDecimalIntegerDigits)
			if err != nil {
				return FilterPolicy{}, fmt.Errorf("deadbandPercent: %w", err)
			}
			r, ok := new(big.Rat).SetString(norm)
			if !ok || r.Cmp(ratZero) <= 0 || r.Cmp(ratHundred) > 0 {
				return FilterPolicy{}, fmt.Errorf("deadbandPercent must be in (0, 100]")
			}
			out.DeadbandPercent = &norm
		}
	case "WINDOW_AGGREGATE":
		if out.DeadbandAbs != nil || out.DeadbandPercent != nil {
			return FilterPolicy{}, fmt.Errorf("WINDOW_AGGREGATE must not carry deadband parameters")
		}
		if out.WindowSeconds == nil || *out.WindowSeconds < 1 || *out.WindowSeconds > 3600 {
			return FilterPolicy{}, fmt.Errorf("WINDOW_AGGREGATE windowSeconds must be in 1..3600")
		}
		if out.AggregateFunc == nil {
			return FilterPolicy{}, fmt.Errorf("WINDOW_AGGREGATE requires aggregateFunc")
		}
		fn := strings.ToUpper(strings.TrimSpace(*out.AggregateFunc))
		if _, ok := aggregateFuncs[fn]; !ok {
			return FilterPolicy{}, fmt.Errorf("invalid aggregateFunc %q", *out.AggregateFunc)
		}
		out.AggregateFunc = &fn
	}
	return out, nil
}

// FilterPolicyDigestInput builds the canonical JSON digest input byte-identical to Java EdgeFilterPolicyConfig.
func FilterPolicyDigestInput(version int64, policies []FilterPolicy) (string, error) {
	if version < 1 {
		return "", fmt.Errorf("deployment version must be positive")
	}
	ordered, err := sortFilterPolicies(policies)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(256 + len(ordered)*256)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, FilterPolicyConfigType)
	b.WriteString(`,"policies":[`)
	for i, p := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendFilterPolicy(&b, p)
	}
	b.WriteString(`],"schemaVersion":`)
	b.WriteString(strconv.Itoa(FilterPolicySchemaVersion))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	return b.String(), nil
}

// FilterPolicyDigest computes "sha256:<64 hex>" byte-identical to Java EdgeFilterPolicyConfig.digest.
func FilterPolicyDigest(version int64, policies []FilterPolicy) (string, error) {
	input, err := FilterPolicyDigestInput(version, policies)
	if err != nil {
		return "", err
	}
	return SHA256Digest(input), nil
}

// FilterPolicyPayloadJSON builds the canonical wire JSON with digest injected in sorted key order.
func FilterPolicyPayloadJSON(version int64, digest string, policies []FilterPolicy) (string, error) {
	if err := RequireValidFilterPolicies(version, digest, policies); err != nil {
		return "", err
	}
	ordered, err := sortFilterPolicies(policies)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(320 + len(ordered)*256)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, FilterPolicyConfigType)
	b.WriteString(`,"digest":`)
	appendQuotedString(&b, digest)
	b.WriteString(`,"policies":[`)
	for i, p := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendFilterPolicy(&b, p)
	}
	b.WriteString(`],"schemaVersion":`)
	b.WriteString(strconv.Itoa(FilterPolicySchemaVersion))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	res := b.String()
	if len(res) > MaxFilterPolicyPayloadBytes {
		return "", fmt.Errorf("EDGE_FILTER_POLICY payload size %d exceeds %d bytes", len(res), MaxFilterPolicyPayloadBytes)
	}
	return res, nil
}

// RequireValidFilterPolicies verifies policy invariants, canonical digest equality, and 64 KiB cap.
func RequireValidFilterPolicies(version int64, digest string, policies []FilterPolicy) error {
	input, err := FilterPolicyDigestInput(version, policies)
	if err != nil {
		return err
	}
	expected := SHA256Digest(input)
	if digest != expected {
		return fmt.Errorf("CONFIG_DIGEST_MISMATCH: expected %s, got %s", expected, digest)
	}
	if len(input)+12+len(digest) > MaxFilterPolicyPayloadBytes {
		return fmt.Errorf("EDGE_FILTER_POLICY payload exceeds %d bytes", MaxFilterPolicyPayloadBytes)
	}
	return nil
}

func sortFilterPolicies(policies []FilterPolicy) ([]FilterPolicy, error) {
	if len(policies) > MaxFilterPoliciesPerGateway {
		return nil, fmt.Errorf("max %d filter policies per gateway, got %d", MaxFilterPoliciesPerGateway, len(policies))
	}
	ordered := make([]FilterPolicy, len(policies))
	for i, p := range policies {
		valid, err := p.ValidateAndNormalize()
		if err != nil {
			return nil, fmt.Errorf("policy[%d]: %w", i, err)
		}
		ordered[i] = valid
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].PolicyID < ordered[j].PolicyID
	})
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].PolicyID == ordered[i].PolicyID {
			return nil, fmt.Errorf("duplicate policyId: %s", ordered[i].PolicyID)
		}
	}
	return ordered, nil
}

func appendFilterPolicy(b *strings.Builder, p FilterPolicy) {
	b.WriteByte('{')
	first := true
	if p.AggregateFunc != nil {
		b.WriteString(`"aggregateFunc":`)
		appendQuotedString(b, *p.AggregateFunc)
		first = false
	}
	if !first {
		b.WriteByte(',')
	}
	b.WriteString(`"bypassOnLocalAlarm":`)
	if p.BypassOnLocalAlarm {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	if p.DeadbandAbs != nil {
		b.WriteString(`,"deadbandAbs":`)
		appendQuotedString(b, *p.DeadbandAbs)
	}
	if p.DeadbandPercent != nil {
		b.WriteString(`,"deadbandPercent":`)
		appendQuotedString(b, *p.DeadbandPercent)
	}
	b.WriteString(`,"definitionVersion":`)
	b.WriteString(strconv.FormatInt(p.DefinitionVersion, 10))
	b.WriteString(`,"enabled":`)
	if p.Enabled {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	if p.MaxSilenceIntervalMs != nil {
		b.WriteString(`,"maxSilenceIntervalMs":`)
		b.WriteString(strconv.Itoa(*p.MaxSilenceIntervalMs))
	}
	if p.MinReportIntervalMs != nil {
		b.WriteString(`,"minReportIntervalMs":`)
		b.WriteString(strconv.Itoa(*p.MinReportIntervalMs))
	}
	b.WriteString(`,"mode":`)
	appendQuotedString(b, p.Mode)
	b.WriteString(`,"name":`)
	appendQuotedString(b, p.Name)
	b.WriteString(`,"policyId":`)
	appendQuotedString(b, p.PolicyID)
	b.WriteString(`,"propertyKey":`)
	appendQuotedString(b, p.PropertyKey)
	b.WriteString(`,"subDeviceKey":`)
	appendQuotedString(b, p.SubDeviceKey)
	if p.WindowSeconds != nil {
		b.WriteString(`,"windowSeconds":`)
		b.WriteString(strconv.Itoa(*p.WindowSeconds))
	}
	b.WriteByte('}')
}

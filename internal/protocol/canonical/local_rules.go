package canonical

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

const (
	// LocalRulesConfigType is the ADR 0827 configType for deterministic declarative edge local rules.
	LocalRulesConfigType = "EDGE_LOCAL_RULES"
	// LocalRulesSchemaVersion is the frozen L1 wire schema version.
	LocalRulesSchemaVersion = 1
	// MaxEdgeLocalRules bounds rules per gateway to protect constrained embedded hardware.
	MaxEdgeLocalRules = 64
	// MaxEdgeRuleConditions bounds conditions per rule.
	MaxEdgeRuleConditions = 8
	// MaxEdgeRuleActions bounds actions per rule.
	MaxEdgeRuleActions = 4
)

var (
	ruleConditionLogics = map[string]struct{}{"ALL": {}, "ANY": {}}
	ruleOperators       = map[string]struct{}{"EQ": {}, "NEQ": {}, "GT": {}, "GTE": {}, "LT": {}, "LTE": {}}
	ruleValueTypes      = map[string]struct{}{"NUMBER": {}, "BOOLEAN": {}, "STRING": {}}
	ruleActionTypes     = map[string]struct{}{"MODBUS_RTU_WRITE": {}, "EMIT_LOCAL_ALARM": {}}
	ruleAlarmSeverities = map[string]struct{}{"INFO": {}, "WARN": {}, "CRITICAL": {}}
)

// LocalRuleCondition defines a single deterministic predicate on a sub-device property.
type LocalRuleCondition struct {
	SourceSubDeviceKey string `json:"sourceSubDeviceKey"`
	PropertyKey        string `json:"propertyKey"`
	Operator           string `json:"operator"`
	ValueType          string `json:"valueType"`
	Threshold          string `json:"threshold"`
}

// LocalRuleAction defines a closed-set deterministic local edge action (MODBUS_RTU_WRITE or EMIT_LOCAL_ALARM).
type LocalRuleAction struct {
	ActionType string `json:"actionType"`

	// MODBUS_RTU_WRITE fields (frozen by Cloud against authoritative dev_topo).
	TargetSubDeviceKey *string `json:"targetSubDeviceKey,omitempty"`
	SlaveAddress       *int    `json:"slaveAddress,omitempty"`
	FunctionCode       *string `json:"functionCode,omitempty"`
	RegisterAddress    *int    `json:"registerAddress,omitempty"`
	Quantity           *int    `json:"quantity,omitempty"`
	RegisterValue      *int    `json:"registerValue,omitempty"`
	CoilValues         []int   `json:"coilValues,omitempty"`
	RegisterValues     []int   `json:"registerValues,omitempty"`

	// EMIT_LOCAL_ALARM fields.
	Severity        *string `json:"severity,omitempty"`
	AlarmCode       *string `json:"alarmCode,omitempty"`
	MessageTemplate *string `json:"messageTemplate,omitempty"`
}

// LocalRule represents a single ADR 0827 declarative local edge rule.
type LocalRule struct {
	RuleID            string               `json:"ruleId"`
	DefinitionVersion int64                `json:"definitionVersion"`
	Name              string               `json:"name"`
	Enabled           bool                 `json:"enabled"`
	ConditionLogic    string               `json:"conditionLogic"`
	Conditions        []LocalRuleCondition `json:"conditions"`
	DurationSeconds   int                  `json:"durationSeconds"`
	CooldownSeconds   int                  `json:"cooldownSeconds"`
	Actions           []LocalRuleAction    `json:"actions"`
}

// ValidateAndNormalize checks all ADR 0827 invariants on a rule and normalizes numeric thresholds.
func (r LocalRule) ValidateAndNormalize() (LocalRule, error) {
	if err := envelope.ValidateUUIDv7(r.RuleID); err != nil {
		return LocalRule{}, fmt.Errorf("invalid ruleId: %w", err)
	}
	if r.DefinitionVersion < 1 {
		return LocalRule{}, fmt.Errorf("definitionVersion must be positive")
	}
	if err := ValidateRequiredText(r.Name, "name", 128); err != nil {
		return LocalRule{}, err
	}
	if _, ok := ruleConditionLogics[r.ConditionLogic]; !ok {
		return LocalRule{}, fmt.Errorf("invalid conditionLogic: %q", r.ConditionLogic)
	}
	if len(r.Conditions) < 1 || len(r.Conditions) > MaxEdgeRuleConditions {
		return LocalRule{}, fmt.Errorf("conditions count must be in 1..%d", MaxEdgeRuleConditions)
	}
	if r.DurationSeconds < 0 || r.DurationSeconds > 86400 {
		return LocalRule{}, fmt.Errorf("durationSeconds must be in 0..86400")
	}
	if r.CooldownSeconds < 0 || r.CooldownSeconds > 86400 {
		return LocalRule{}, fmt.Errorf("cooldownSeconds must be in 0..86400")
	}
	if len(r.Actions) < 1 || len(r.Actions) > MaxEdgeRuleActions {
		return LocalRule{}, fmt.Errorf("actions count must be in 1..%d", MaxEdgeRuleActions)
	}

	normConds := make([]LocalRuleCondition, len(r.Conditions))
	for i, c := range r.Conditions {
		nc, err := validateCondition(c)
		if err != nil {
			return LocalRule{}, fmt.Errorf("condition[%d]: %w", i, err)
		}
		normConds[i] = nc
	}

	normActions := make([]LocalRuleAction, len(r.Actions))
	for i, a := range r.Actions {
		na, err := validateAction(a)
		if err != nil {
			return LocalRule{}, fmt.Errorf("action[%d]: %w", i, err)
		}
		normActions[i] = na
	}

	out := r
	out.Conditions = normConds
	out.Actions = normActions
	return out, nil
}

func validateCondition(c LocalRuleCondition) (LocalRuleCondition, error) {
	if err := ValidateDeviceKey(c.SourceSubDeviceKey, "sourceSubDeviceKey"); err != nil {
		return LocalRuleCondition{}, err
	}
	if err := ValidatePropertyKey(c.PropertyKey, "propertyKey"); err != nil {
		return LocalRuleCondition{}, err
	}
	if _, ok := ruleOperators[c.Operator]; !ok {
		return LocalRuleCondition{}, fmt.Errorf("invalid operator: %q", c.Operator)
	}
	if _, ok := ruleValueTypes[c.ValueType]; !ok {
		return LocalRuleCondition{}, fmt.Errorf("invalid valueType: %q", c.ValueType)
	}
	out := c
	switch c.ValueType {
	case "NUMBER":
		norm, err := NormalizeDecimal(c.Threshold, MaxDecimalIntegerDigits)
		if err != nil {
			return LocalRuleCondition{}, fmt.Errorf("invalid numeric threshold: %w", err)
		}
		out.Threshold = norm
	case "BOOLEAN":
		if c.Operator != "EQ" && c.Operator != "NEQ" {
			return LocalRuleCondition{}, fmt.Errorf("BOOLEAN condition only supports EQ/NEQ")
		}
		if c.Threshold != "true" && c.Threshold != "false" {
			return LocalRuleCondition{}, fmt.Errorf("BOOLEAN threshold must be 'true' or 'false'")
		}
	case "STRING":
		if c.Operator != "EQ" && c.Operator != "NEQ" {
			return LocalRuleCondition{}, fmt.Errorf("STRING condition only supports EQ/NEQ")
		}
		if err := ValidateRequiredText(c.Threshold, "threshold", 128); err != nil {
			return LocalRuleCondition{}, err
		}
	}
	return out, nil
}

func validateAction(a LocalRuleAction) (LocalRuleAction, error) {
	if _, ok := ruleActionTypes[a.ActionType]; !ok {
		return LocalRuleAction{}, fmt.Errorf("unsupported actionType: %q", a.ActionType)
	}
	out := a
	switch a.ActionType {
	case "MODBUS_RTU_WRITE":
		if a.Severity != nil || a.AlarmCode != nil || a.MessageTemplate != nil {
			return LocalRuleAction{}, fmt.Errorf("MODBUS_RTU_WRITE must not carry alarm fields")
		}
		if a.TargetSubDeviceKey == nil {
			return LocalRuleAction{}, fmt.Errorf("targetSubDeviceKey is required")
		}
		if err := ValidateDeviceKey(*a.TargetSubDeviceKey, "targetSubDeviceKey"); err != nil {
			return LocalRuleAction{}, err
		}
		if a.SlaveAddress == nil || *a.SlaveAddress < 1 || *a.SlaveAddress > 255 {
			return LocalRuleAction{}, fmt.Errorf("slaveAddress must be in 1..255")
		}
		if a.FunctionCode == nil {
			return LocalRuleAction{}, fmt.Errorf("functionCode is required")
		}
		if _, ok := modbusWriteFCs[*a.FunctionCode]; !ok {
			return LocalRuleAction{}, fmt.Errorf("functionCode must be write FC (05/06/0F/10)")
		}
		if a.RegisterAddress == nil || *a.RegisterAddress < 0 || *a.RegisterAddress > 65535 ||
			a.Quantity == nil || *a.Quantity < 1 || *a.Quantity > 125 ||
			*a.RegisterAddress+*a.Quantity > 65536 {
			return LocalRuleAction{}, fmt.Errorf("register range out of bounds")
		}
		switch *a.FunctionCode {
		case "05":
			if *a.Quantity != 1 || a.RegisterValue == nil || (*a.RegisterValue != 0 && *a.RegisterValue != 65280) ||
				a.CoilValues != nil || a.RegisterValues != nil {
				return LocalRuleAction{}, fmt.Errorf("FC 05 requires quantity=1 and registerValue in {0, 65280}")
			}
		case "06":
			if *a.Quantity != 1 || a.RegisterValue == nil || *a.RegisterValue < 0 || *a.RegisterValue > 65535 ||
				a.CoilValues != nil || a.RegisterValues != nil {
				return LocalRuleAction{}, fmt.Errorf("FC 06 requires quantity=1 and registerValue in 0..65535")
			}
		case "0F":
			if a.RegisterValue != nil || a.RegisterValues != nil || len(a.CoilValues) == 0 ||
				len(a.CoilValues) > 125 || len(a.CoilValues) != *a.Quantity {
				return LocalRuleAction{}, fmt.Errorf("FC 0F requires coilValues matching quantity")
			}
			for _, v := range a.CoilValues {
				if v != 0 && v != 1 {
					return LocalRuleAction{}, fmt.Errorf("FC 0F coil values must be 0 or 1")
				}
			}
			out.CoilValues = append([]int(nil), a.CoilValues...)
		case "10":
			if a.RegisterValue != nil || a.CoilValues != nil || len(a.RegisterValues) == 0 ||
				len(a.RegisterValues) > 123 || len(a.RegisterValues) != *a.Quantity {
				return LocalRuleAction{}, fmt.Errorf("FC 10 requires registerValues matching quantity")
			}
			for _, v := range a.RegisterValues {
				if v < 0 || v > 65535 {
					return LocalRuleAction{}, fmt.Errorf("FC 10 register values must be in 0..65535")
				}
			}
			out.RegisterValues = append([]int(nil), a.RegisterValues...)
		}
	case "EMIT_LOCAL_ALARM":
		if a.TargetSubDeviceKey != nil || a.SlaveAddress != nil || a.FunctionCode != nil ||
			a.RegisterAddress != nil || a.Quantity != nil || a.RegisterValue != nil ||
			a.CoilValues != nil || a.RegisterValues != nil {
			return LocalRuleAction{}, fmt.Errorf("EMIT_LOCAL_ALARM must not carry modbus fields")
		}
		if a.Severity == nil {
			return LocalRuleAction{}, fmt.Errorf("severity is required")
		}
		if _, ok := ruleAlarmSeverities[*a.Severity]; !ok {
			return LocalRuleAction{}, fmt.Errorf("invalid severity: %q", *a.Severity)
		}
		if a.AlarmCode == nil || !alarmCodeRe.MatchString(*a.AlarmCode) {
			return LocalRuleAction{}, fmt.Errorf("alarmCode must match ^[A-Z0-9][A-Z0-9_-]{0,63}$")
		}
		if a.MessageTemplate == nil {
			return LocalRuleAction{}, fmt.Errorf("messageTemplate is required")
		}
		if err := ValidateRequiredText(*a.MessageTemplate, "messageTemplate", 256); err != nil {
			return LocalRuleAction{}, err
		}
	}
	return out, nil
}

// LocalRulesDigestInput builds the ADR 0827 deterministic canonical JSON input (keys sorted alphabetically).
func LocalRulesDigestInput(version int64, rules []LocalRule) (string, error) {
	if version < 1 {
		return "", fmt.Errorf("deployment version must be positive")
	}
	ordered, err := sortLocalRules(rules)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(256 + len(ordered)*256)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, LocalRulesConfigType)
	b.WriteString(`,"rules":[`)
	for i, rule := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendLocalRule(&b, rule)
	}
	b.WriteString(`],"schemaVersion":`)
	b.WriteString(strconv.Itoa(LocalRulesSchemaVersion))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	return b.String(), nil
}

// LocalRulesDigest returns "sha256:<64 hex>" for the given EDGE_LOCAL_RULES snapshot.
func LocalRulesDigest(version int64, rules []LocalRule) (string, error) {
	input, err := LocalRulesDigestInput(version, rules)
	if err != nil {
		return "", err
	}
	return SHA256Digest(input), nil
}

// LocalRulesPayloadJSON validates digest and produces the exact down/config wire payload JSON:
// {"configType":"EDGE_LOCAL_RULES","digest":"sha256:...","rules":[...],"schemaVersion":1,"version":N}.
func LocalRulesPayloadJSON(version int64, digest string, rules []LocalRule) (string, error) {
	expected, err := LocalRulesDigest(version, rules)
	if err != nil {
		return "", err
	}
	if digest != expected {
		return "", fmt.Errorf("CONFIG_DIGEST_MISMATCH: expected %s, got %s", expected, digest)
	}
	ordered, err := sortLocalRules(rules)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(320 + len(ordered)*256)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, LocalRulesConfigType)
	b.WriteString(`,"digest":`)
	appendQuotedString(&b, digest)
	b.WriteString(`,"rules":[`)
	for i, rule := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendLocalRule(&b, rule)
	}
	b.WriteString(`],"schemaVersion":`)
	b.WriteString(strconv.Itoa(LocalRulesSchemaVersion))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	return b.String(), nil
}

// RequireValidLocalRules validates all rule invariants and verifies digest equality.
func RequireValidLocalRules(version int64, digest string, rules []LocalRule) error {
	expected, err := LocalRulesDigest(version, rules)
	if err != nil {
		return err
	}
	if digest != expected {
		return fmt.Errorf("CONFIG_DIGEST_MISMATCH: expected %s, got %s", expected, digest)
	}
	return nil
}

func sortLocalRules(rules []LocalRule) ([]LocalRule, error) {
	if len(rules) > MaxEdgeLocalRules {
		return nil, fmt.Errorf("RULE_LIMIT_EXCEEDED: max %d rules per gateway, got %d", MaxEdgeLocalRules, len(rules))
	}
	ordered := make([]LocalRule, len(rules))
	for i, rule := range rules {
		valid, err := rule.ValidateAndNormalize()
		if err != nil {
			return nil, fmt.Errorf("rule[%d]: %w", i, err)
		}
		ordered[i] = valid
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].RuleID < ordered[j].RuleID
	})
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].RuleID == ordered[i].RuleID {
			return nil, fmt.Errorf("duplicate ruleId: %s", ordered[i].RuleID)
		}
	}
	return ordered, nil
}

func appendLocalRule(b *strings.Builder, r LocalRule) {
	b.WriteString(`{"actions":[`)
	for i, a := range r.Actions {
		if i > 0 {
			b.WriteByte(',')
		}
		appendLocalRuleAction(b, a)
	}
	b.WriteString(`],"conditionLogic":`)
	appendQuotedString(b, r.ConditionLogic)
	b.WriteString(`,"conditions":[`)
	for i, c := range r.Conditions {
		if i > 0 {
			b.WriteByte(',')
		}
		appendLocalRuleCondition(b, c)
	}
	b.WriteString(`],"cooldownSeconds":`)
	b.WriteString(strconv.Itoa(r.CooldownSeconds))
	b.WriteString(`,"definitionVersion":`)
	b.WriteString(strconv.FormatInt(r.DefinitionVersion, 10))
	b.WriteString(`,"durationSeconds":`)
	b.WriteString(strconv.Itoa(r.DurationSeconds))
	b.WriteString(`,"enabled":`)
	if r.Enabled {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString(`,"name":`)
	appendQuotedString(b, r.Name)
	b.WriteString(`,"ruleId":`)
	appendQuotedString(b, r.RuleID)
	b.WriteByte('}')
}

func appendLocalRuleCondition(b *strings.Builder, c LocalRuleCondition) {
	b.WriteString(`{"operator":`)
	appendQuotedString(b, c.Operator)
	b.WriteString(`,"propertyKey":`)
	appendQuotedString(b, c.PropertyKey)
	b.WriteString(`,"sourceSubDeviceKey":`)
	appendQuotedString(b, c.SourceSubDeviceKey)
	b.WriteString(`,"threshold":`)
	appendQuotedString(b, c.Threshold)
	b.WriteString(`,"valueType":`)
	appendQuotedString(b, c.ValueType)
	b.WriteByte('}')
}

func appendLocalRuleAction(b *strings.Builder, a LocalRuleAction) {
	b.WriteString(`{"actionType":`)
	appendQuotedString(b, a.ActionType)
	if a.AlarmCode != nil {
		b.WriteString(`,"alarmCode":`)
		appendQuotedString(b, *a.AlarmCode)
	}
	if a.CoilValues != nil {
		b.WriteString(`,"coilValues":[`)
		for i, v := range a.CoilValues {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(v))
		}
		b.WriteByte(']')
	}
	if a.FunctionCode != nil {
		b.WriteString(`,"functionCode":`)
		appendQuotedString(b, *a.FunctionCode)
	}
	if a.MessageTemplate != nil {
		b.WriteString(`,"messageTemplate":`)
		appendQuotedString(b, *a.MessageTemplate)
	}
	if a.Quantity != nil {
		b.WriteString(`,"quantity":`)
		b.WriteString(strconv.Itoa(*a.Quantity))
	}
	if a.RegisterAddress != nil {
		b.WriteString(`,"registerAddress":`)
		b.WriteString(strconv.Itoa(*a.RegisterAddress))
	}
	if a.RegisterValue != nil {
		b.WriteString(`,"registerValue":`)
		b.WriteString(strconv.Itoa(*a.RegisterValue))
	}
	if a.RegisterValues != nil {
		b.WriteString(`,"registerValues":[`)
		for i, v := range a.RegisterValues {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(v))
		}
		b.WriteByte(']')
	}
	if a.Severity != nil {
		b.WriteString(`,"severity":`)
		appendQuotedString(b, *a.Severity)
	}
	if a.SlaveAddress != nil {
		b.WriteString(`,"slaveAddress":`)
		b.WriteString(strconv.Itoa(*a.SlaveAddress))
	}
	if a.TargetSubDeviceKey != nil {
		b.WriteString(`,"targetSubDeviceKey":`)
		appendQuotedString(b, *a.TargetSubDeviceKey)
	}
	b.WriteByte('}')
}

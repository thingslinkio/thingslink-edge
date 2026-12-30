package canonical

import (
	"fmt"
	"strings"
	"testing"
)

func TestLocalRulesDeterministicDigestAndOrder(t *testing.T) {
	ruleA := LocalRule{
		RuleID:            "01920000-0000-7000-8000-000000000010",
		DefinitionVersion: 2,
		Name:              "棚内高温紧急开启排风",
		Enabled:           true,
		ConditionLogic:    "ALL",
		Conditions: []LocalRuleCondition{
			{
				SourceSubDeviceKey: "sensor-01",
				PropertyKey:        "temperature",
				Operator:           "GT",
				ValueType:          "NUMBER",
				Threshold:          "38.50", // normalizes to "38.5"
			},
		},
		DurationSeconds: 10,
		CooldownSeconds: 300,
		Actions: []LocalRuleAction{
			{
				ActionType:         "MODBUS_RTU_WRITE",
				TargetSubDeviceKey: strPtr("relay-01"),
				SlaveAddress:       intPtr(2),
				FunctionCode:       strPtr("05"),
				RegisterAddress:    intPtr(0),
				Quantity:           intPtr(1),
				RegisterValue:      intPtr(65280),
			},
			{
				ActionType:      "EMIT_LOCAL_ALARM",
				Severity:        strPtr("CRITICAL"),
				AlarmCode:       strPtr("LOCAL_OVER_TEMP"),
				MessageTemplate: strPtr("断网本地保护触发：温度超限已开启排风"),
			},
		},
	}
	ruleB := LocalRule{
		RuleID:            "01920000-0000-7000-8000-000000000020",
		DefinitionVersion: 1,
		Name:              "门磁打开本地告警",
		Enabled:           true,
		ConditionLogic:    "ANY",
		Conditions: []LocalRuleCondition{
			{
				SourceSubDeviceKey: "door-01",
				PropertyKey:        "opened",
				Operator:           "EQ",
				ValueType:          "BOOLEAN",
				Threshold:          "true",
			},
		},
		DurationSeconds: 0,
		CooldownSeconds: 60,
		Actions: []LocalRuleAction{
			{
				ActionType:      "EMIT_LOCAL_ALARM",
				Severity:        strPtr("WARN"),
				AlarmCode:       strPtr("DOOR_OPENED"),
				MessageTemplate: strPtr("机房门已打开"),
			},
		},
	}

	const (
		javaGoldenV12Digest      = "sha256:6823ddc4a8e8f1b249b62ede128066d2219c285457bfe15cab992a1dde229166"
		javaGoldenV13EmptyDigest = "sha256:c85c7350ed470dba3f4d6a8e7af80c6a0cb3f5886b6afbbd69093409b4af229f"
	)

	d1, err := LocalRulesDigest(12, []LocalRule{ruleA, ruleB})
	if err != nil {
		t.Fatalf("LocalRulesDigest(A, B) failed: %v", err)
	}
	d2, err := LocalRulesDigest(12, []LocalRule{ruleB, ruleA})
	if err != nil {
		t.Fatalf("LocalRulesDigest(B, A) failed: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("digest must be invariant to input rule ordering: %s != %s", d1, d2)
	}
	if d1 != javaGoldenV12Digest {
		t.Fatalf("cross-language EDGE_LOCAL_RULES v12 digest mismatch: got %s, want %s", d1, javaGoldenV12Digest)
	}
	if err := RequireValidLocalRules(12, d1, []LocalRule{ruleA, ruleB}); err != nil {
		t.Fatalf("RequireValidLocalRules failed: %v", err)
	}
	payloadJSON, err := LocalRulesPayloadJSON(12, d1, []LocalRule{ruleB, ruleA})
	if err != nil {
		t.Fatalf("LocalRulesPayloadJSON failed: %v", err)
	}
	if !strings.Contains(payloadJSON, `"digest":"`+d1+`"`) || !strings.Contains(payloadJSON, `"schemaVersion":1,"version":12`) {
		t.Fatalf("unexpected LocalRulesPayloadJSON: %s", payloadJSON)
	}
	if err := RequireValidLocalRules(12, "sha256:"+strings.Repeat("a", 64), []LocalRule{ruleA, ruleB}); err == nil {
		t.Fatal("expected mismatched digest to fail")
	}

	// Empty set is valid (clears all local rules on the edge node).
	emptyDigest, err := LocalRulesDigest(13, nil)
	if err != nil {
		t.Fatalf("empty local rules digest failed: %v", err)
	}
	if emptyDigest != javaGoldenV13EmptyDigest {
		t.Fatalf("cross-language EDGE_LOCAL_RULES v13 empty digest mismatch: got %s, want %s", emptyDigest, javaGoldenV13EmptyDigest)
	}
	if err := ValidateDigestFormat(emptyDigest); err != nil {
		t.Fatalf("invalid digest format: %v", err)
	}
}

func TestLocalRulesRejectsLimitsAndMixedActionFields(t *testing.T) {
	var tooMany []LocalRule
	for i := 0; i < MaxEdgeLocalRules+1; i++ {
		tooMany = append(tooMany, LocalRule{
			RuleID:            fmt.Sprintf("01920000-0000-7000-8000-%012d", i+1),
			DefinitionVersion: 1,
			Name:              "r",
			Enabled:           true,
			ConditionLogic:    "ALL",
			Conditions: []LocalRuleCondition{
				{SourceSubDeviceKey: "s1", PropertyKey: "p1", Operator: "EQ", ValueType: "BOOLEAN", Threshold: "true"},
			},
			Actions: []LocalRuleAction{
				{ActionType: "EMIT_LOCAL_ALARM", Severity: strPtr("INFO"), AlarmCode: strPtr("A1"), MessageTemplate: strPtr("ok")},
			},
		})
	}
	if _, err := LocalRulesDigest(1, tooMany); err == nil {
		t.Fatal("expected > 64 rules to be rejected")
	}

	mixed := LocalRule{
		RuleID:            "01920000-0000-7000-8000-000000000099",
		DefinitionVersion: 1,
		Name:              "mixed",
		Enabled:           true,
		ConditionLogic:    "ALL",
		Conditions: []LocalRuleCondition{
			{SourceSubDeviceKey: "s1", PropertyKey: "p1", Operator: "GT", ValueType: "BOOLEAN", Threshold: "true"},
		},
		Actions: []LocalRuleAction{
			{ActionType: "EMIT_LOCAL_ALARM", Severity: strPtr("INFO"), AlarmCode: strPtr("A1"), MessageTemplate: strPtr("ok")},
		},
	}
	if _, err := mixed.ValidateAndNormalize(); err == nil {
		t.Fatal("expected GT operator on BOOLEAN condition to be rejected")
	}
}

package envelope

import (
	"fmt"
	"strings"
)

const (
	// TopicPrefix is the frozen ThingsLink MQTT v1 namespace root.
	TopicPrefix = "tc/v1"

	// Uplink topic suffixes.
	TopicUpBatchReport        = "up/batch/report"
	TopicUpBatchBackfill      = "up/batch/backfill"
	TopicUpConfigReply        = "up/config/reply"
	TopicUpEdgeStatus         = "up/edge/status"
	TopicUpEdgeRuleExecutions = "up/edge/rule-executions"
	TopicUpEdgeDiscovery      = "up/edge/discovery"
	TopicUpEdgeAlarms         = "up/edge/alarms"
	TopicUpTimeRequest        = "up/time/request"
	TopicUpUplinkReceiptQuery = "up/uplink/receipt/query"
	TopicUpPropertySetReply   = "up/property/set/reply"

	// Downlink topic suffixes & wildcards.
	TopicDownWildcard      = "down/#"
	TopicDownTimeReply     = "down/time/reply"
	TopicDownUplinkReceipt = "down/uplink/receipt"
	TopicDownConfig        = "down/config"
	TopicDownPropertySet   = "down/property/set"
	TopicDownCommandPrefix = "down/command/"
)

// BuildTopic constructs a full ThingsLink MQTT topic: tc/v1/{projectKey}/{gatewayKey}/{suffix}.
func BuildTopic(projectKey, gatewayKey, suffix string) string {
	return TopicPrefix + "/" + projectKey + "/" + gatewayKey + "/" + strings.TrimPrefix(suffix, "/")
}

// BuildCommandReplySuffix constructs up/command/{commandId}/reply.
func BuildCommandReplySuffix(commandID string) string {
	return "up/command/" + commandID + "/reply"
}

// ParseDownlinkTopic strips tc/v1/{projectKey}/{gatewayKey}/ and returns the relative suffix.
// For down/command/{commandId}, commandID is also populated.
func ParseDownlinkTopic(projectKey, gatewayKey, fullTopic string) (suffix string, commandID string, ok bool) {
	prefix := TopicPrefix + "/" + projectKey + "/" + gatewayKey + "/"
	if !strings.HasPrefix(fullTopic, prefix) {
		return "", "", false
	}
	suffix = strings.TrimPrefix(fullTopic, prefix)
	if !strings.HasPrefix(suffix, "down/") {
		return "", "", false
	}
	if strings.HasPrefix(suffix, TopicDownCommandPrefix) {
		id := strings.TrimPrefix(suffix, TopicDownCommandPrefix)
		if id == "" || strings.Contains(id, "/") {
			return "", "", false
		}
		return suffix, id, true
	}
	return suffix, "", true
}

// SyncManifestPath returns the frozen HTTPS access-plane sync-manifest path.
func SyncManifestPath() string {
	return "/device-access/v1/edge/sync-manifest"
}

// TopologySnapshotPath returns the frozen HTTPS access-plane topology & local credential hash snapshot path.
func TopologySnapshotPath() string {
	return "/device-access/v1/edge/snapshots/topology"
}

// ThingModelsSnapshotPath returns the frozen HTTPS access-plane immutable thing-models snapshot path.
func ThingModelsSnapshotPath() string {
	return "/device-access/v1/edge/snapshots/thing-models"
}

// ShadowsSnapshotPath returns the frozen HTTPS access-plane desired shadows snapshot path.
func ShadowsSnapshotPath() string {
	return "/device-access/v1/edge/snapshots/shadows"
}

// BackfillBatchPath returns the frozen HTTPS access-plane compressed backfill batch path.
func BackfillBatchPath() string {
	return "/device-access/v1/edge/backfill/batch"
}

// ValidateTopicKey validates a projectKey or gatewayKey segment used in MQTT topics.
func ValidateTopicKey(value, field string) error {
	if value == "" || len(value) > 64 {
		return fmt.Errorf("%s must be 1..64 characters", field)
	}
	if strings.ContainsAny(value, "/+# \t\r\n") {
		return fmt.Errorf("%s contains forbidden MQTT topic characters", field)
	}
	return nil
}

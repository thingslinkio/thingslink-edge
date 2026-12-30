package envelope

import (
	"strings"
	"testing"
)

func TestDiscoveryBatchPayloadValidationAndEncoding(t *testing.T) {
	valid := DiscoveryBatchPayload{
		MessageID:  "01944000-0000-7000-8000-000000000011",
		ReportedAt: "2026-12-30T03:00:00Z",
		Items: []DiscoveryItem{{
			Protocol:           "BACNET_IP",
			Fingerprint:        "bacnet:1001:192.168.10.40",
			EndpointHint:       "192.168.10.40:47808",
			SuggestedDeviceKey: "bacnet_1001",
			SuggestedName:      "楼宇控制器1001",
			Metadata: map[string]any{
				"vendorId": 99,
				"model":    "B-ASC",
			},
		}},
	}
	raw, err := valid.Encode()
	if err != nil {
		t.Fatalf("expected valid discovery batch to encode: %v", err)
	}
	if len(raw) == 0 || !strings.Contains(string(raw), `"bacnet:1001:192.168.10.40"`) {
		t.Fatalf("unexpected encoded discovery batch: %s", string(raw))
	}

	// Reject userinfo in endpointHint
	badUserinfo := valid
	badUserinfo.Items = []DiscoveryItem{{
		Protocol:           "OPC_UA",
		Fingerprint:        "opcua:1",
		EndpointHint:       "opc.tcp://admin:secret@192.168.10.20:4840",
		SuggestedDeviceKey: "opc_1",
		SuggestedName:      "OPC",
	}}
	if _, err := badUserinfo.Encode(); err == nil {
		t.Fatal("expected userinfo in endpointHint to be rejected")
	}

	// Reject forbidden plaintext secret metadata keys
	badSecretKey := valid
	badSecretKey.Items = []DiscoveryItem{{
		Protocol:           "OPC_UA",
		Fingerprint:        "opcua:2",
		EndpointHint:       "opc.tcp://192.168.10.20:4840",
		SuggestedDeviceKey: "opc_2",
		SuggestedName:      "OPC",
		Metadata:           map[string]any{"password": "leak"},
	}}
	if _, err := badSecretKey.Encode(); err == nil {
		t.Fatal("expected forbidden metadata key password to be rejected")
	}

	// Reject empty items
	empty := valid
	empty.Items = nil
	if _, err := empty.Encode(); err == nil {
		t.Fatal("expected empty items to be rejected")
	}
}

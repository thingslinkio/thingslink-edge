package canonical

import (
	"testing"
)

const (
	// Byte-for-byte identical golden vector locked in Java EdgeL2CanonicalConfigTests.
	goldenConnectorsV3Input  = `{"configType":"EDGE_CONNECTORS","connectors":[{"connectorId":"01944000-0000-7000-8000-000000000001","connectorType":"DLT645_2007","definitionVersion":1,"enabled":true,"endpoint":{"baudRate":2400,"dataBits":8,"parity":"E","preambleBytes":4,"serialDevice":"/dev/ttyUSB0","stopBits":1,"timeoutMs":1500,"transport":"SERIAL"},"mappings":[{"converters":[{"converterType":"SCALE_OFFSET","offset":"0","scale":"1"}],"diHex":"00010000","meterAddress":"000000000123","modelVersion":"1.0.0","propertyKey":"positive_active_energy","subDeviceKey":"meter_01","writable":false}],"name":"电表总线1","pollIntervalMs":5000},{"connectorId":"01944000-0000-7000-8000-000000000002","connectorType":"HJ212_2017","definitionVersion":2,"enabled":true,"endpoint":{"autoAck":true,"listenAddr":"0.0.0.0:9001","mn":"SITE_SH_001","mode":"TCP_SERVER","secretRef":"file:/etc/thingslink-edge/secrets/hj212.pw","st":"32"},"mappings":[{"converters":[{"converterType":"ENUM_MAP","enumMap":{"D":"FAULT","N":"NORMAL"}}],"factorCode":"w01001","metricSuffix":"Rtd","modelVersion":"1.0.0","propertyKey":"water_ph","subDeviceKey":"env_01","writable":false}],"name":"环保数采仪1","pollIntervalMs":0}],"schemaVersion":1,"version":3}`
	goldenConnectorsV3Digest = "sha256:b531d78dc611c80c46513f824071d922fe6669680d928028dcf4f093fa77038c"
)

func boolPtr(b bool) *bool { return &b }

func TestConnectorsGoldenVectorMatchesJavaByteForByte(t *testing.T) {
	dlt := Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000001",
		ConnectorType:     "DLT645_2007",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "电表总线1",
		PollIntervalMs:    5000,
		Endpoint: ConnectorEndpoint{
			BaudRate:      intPtr(2400),
			DataBits:      intPtr(8),
			Parity:        strPtr("E"),
			PreambleBytes: intPtr(4),
			SerialDevice:  strPtr("/dev/ttyUSB0"),
			StopBits:      intPtr(1),
			TimeoutMs:     intPtr(1500),
			Transport:     strPtr("SERIAL"),
		},
		Mappings: []ConnectorMapping{{
			SubDeviceKey: "meter_01",
			PropertyKey:  "positive_active_energy",
			ModelVersion: strPtr("1.0.0"),
			MeterAddress: strPtr("000000000123"),
			DIHex:        strPtr("00010000"),
			Converters: []ConverterStep{{
				ConverterType: "SCALE_OFFSET",
				Scale:         strPtr("1.000"),
				Offset:        strPtr("0.00"),
			}},
		}},
	}
	hj := Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000002",
		ConnectorType:     "HJ212_2017",
		DefinitionVersion: 2,
		Enabled:           true,
		Name:              "环保数采仪1",
		PollIntervalMs:    0,
		Endpoint: ConnectorEndpoint{
			AutoAck:    boolPtr(true),
			ListenAddr: strPtr("0.0.0.0:9001"),
			MN:         strPtr("SITE_SH_001"),
			Mode:       strPtr("TCP_SERVER"),
			SecretRef:  strPtr("file:/etc/thingslink-edge/secrets/hj212.pw"),
			ST:         strPtr("32"),
		},
		Mappings: []ConnectorMapping{{
			SubDeviceKey: "env_01",
			PropertyKey:  "water_ph",
			ModelVersion: strPtr("1.0.0"),
			FactorCode:   strPtr("w01001"),
			MetricSuffix: strPtr("Rtd"),
			Converters: []ConverterStep{{
				ConverterType: "ENUM_MAP",
				EnumMap:       map[string]string{"N": "NORMAL", "D": "FAULT"},
			}},
		}},
	}

	// Reverse order must still match byte-for-byte.
	gotInput, err := ConnectorsDigestInput(3, []Connector{hj, dlt})
	if err != nil {
		t.Fatalf("ConnectorsDigestInput: %v", err)
	}
	if gotInput != goldenConnectorsV3Input {
		t.Fatalf("digestInput mismatch:\ngot:  %s\nwant: %s", gotInput, goldenConnectorsV3Input)
	}

	gotDigest, err := ConnectorsDigest(3, []Connector{hj, dlt})
	if err != nil {
		t.Fatalf("ConnectorsDigest: %v", err)
	}
	if gotDigest != goldenConnectorsV3Digest {
		t.Fatalf("digest mismatch: got %s, want %s", gotDigest, goldenConnectorsV3Digest)
	}

	payload, err := ConnectorsPayloadJSON(3, gotDigest, []Connector{dlt, hj})
	if err != nil {
		t.Fatalf("ConnectorsPayloadJSON: %v", err)
	}
	if len(payload) == 0 {
		t.Fatal("empty payload")
	}
}

func TestConnectorsRejectsBadSecretRefsAndReservedKeys(t *testing.T) {
	badRefs := []string{
		"plaintextPassword",
		"file:/etc/passwd",
		"file:/etc/thingslink-edge/secrets/../shadow",
		"file:/etc/thingslink-edge/secrets//x",
		"env:lower",
	}
	for _, ref := range badRefs {
		if _, err := ValidateSecretRef(ref); err == nil {
			t.Fatalf("expected secretRef %q to be rejected", ref)
		}
	}
	if _, err := ValidateSecretRef("env:EDGE_BRIDGE_SECRET"); err != nil {
		t.Fatalf("valid env secretRef rejected: %v", err)
	}

	badConn := Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000001",
		ConnectorType:     "DLT645_2007",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "bad",
		PollIntervalMs:    1000,
		Endpoint: ConnectorEndpoint{
			Transport:    strPtr("SERIAL"),
			SerialDevice: strPtr("/dev/ttyUSB0"),
			BaudRate:     intPtr(2400),
		},
		Mappings: []ConnectorMapping{{
			SubDeviceKey: "meter_01",
			PropertyKey:  "tenantId",
			MeterAddress: strPtr("000000000123"),
			DIHex:        strPtr("00010000"),
		}},
	}
	if _, err := badConn.ValidateAndNormalize(); err == nil {
		t.Fatal("expected ADR 0017 reserved identity key tenantId to be rejected")
	}
}

func TestConnectorsRejectsEmbeddedURIUserInfoAndEmptyHosts(t *testing.T) {
	// 1. HTTP_REST endpoint.url with userinfo or empty host must be rejected.
	for _, badURL := range []string{
		"https://user:pass@192.168.1.1/api",
		"http://admin:secret@127.0.0.1:8080/status",
		"https://@192.168.1.1/api",
		"https:///only-path",
		"https://:8443/api",
	} {
		c := Connector{
			ConnectorID:       "01944000-0000-7000-8000-000000000001",
			ConnectorType:     "HTTP_REST",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "bad-http-url",
			PollIntervalMs:    1000,
			Endpoint: ConnectorEndpoint{
				Mode: strPtr("POLL"),
				URL:  strPtr(badURL),
			},
			Mappings: []ConnectorMapping{{
				SubDeviceKey: "ctrl_01",
				PropertyKey:  "temp",
			}},
		}
		if _, err := c.ValidateAndNormalize(); err == nil {
			t.Fatalf("expected endpoint.url %q to be rejected", badURL)
		}
	}

	// 2. MQTT_BRIDGE endpoint.brokerUri with userinfo or empty host must be rejected.
	for _, badBroker := range []string{
		"tls://u:p@127.0.0.1:8883",
		"tcp://admin:123456@192.168.1.10:1883",
		"ssl://@192.168.1.10:8883",
		"tls://:8883",
		"tls:///no-host",
	} {
		c := Connector{
			ConnectorID:       "01944000-0000-7000-8000-000000000002",
			ConnectorType:     "MQTT_BRIDGE",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "bad-broker-uri",
			PollIntervalMs:    0,
			Endpoint: ConnectorEndpoint{
				BrokerURI:         strPtr(badBroker),
				AllowLanPlaintext: boolPtr(true),
			},
			Mappings: []ConnectorMapping{{
				SubDeviceKey: "plc_01",
				PropertyKey:  "temp",
				SourceTopic:  strPtr("plant/+/temp"),
			}},
		}
		if _, err := c.ValidateAndNormalize(); err == nil {
			t.Fatalf("expected endpoint.brokerUri %q to be rejected", badBroker)
		}
	}

	// 3. HTTP_REST mapping.writeUrl with userinfo or empty host must be rejected.
	for _, badWriteURL := range []string{
		"https://user:pass@192.168.1.1/write",
		"http://token@127.0.0.1:8080/cmd",
		"http:///missing-host",
	} {
		c := Connector{
			ConnectorID:       "01944000-0000-7000-8000-000000000003",
			ConnectorType:     "HTTP_REST",
			DefinitionVersion: 1,
			Enabled:           true,
			Name:              "bad-write-url",
			PollIntervalMs:    1000,
			Endpoint: ConnectorEndpoint{
				Mode: strPtr("POLL"),
				URL:  strPtr("https://192.168.1.1/api"),
			},
			Mappings: []ConnectorMapping{{
				SubDeviceKey: "ctrl_01",
				PropertyKey:  "setpoint",
				Writable:     true,
				WriteURL:     strPtr(badWriteURL),
			}},
		}
		if _, err := c.ValidateAndNormalize(); err == nil {
			t.Fatalf("expected mapping.writeUrl %q to be rejected", badWriteURL)
		}
	}
}

func TestConnectorsL2BIndustrialGoldenVectorMatchesJavaByteForByte(t *testing.T) {
	const (
		idOPC = "01944000-0000-7000-8000-000000000011"
		idS7  = "01944000-0000-7000-8000-000000000012"
		idBAC = "01944000-0000-7000-8000-000000000013"
		idRAW = "01944000-0000-7000-8000-000000000014"
	)

	opc := Connector{
		ConnectorID:       idOPC,
		ConnectorType:     "OPC_UA",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "产线OPCUA",
		PollIntervalMs:    2000,
		Endpoint: ConnectorEndpoint{
			AuthMode:       strPtr("USERNAME"),
			EndpointURL:    strPtr("opc.tcp://192.168.10.20:4840"),
			SecretRef:      strPtr("file:/etc/thingslink-edge/secrets/opcua.pass"),
			SecurityMode:   strPtr("SignAndEncrypt"),
			SecurityPolicy: strPtr("Basic256Sha256"),
			TimeoutMs:      intPtr(3000),
			Username:       strPtr("opc_reader"),
		},
		Mappings: []ConnectorMapping{{
			ModelVersion: strPtr("1.0.0"),
			NodeID:       strPtr("ns=2;s=Line1.Temp"),
			PropertyKey:  "temperature",
			SubDeviceKey: "plc_opc_01",
			Writable:     true,
		}},
	}

	s7 := Connector{
		ConnectorID:       idS7,
		ConnectorType:     "SIEMENS_S7",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "西门子S7",
		PollIntervalMs:    1000,
		Endpoint: ConnectorEndpoint{
			Host:      strPtr("192.168.10.30"),
			PLCModel:  strPtr("S7_1200"),
			Port:      intPtr(102),
			Rack:      intPtr(0),
			Slot:      intPtr(1),
			TimeoutMs: intPtr(2000),
		},
		Mappings: []ConnectorMapping{{
			DataType:     strPtr("FLOAT32"),
			ModelVersion: strPtr("1.0.0"),
			PropertyKey:  "pressure",
			S7Address:    strPtr("db1.real4"),
			SubDeviceKey: "plc_s7_01",
			Writable:     true,
		}},
	}

	bac := Connector{
		ConnectorID:       idBAC,
		ConnectorType:     "BACNET_IP",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "楼宇BACnet",
		PollIntervalMs:    5000,
		Endpoint: ConnectorEndpoint{
			DeviceInstance: intPtr(1001),
			Host:           strPtr("192.168.10.40"),
			Port:           intPtr(47808),
			TimeoutMs:      intPtr(2500),
		},
		Mappings: []ConnectorMapping{{
			ModelVersion:   strPtr("1.0.0"),
			ObjectInstance: intPtr(2),
			ObjectType:     strPtr("ANALOG_OUTPUT"),
			PropertyID:     strPtr("PRESENT_VALUE"),
			PropertyKey:    "valve_open",
			SubDeviceKey:   "hvac_01",
			Writable:       true,
			WritePriority:  intPtr(8),
		}},
	}

	raw := Connector{
		ConnectorID:       idRAW,
		ConnectorType:     "RAW_SOCKET",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "自定义TCP流",
		PollIntervalMs:    0,
		Endpoint: ConnectorEndpoint{
			DelimiterHex:  strPtr("0d0a"),
			FrameMode:     strPtr("DELIMITER"),
			ListenAddr:    strPtr("0.0.0.0:9100"),
			MaxFrameBytes: intPtr(1024),
			Mode:          strPtr("TCP_SERVER"),
			TimeoutMs:     intPtr(3000),
		},
		Mappings: []ConnectorMapping{{
			Converters: []ConverterStep{{
				ConverterType: "REGEX_NAMED_GROUPS",
				Expression:    strPtr("TEMP=(?P<v>[0-9.]+)"),
				GroupName:     strPtr("v"),
			}},
			ModelVersion:    strPtr("1.0.0"),
			PropertyKey:     "boiler_temp",
			SubDeviceKey:    "sock_01",
			Writable:        true,
			WritePayloadHex: strPtr("aabb01"),
		}},
	}

	// Pass in reverse order to verify deterministic sorting by connectorId.
	input, err := ConnectorsDigestInput(4, []Connector{raw, bac, s7, opc})
	if err != nil {
		t.Fatalf("ConnectorsDigestInput failed: %v", err)
	}
	const wantDigest = "sha256:7aed0dfceb620bb0a1f009c1874416b18dfdf4e972b0ec5eec0e3c7ed3e56700"
	gotDigest, err := ConnectorsDigest(4, []Connector{raw, bac, s7, opc})
	if err != nil {
		t.Fatalf("ConnectorsDigest failed: %v", err)
	}
	if gotDigest != wantDigest {
		t.Fatalf("L2-B digest mismatch:\n got=%s\nwant=%s\ninput=%s", gotDigest, wantDigest, input)
	}

	// Security & protocol guards:
	// 1. OPC_UA None requires allowLanPlaintext=true
	badOPC := opc
	badOPC.Endpoint = ConnectorEndpoint{
		AllowLanPlaintext: boolPtr(false),
		AuthMode:          strPtr("ANONYMOUS"),
		EndpointURL:       strPtr("opc.tcp://192.168.10.20:4840"),
		SecurityMode:      strPtr("None"),
		SecurityPolicy:    strPtr("None"),
	}
	if _, err := badOPC.ValidateAndNormalize(); err == nil {
		t.Fatal("expected OPC_UA securityPolicy=None without allowLanPlaintext=true to be rejected")
	}

	// 2. OPC_UA endpointUrl with userinfo rejected
	badOPCUser := opc
	badOPCUser.Endpoint.EndpointURL = strPtr("opc.tcp://user:pass@192.168.10.20:4840")
	if _, err := badOPCUser.ValidateAndNormalize(); err == nil {
		t.Fatal("expected OPC_UA endpointUrl with userinfo to be rejected")
	}

	// 3. Invalid S7 address rejected
	badS7 := s7
	badS7.Mappings = []ConnectorMapping{{
		DataType:     strPtr("BOOL"),
		PropertyKey:  "coil",
		S7Address:    strPtr("DB0.DBX0.8"),
		SubDeviceKey: "plc_s7_01",
	}}
	if _, err := badS7.ValidateAndNormalize(); err == nil {
		t.Fatal("expected invalid S7 address DB0.DBX0.8 to be rejected")
	}

	// 4. RAW_SOCKET non-zero pollIntervalMs rejected
	badRaw := raw
	badRaw.PollIntervalMs = 1000
	if _, err := badRaw.ValidateAndNormalize(); err == nil {
		t.Fatal("expected RAW_SOCKET pollIntervalMs != 0 to be rejected")
	}
}

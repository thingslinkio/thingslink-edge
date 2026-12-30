package canonical

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

const (
	// ConnectorsConfigType is the ADR 0828 configType for multi-protocol edge connectors.
	ConnectorsConfigType = "EDGE_CONNECTORS"
	// ConnectorsSchemaVersion is the frozen L2-A wire schema version.
	ConnectorsSchemaVersion = 1
	// MaxConnectorsPerGateway bounds connectors per edge gateway.
	MaxConnectorsPerGateway = 32
	// MaxTotalMappingsPerGateway bounds cumulative mappings across all connectors on a gateway.
	MaxTotalMappingsPerGateway = 1024
	// MaxConvertersPerMapping bounds converter pipeline steps per mapping.
	MaxConvertersPerMapping = 8
	// MaxConnectorsPayloadBytes enforces the 64 KiB wire snapshot ceiling.
	MaxConnectorsPayloadBytes = 65536
)

var (
	secretRefRe    = regexp.MustCompile(`^(?:file:/etc/thingslink-edge/secrets/[A-Za-z0-9._/-]{1,128}|env:[A-Z][A-Z0-9_]{0,63})$`)
	meterAddressRe = regexp.MustCompile(`^(?:[0-9]{12}|AAAAAAAAAAAA)$`)
	diHexRe        = regexp.MustCompile(`^[0-9A-Fa-f]{8}$`)
	factorCodeRe   = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	stCodeRe       = regexp.MustCompile(`^[0-9]{2}$`)
	mnCodeRe       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	semverCanonRe  = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})$`)
	evenHexRe      = regexp.MustCompile(`^(?:[0-9A-Fa-f]{2})+$`)
	s7AddressRe    = regexp.MustCompile(`^(?:DB(?:[1-9][0-9]{0,4})\.(?:DBX(?:0|[1-9][0-9]{0,4})\.[0-7]|(?:DBB|DBW|DBD|REAL)(?:0|[1-9][0-9]{0,4}))|[IQM](?:X?(?:0|[1-9][0-9]{0,4})\.[0-7]|[BWD](?:0|[1-9][0-9]{0,4})))$`)

	connectorTypes = map[string]struct{}{
		"MODBUS_RTU": {}, "MODBUS_TCP": {}, "DLT645_2007": {},
		"HJ212_2017": {}, "MQTT_BRIDGE": {}, "HTTP_REST": {},
		"OPC_UA": {}, "SIEMENS_S7": {}, "BACNET_IP": {}, "RAW_SOCKET": {},
	}
	converterTypes = map[string]struct{}{
		"JSON_PATH": {}, "REGEX_NAMED_GROUPS": {}, "HEX_BIT_SLICE": {},
		"BCD": {}, "SCALE_OFFSET": {}, "ENUM_MAP": {}, "STATIC_CONST": {},
	}
	reservedIdentityKeys = map[string]struct{}{
		"tenantId": {}, "projectId": {}, "deviceId": {}, "gatewayId": {},
		"credentialVersion": {}, "messageId": {},
		"tenant_id": {}, "project_id": {}, "device_id": {}, "gateway_id": {},
		"credential_version": {}, "message_id": {},
	}
	parities        = map[string]struct{}{"N": {}, "E": {}, "O": {}}
	dltTransports   = map[string]struct{}{"SERIAL": {}, "TCP": {}}
	hjModes         = map[string]struct{}{"TCP_SERVER": {}, "TCP_CLIENT": {}}
	httpModes       = map[string]struct{}{"POLL": {}, "WEBHOOK": {}}
	httpMethods     = map[string]struct{}{"GET": {}, "POST": {}}
	httpPollAuth    = map[string]struct{}{"NONE": {}, "BEARER": {}, "API_KEY_HEADER": {}}
	httpWebhookAuth = map[string]struct{}{"NONE": {}, "BEARER": {}, "HMAC_SHA256": {}}
	modbusReadFC    = map[string]struct{}{"01": {}, "02": {}, "03": {}, "04": {}}
	modbusWriteFC   = map[string]struct{}{"05": {}, "06": {}, "0F": {}, "10": {}}
	byteOrders      = map[string]struct{}{
		"BIG_ENDIAN": {}, "LITTLE_ENDIAN": {}, "ABCD": {}, "CDAB": {}, "BADC": {}, "DCBA": {},
	}
	constValueTypes   = map[string]struct{}{"STRING": {}, "NUMBER": {}, "BOOLEAN": {}}
	mqttBridgeSchemes = map[string]struct{}{
		"tls": {}, "ssl": {}, "wss": {}, "tcp": {}, "mqtt": {},
	}
	httpURISchemes = map[string]struct{}{
		"http": {}, "https": {},
	}
	opcuaURISchemes = map[string]struct{}{
		"opc.tcp": {},
	}
	opcuaSecurityPolicies = map[string]struct{}{
		"None": {}, "Basic256Sha256": {}, "Aes128Sha256RsaOaep": {},
	}
	opcuaSecurityModes = map[string]struct{}{
		"None": {}, "Sign": {}, "SignAndEncrypt": {},
	}
	opcuaAuthModes = map[string]struct{}{
		"ANONYMOUS": {}, "USERNAME": {}, "X509": {},
	}
	s7PLCModels = map[string]struct{}{
		"S7_200SMART": {}, "S7_300": {}, "S7_400": {}, "S7_1200": {}, "S7_1500": {},
	}
	s7DataTypes = map[string]struct{}{
		"BOOL": {}, "BYTE": {}, "INT16": {}, "UINT16": {}, "INT32": {}, "UINT32": {}, "FLOAT32": {},
	}
	bacnetObjectTypes = map[string]struct{}{
		"ANALOG_INPUT": {}, "ANALOG_OUTPUT": {}, "ANALOG_VALUE": {},
		"BINARY_INPUT": {}, "BINARY_OUTPUT": {}, "BINARY_VALUE": {},
		"MULTI_STATE_INPUT": {}, "MULTI_STATE_OUTPUT": {}, "MULTI_STATE_VALUE": {},
	}
	bacnetPropertyIDs = map[string]struct{}{
		"PRESENT_VALUE": {}, "STATUS_FLAGS": {}, "OUT_OF_SERVICE": {},
	}
	rawSocketModes = map[string]struct{}{
		"TCP_SERVER": {}, "TCP_CLIENT": {}, "UDP_SERVER": {},
	}
	rawSocketFrameModes = map[string]struct{}{
		"DELIMITER": {}, "FIXED_LENGTH": {}, "LENGTH_PREFIX_BE": {}, "LENGTH_PREFIX_LE": {}, "DATAGRAM": {},
	}
	hjSuffixes = map[string]struct{}{
		"Rtd": {}, "Avg": {}, "Min": {}, "Max": {}, "Cou": {},
		"ZsRtd": {}, "ZsAvg": {}, "ZsMin": {}, "ZsMax": {}, "Flag": {},
	}
)

// IsReservedIdentityKey returns true when key is an ADR 0017 reserved platform identity key.
func IsReservedIdentityKey(key string) bool {
	_, ok := reservedIdentityKeys[key]
	return ok
}

// ValidateSecretRef validates a secretRef against the zero-plaintext whitelist without path traversal.
func ValidateSecretRef(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if !secretRefRe.MatchString(trimmed) {
		return "", fmt.Errorf("secretRef must match file:/etc/thingslink-edge/secrets/<name> or env:<VAR_NAME>")
	}
	if strings.HasPrefix(trimmed, "file:") {
		p := strings.TrimPrefix(trimmed, "file:")
		if strings.Contains(p, "..") || strings.Contains(p, "//") || strings.HasSuffix(p, "/") {
			return "", fmt.Errorf("secretRef path must not contain traversal or trailing slash")
		}
	}
	return trimmed, nil
}

// ConnectorEndpoint is the closed-set southbound endpoint configuration (zero plaintext secrets).
type ConnectorEndpoint struct {
	AllowLanPlaintext *bool   `json:"allowLanPlaintext,omitempty"`
	AuthHeaderName    *string `json:"authHeaderName,omitempty"`
	AuthMode          *string `json:"authMode,omitempty"`
	AuthScheme        *string `json:"authScheme,omitempty"`
	AutoAck           *bool   `json:"autoAck,omitempty"`
	BaudRate          *int    `json:"baudRate,omitempty"`
	BrokerURI         *string `json:"brokerUri,omitempty"`
	CACertFile        *string `json:"caCertFile,omitempty"`
	ClientCertFile    *string `json:"clientCertFile,omitempty"`
	ClientID          *string `json:"clientId,omitempty"`
	DataBits          *int    `json:"dataBits,omitempty"`
	DelimiterHex      *string `json:"delimiterHex,omitempty"`
	DeviceInstance    *int    `json:"deviceInstance,omitempty"`
	EndpointURL       *string `json:"endpointUrl,omitempty"`
	FixedFrameBytes   *int    `json:"fixedFrameBytes,omitempty"`
	FrameMode         *string `json:"frameMode,omitempty"`
	Host              *string `json:"host,omitempty"`
	ListenAddr        *string `json:"listenAddr,omitempty"`
	MaxFrameBytes     *int    `json:"maxFrameBytes,omitempty"`
	Method            *string `json:"method,omitempty"`
	MN                *string `json:"mn,omitempty"`
	Mode              *string `json:"mode,omitempty"`
	Parity            *string `json:"parity,omitempty"`
	PLCModel          *string `json:"plcModel,omitempty"`
	Port              *int    `json:"port,omitempty"`
	PreambleBytes     *int    `json:"preambleBytes,omitempty"`
	QoS               *int    `json:"qos,omitempty"`
	Rack              *int    `json:"rack,omitempty"`
	RateLimitPerSec   *int    `json:"rateLimitPerSec,omitempty"`
	RequestBody       *string `json:"requestBody,omitempty"`
	SecretRef         *string `json:"secretRef,omitempty"`
	SecurityMode      *string `json:"securityMode,omitempty"`
	SecurityPolicy    *string `json:"securityPolicy,omitempty"`
	SerialDevice      *string `json:"serialDevice,omitempty"`
	Slot              *int    `json:"slot,omitempty"`
	ST                *string `json:"st,omitempty"`
	StopBits          *int    `json:"stopBits,omitempty"`
	TimeoutMs         *int    `json:"timeoutMs,omitempty"`
	Transport         *string `json:"transport,omitempty"`
	URL               *string `json:"url,omitempty"`
	Username          *string `json:"username,omitempty"`
	WebhookPath       *string `json:"webhookPath,omitempty"`
}

// ConverterStep defines one deterministic declarative southbound value transformation operator.
type ConverterStep struct {
	BitLength      *int              `json:"bitLength,omitempty"`
	BitOffset      *int              `json:"bitOffset,omitempty"`
	ByteLength     *int              `json:"byteLength,omitempty"`
	ByteOffset     *int              `json:"byteOffset,omitempty"`
	ByteOrder      *string           `json:"byteOrder,omitempty"`
	ConstValue     *string           `json:"constValue,omitempty"`
	ConstValueType *string           `json:"constValueType,omitempty"`
	ConverterType  string            `json:"converterType"`
	DecimalPlaces  *int              `json:"decimalPlaces,omitempty"`
	EnumMap        map[string]string `json:"enumMap,omitempty"`
	Expression     *string           `json:"expression,omitempty"`
	GroupName      *string           `json:"groupName,omitempty"`
	Offset         *string           `json:"offset,omitempty"`
	Scale          *string           `json:"scale,omitempty"`
	Signed         *bool             `json:"signed,omitempty"`
}

// ConnectorMapping maps a southbound signal to a sub-device property and optional write-back target.
type ConnectorMapping struct {
	ByteOrder         *string         `json:"byteOrder,omitempty"`
	Converters        []ConverterStep `json:"converters"`
	DataType          *string         `json:"dataType,omitempty"`
	DIHex             *string         `json:"diHex,omitempty"`
	FactorCode        *string         `json:"factorCode,omitempty"`
	FunctionCode      *string         `json:"functionCode,omitempty"`
	MeterAddress      *string         `json:"meterAddress,omitempty"`
	MetricSuffix      *string         `json:"metricSuffix,omitempty"`
	ModelVersion      *string         `json:"modelVersion,omitempty"`
	NodeID            *string         `json:"nodeId,omitempty"`
	ObjectInstance    *int            `json:"objectInstance,omitempty"`
	ObjectType        *string         `json:"objectType,omitempty"`
	Offset            *string         `json:"offset,omitempty"`
	PropertyID        *string         `json:"propertyId,omitempty"`
	PropertyKey       string          `json:"propertyKey"`
	RegisterAddress   *int            `json:"registerAddress,omitempty"`
	S7Address         *string         `json:"s7Address,omitempty"`
	Scale             *string         `json:"scale,omitempty"`
	SlaveAddress      *int            `json:"slaveAddress,omitempty"`
	SourceTopic       *string         `json:"sourceTopic,omitempty"`
	SubDeviceKey      string          `json:"subDeviceKey"`
	Writable          bool            `json:"writable"`
	WriteFunctionCode *string         `json:"writeFunctionCode,omitempty"`
	WritePayloadHex   *string         `json:"writePayloadHex,omitempty"`
	WritePriority     *int            `json:"writePriority,omitempty"`
	WriteTopic        *string         `json:"writeTopic,omitempty"`
	WriteURL          *string         `json:"writeUrl,omitempty"`
}

// Connector defines one multi-protocol southbound connector inside EDGE_CONNECTORS.
type Connector struct {
	ConnectorID       string             `json:"connectorId"`
	ConnectorType     string             `json:"connectorType"`
	DefinitionVersion int64              `json:"definitionVersion"`
	Enabled           bool               `json:"enabled"`
	Endpoint          ConnectorEndpoint  `json:"endpoint"`
	Mappings          []ConnectorMapping `json:"mappings"`
	Name              string             `json:"name"`
	PollIntervalMs    int                `json:"pollIntervalMs"`
}

// ValidateAndNormalize checks all ADR 0828 invariants and returns a normalized copy.
func (c Connector) ValidateAndNormalize() (Connector, error) {
	if err := envelope.ValidateUUIDv7(c.ConnectorID); err != nil {
		return Connector{}, fmt.Errorf("connectorId: %w", err)
	}
	if _, ok := connectorTypes[c.ConnectorType]; !ok {
		return Connector{}, fmt.Errorf("unsupported connectorType %q", c.ConnectorType)
	}
	if c.DefinitionVersion < 1 {
		return Connector{}, fmt.Errorf("definitionVersion must be positive")
	}
	if err := ValidateRequiredText(c.Name, "name", 128); err != nil {
		return Connector{}, err
	}
	c.Name = strings.TrimSpace(c.Name)

	ep, err := normalizeEndpoint(c.Endpoint)
	if err != nil {
		return Connector{}, err
	}
	c.Endpoint = ep

	if len(c.Mappings) < 1 || len(c.Mappings) > MaxTotalMappingsPerGateway {
		return Connector{}, fmt.Errorf("mappings count must be in 1..%d", MaxTotalMappingsPerGateway)
	}
	normMappings := make([]ConnectorMapping, len(c.Mappings))
	for i, m := range c.Mappings {
		nm, err := normalizeMapping(m)
		if err != nil {
			return Connector{}, fmt.Errorf("mapping[%d]: %w", i, err)
		}
		normMappings[i] = nm
	}
	c.Mappings = normMappings

	if err := validateConnectorContract(c); err != nil {
		return Connector{}, err
	}
	return c, nil
}

func normalizeEndpoint(e ConnectorEndpoint) (ConnectorEndpoint, error) {
	out := e
	var err error
	if out.SecretRef != nil {
		v, err := ValidateSecretRef(*out.SecretRef)
		if err != nil {
			return ConnectorEndpoint{}, err
		}
		out.SecretRef = &v
	}
	if out.CACertFile != nil {
		if err := ValidateRequiredText(*out.CACertFile, "endpoint.caCertFile", 256); err != nil {
			return ConnectorEndpoint{}, err
		}
		v := strings.TrimSpace(*out.CACertFile)
		if !strings.HasPrefix(v, "/etc/thingslink-edge/") || strings.Contains(v, "..") || strings.Contains(v, "//") {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.caCertFile must reside under /etc/thingslink-edge/ without traversal")
		}
		out.CACertFile = &v
	}
	if out.ClientCertFile != nil {
		if err := ValidateRequiredText(*out.ClientCertFile, "endpoint.clientCertFile", 256); err != nil {
			return ConnectorEndpoint{}, err
		}
		v := strings.TrimSpace(*out.ClientCertFile)
		if !strings.HasPrefix(v, "/etc/thingslink-edge/") || strings.Contains(v, "..") || strings.Contains(v, "//") {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.clientCertFile must reside under /etc/thingslink-edge/ without traversal")
		}
		out.ClientCertFile = &v
	}
	if out.AuthHeaderName, err = normOptText(out.AuthHeaderName, "endpoint.authHeaderName", 64, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.AuthMode, err = normOptText(out.AuthMode, "endpoint.authMode", 32, true); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.AuthMode != nil {
		if _, ok := opcuaAuthModes[*out.AuthMode]; !ok {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.authMode invalid: %q", *out.AuthMode)
		}
	}
	if out.AuthScheme, err = normOptText(out.AuthScheme, "endpoint.authScheme", 32, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.BrokerURI, err = normOptText(out.BrokerURI, "endpoint.brokerUri", 256, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.BrokerURI != nil {
		if err := validateSafeURIWithoutUserInfo(*out.BrokerURI, "endpoint.brokerUri", mqttBridgeSchemes); err != nil {
			return ConnectorEndpoint{}, err
		}
	}
	if out.ClientID, err = normOptText(out.ClientID, "endpoint.clientId", 128, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.DelimiterHex != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.DelimiterHex))
		if len(v) < 2 || len(v) > 16 || !evenHexRe.MatchString(v) {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.delimiterHex must be 1..8 bytes even hex")
		}
		out.DelimiterHex = &v
	}
	if out.DeviceInstance != nil && (*out.DeviceInstance < 0 || *out.DeviceInstance > 4194302) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.deviceInstance must be in 0..4194302")
	}
	if out.EndpointURL, err = normOptText(out.EndpointURL, "endpoint.endpointUrl", 512, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.EndpointURL != nil {
		if err := validateSafeURIWithoutUserInfo(*out.EndpointURL, "endpoint.endpointUrl", opcuaURISchemes); err != nil {
			return ConnectorEndpoint{}, err
		}
	}
	if out.FixedFrameBytes != nil && (*out.FixedFrameBytes < 1 || *out.FixedFrameBytes > 4096) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.fixedFrameBytes must be in 1..4096")
	}
	if out.FrameMode, err = normOptText(out.FrameMode, "endpoint.frameMode", 32, true); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.FrameMode != nil {
		if _, ok := rawSocketFrameModes[*out.FrameMode]; !ok {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.frameMode invalid: %q", *out.FrameMode)
		}
	}
	if out.Host, err = normOptText(out.Host, "endpoint.host", 255, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.ListenAddr, err = normOptText(out.ListenAddr, "endpoint.listenAddr", 128, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.MaxFrameBytes != nil && (*out.MaxFrameBytes < 16 || *out.MaxFrameBytes > 16384) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.maxFrameBytes must be in 16..16384")
	}
	if out.Method, err = normOptText(out.Method, "endpoint.method", 16, true); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.MN != nil {
		v := strings.TrimSpace(*out.MN)
		if !mnCodeRe.MatchString(v) {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.mn invalid")
		}
		out.MN = &v
	}
	if out.Mode, err = normOptText(out.Mode, "endpoint.mode", 32, true); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.Parity != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.Parity))
		if _, ok := parities[v]; !ok {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.parity must be N/E/O")
		}
		out.Parity = &v
	}
	if out.PLCModel, err = normOptText(out.PLCModel, "endpoint.plcModel", 32, true); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.PLCModel != nil {
		if _, ok := s7PLCModels[*out.PLCModel]; !ok {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.plcModel invalid: %q", *out.PLCModel)
		}
	}
	if out.Port != nil && (*out.Port < 1 || *out.Port > 65535) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.port out of range")
	}
	if out.PreambleBytes != nil && (*out.PreambleBytes < 0 || *out.PreambleBytes > 4) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.preambleBytes must be in 0..4")
	}
	if out.QoS != nil && (*out.QoS < 0 || *out.QoS > 1) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.qos must be 0 or 1")
	}
	if out.Rack != nil && (*out.Rack < 0 || *out.Rack > 7) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.rack must be in 0..7")
	}
	if out.RateLimitPerSec != nil && (*out.RateLimitPerSec < 1 || *out.RateLimitPerSec > 1000) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.rateLimitPerSec must be in 1..1000")
	}
	if out.RequestBody != nil && len(*out.RequestBody) > 4096 {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.requestBody exceeds 4 KiB")
	}
	if out.SecurityMode, err = normOptText(out.SecurityMode, "endpoint.securityMode", 32, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.SecurityMode != nil {
		if _, ok := opcuaSecurityModes[*out.SecurityMode]; !ok {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.securityMode invalid: %q", *out.SecurityMode)
		}
	}
	if out.SecurityPolicy, err = normOptText(out.SecurityPolicy, "endpoint.securityPolicy", 64, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.SecurityPolicy != nil {
		if _, ok := opcuaSecurityPolicies[*out.SecurityPolicy]; !ok {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.securityPolicy invalid: %q", *out.SecurityPolicy)
		}
	}
	if out.SerialDevice != nil {
		if err := ValidateRequiredText(*out.SerialDevice, "endpoint.serialDevice", 128); err != nil {
			return ConnectorEndpoint{}, err
		}
		v := strings.TrimSpace(*out.SerialDevice)
		if strings.Contains(v, "..") {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.serialDevice must not contain traversal")
		}
		out.SerialDevice = &v
	}
	if out.Slot != nil && (*out.Slot < 0 || *out.Slot > 31) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.slot must be in 0..31")
	}
	if out.ST != nil {
		v := strings.TrimSpace(*out.ST)
		if !stCodeRe.MatchString(v) {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.st must be 2 digits")
		}
		out.ST = &v
	}
	if out.BaudRate != nil && (*out.BaudRate < 300 || *out.BaudRate > 921600) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.baudRate out of range")
	}
	if out.DataBits != nil && *out.DataBits != 7 && *out.DataBits != 8 {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.dataBits must be 7 or 8")
	}
	if out.StopBits != nil && *out.StopBits != 1 && *out.StopBits != 2 {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.stopBits must be 1 or 2")
	}
	if out.TimeoutMs != nil && (*out.TimeoutMs < 100 || *out.TimeoutMs > 60000) {
		return ConnectorEndpoint{}, fmt.Errorf("endpoint.timeoutMs out of range")
	}
	if out.Transport, err = normOptText(out.Transport, "endpoint.transport", 32, true); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.URL != nil {
		if err := ValidateRequiredText(*out.URL, "endpoint.url", 512); err != nil {
			return ConnectorEndpoint{}, err
		}
		v := strings.TrimSpace(*out.URL)
		if err := validateSafeURIWithoutUserInfo(v, "endpoint.url", httpURISchemes); err != nil {
			return ConnectorEndpoint{}, err
		}
		out.URL = &v
	}
	if out.Username, err = normOptText(out.Username, "endpoint.username", 128, false); err != nil {
		return ConnectorEndpoint{}, err
	}
	if out.WebhookPath != nil {
		if err := ValidateRequiredText(*out.WebhookPath, "endpoint.webhookPath", 128); err != nil {
			return ConnectorEndpoint{}, err
		}
		v := strings.TrimSpace(*out.WebhookPath)
		if !strings.HasPrefix(v, "/") || strings.Contains(v, "..") {
			return ConnectorEndpoint{}, fmt.Errorf("endpoint.webhookPath must start with / without traversal")
		}
		out.WebhookPath = &v
	}
	return out, nil
}

func normalizeConverterStep(s ConverterStep) (ConverterStep, error) {
	if _, ok := converterTypes[s.ConverterType]; !ok {
		return ConverterStep{}, fmt.Errorf("unsupported converterType %q", s.ConverterType)
	}
	out := s
	switch s.ConverterType {
	case "JSON_PATH":
		if s.Expression == nil {
			return ConverterStep{}, fmt.Errorf("JSON_PATH requires expression")
		}
		if err := ValidateRequiredText(*s.Expression, "converter.expression", 256); err != nil {
			return ConverterStep{}, err
		}
		v := strings.TrimSpace(*s.Expression)
		out.Expression = &v
	case "REGEX_NAMED_GROUPS":
		if s.Expression == nil {
			return ConverterStep{}, fmt.Errorf("REGEX_NAMED_GROUPS requires expression")
		}
		if err := ValidateRequiredText(*s.Expression, "converter.expression", 256); err != nil {
			return ConverterStep{}, err
		}
		v := strings.TrimSpace(*s.Expression)
		out.Expression = &v
		if s.GroupName != nil {
			if err := ValidateRequiredText(*s.GroupName, "converter.groupName", 64); err != nil {
				return ConverterStep{}, err
			}
			g := strings.TrimSpace(*s.GroupName)
			out.GroupName = &g
		}
	case "HEX_BIT_SLICE":
		if s.ByteOffset == nil || *s.ByteOffset < 0 || *s.ByteOffset > 4096 {
			return ConverterStep{}, fmt.Errorf("HEX_BIT_SLICE byteOffset must be in 0..4096")
		}
		if s.ByteLength == nil || *s.ByteLength < 1 || *s.ByteLength > 8 {
			return ConverterStep{}, fmt.Errorf("HEX_BIT_SLICE byteLength must be in 1..8")
		}
		if s.BitOffset != nil && (*s.BitOffset < 0 || *s.BitOffset > 63) {
			return ConverterStep{}, fmt.Errorf("HEX_BIT_SLICE bitOffset out of range")
		}
		if s.BitLength != nil && (*s.BitLength < 1 || *s.BitLength > 64) {
			return ConverterStep{}, fmt.Errorf("HEX_BIT_SLICE bitLength out of range")
		}
		if s.ByteOrder != nil {
			bo := strings.ToUpper(strings.TrimSpace(*s.ByteOrder))
			if bo != "BIG_ENDIAN" && bo != "LITTLE_ENDIAN" {
				return ConverterStep{}, fmt.Errorf("HEX_BIT_SLICE byteOrder must be BIG_ENDIAN or LITTLE_ENDIAN")
			}
			out.ByteOrder = &bo
		}
	case "BCD":
		if s.DecimalPlaces == nil || *s.DecimalPlaces < 0 || *s.DecimalPlaces > 8 {
			return ConverterStep{}, fmt.Errorf("BCD decimalPlaces must be in 0..8")
		}
		if s.ByteOrder != nil {
			bo := strings.ToUpper(strings.TrimSpace(*s.ByteOrder))
			if bo != "BIG_ENDIAN" && bo != "LITTLE_ENDIAN" {
				return ConverterStep{}, fmt.Errorf("BCD byteOrder must be BIG_ENDIAN or LITTLE_ENDIAN")
			}
			out.ByteOrder = &bo
		}
	case "SCALE_OFFSET":
		if s.Scale == nil {
			return ConverterStep{}, fmt.Errorf("SCALE_OFFSET requires scale")
		}
		sc, err := NormalizeDecimal(*s.Scale, MaxDecimalIntegerDigits)
		if err != nil {
			return ConverterStep{}, fmt.Errorf("SCALE_OFFSET scale: %w", err)
		}
		if sc == "0" {
			return ConverterStep{}, fmt.Errorf("SCALE_OFFSET scale must not be 0")
		}
		out.Scale = &sc
		off := "0"
		if s.Offset != nil {
			off, err = NormalizeDecimal(*s.Offset, MaxDecimalIntegerDigits)
			if err != nil {
				return ConverterStep{}, fmt.Errorf("SCALE_OFFSET offset: %w", err)
			}
		}
		out.Offset = &off
	case "ENUM_MAP":
		if len(s.EnumMap) < 1 || len(s.EnumMap) > 64 {
			return ConverterStep{}, fmt.Errorf("ENUM_MAP enumMap size must be in 1..64")
		}
		cleaned := make(map[string]string, len(s.EnumMap))
		for k, v := range s.EnumMap {
			if err := ValidateRequiredText(k, "enumMap.key", 64); err != nil {
				return ConverterStep{}, err
			}
			if err := ValidateRequiredText(v, "enumMap.value", 128); err != nil {
				return ConverterStep{}, err
			}
			cleaned[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		out.EnumMap = cleaned
	case "STATIC_CONST":
		if s.ConstValue == nil {
			return ConverterStep{}, fmt.Errorf("STATIC_CONST requires constValue")
		}
		if err := ValidateRequiredText(*s.ConstValue, "converter.constValue", 128); err != nil {
			return ConverterStep{}, err
		}
		cv := strings.TrimSpace(*s.ConstValue)
		vt := "STRING"
		if s.ConstValueType != nil {
			vt = strings.ToUpper(strings.TrimSpace(*s.ConstValueType))
		}
		if _, ok := constValueTypes[vt]; !ok {
			return ConverterStep{}, fmt.Errorf("STATIC_CONST constValueType invalid: %q", vt)
		}
		if vt == "NUMBER" {
			norm, err := NormalizeDecimal(cv, MaxDecimalIntegerDigits)
			if err != nil {
				return ConverterStep{}, fmt.Errorf("STATIC_CONST NUMBER: %w", err)
			}
			cv = norm
		} else if vt == "BOOLEAN" && cv != "true" && cv != "false" {
			return ConverterStep{}, fmt.Errorf("STATIC_CONST BOOLEAN must be true or false")
		}
		out.ConstValue = &cv
		out.ConstValueType = &vt
	}
	if s.ConverterType != "ENUM_MAP" && s.EnumMap != nil {
		return ConverterStep{}, fmt.Errorf("only ENUM_MAP may carry enumMap")
	}
	return out, nil
}

func normalizeMapping(m ConnectorMapping) (ConnectorMapping, error) {
	if err := ValidateDeviceKey(m.SubDeviceKey, "mapping.subDeviceKey"); err != nil {
		return ConnectorMapping{}, err
	}
	if err := ValidatePropertyKey(m.PropertyKey, "mapping.propertyKey"); err != nil {
		return ConnectorMapping{}, err
	}
	if IsReservedIdentityKey(m.PropertyKey) {
		return ConnectorMapping{}, fmt.Errorf("mapping.propertyKey %q is a reserved platform identity key (ADR 0017)", m.PropertyKey)
	}
	if len(m.Converters) > MaxConvertersPerMapping {
		return ConnectorMapping{}, fmt.Errorf("mapping.converters exceeds %d", MaxConvertersPerMapping)
	}
	out := m
	normSteps := make([]ConverterStep, len(m.Converters))
	for i, step := range m.Converters {
		ns, err := normalizeConverterStep(step)
		if err != nil {
			return ConnectorMapping{}, fmt.Errorf("converter[%d]: %w", i, err)
		}
		normSteps[i] = ns
	}
	out.Converters = normSteps

	if out.ModelVersion != nil {
		v := strings.TrimSpace(*out.ModelVersion)
		if !semverCanonRe.MatchString(v) {
			return ConnectorMapping{}, fmt.Errorf("mapping.modelVersion invalid SemVer: %q", v)
		}
		out.ModelVersion = &v
	}
	var err error
	if out.NodeID, err = normOptText(out.NodeID, "mapping.nodeId", 128, false); err != nil {
		return ConnectorMapping{}, err
	}
	if out.ObjectInstance != nil && (*out.ObjectInstance < 0 || *out.ObjectInstance > 4194302) {
		return ConnectorMapping{}, fmt.Errorf("mapping.objectInstance must be in 0..4194302")
	}
	if out.ObjectType, err = normOptText(out.ObjectType, "mapping.objectType", 32, true); err != nil {
		return ConnectorMapping{}, err
	}
	if out.ObjectType != nil {
		if _, ok := bacnetObjectTypes[*out.ObjectType]; !ok {
			return ConnectorMapping{}, fmt.Errorf("mapping.objectType invalid: %q", *out.ObjectType)
		}
	}
	if out.PropertyID, err = normOptText(out.PropertyID, "mapping.propertyId", 32, true); err != nil {
		return ConnectorMapping{}, err
	}
	if out.PropertyID != nil {
		if _, ok := bacnetPropertyIDs[*out.PropertyID]; !ok {
			return ConnectorMapping{}, fmt.Errorf("mapping.propertyId invalid: %q", *out.PropertyID)
		}
	}
	if out.S7Address != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.S7Address))
		if !s7AddressRe.MatchString(v) {
			return ConnectorMapping{}, fmt.Errorf("mapping.s7Address invalid: %q", v)
		}
		out.S7Address = &v
	}
	if out.ByteOrder != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.ByteOrder))
		if _, ok := byteOrders[v]; !ok {
			return ConnectorMapping{}, fmt.Errorf("mapping.byteOrder invalid: %q", v)
		}
		out.ByteOrder = &v
	}
	if out.DataType, err = normOptText(out.DataType, "mapping.dataType", 32, true); err != nil {
		return ConnectorMapping{}, err
	}
	if out.DIHex != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.DIHex))
		if !diHexRe.MatchString(v) {
			return ConnectorMapping{}, fmt.Errorf("mapping.diHex must be 8 hex chars")
		}
		out.DIHex = &v
	}
	if out.MeterAddress != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.MeterAddress))
		if !meterAddressRe.MatchString(v) {
			return ConnectorMapping{}, fmt.Errorf("mapping.meterAddress invalid")
		}
		out.MeterAddress = &v
	}
	if out.FactorCode != nil {
		v := strings.TrimSpace(*out.FactorCode)
		if !factorCodeRe.MatchString(v) {
			return ConnectorMapping{}, fmt.Errorf("mapping.factorCode invalid")
		}
		out.FactorCode = &v
	}
	if out.MetricSuffix != nil {
		v := strings.TrimSpace(*out.MetricSuffix)
		if _, ok := hjSuffixes[v]; !ok {
			return ConnectorMapping{}, fmt.Errorf("mapping.metricSuffix invalid: %q", v)
		}
		out.MetricSuffix = &v
	}
	if out.FunctionCode != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.FunctionCode))
		if _, ok := modbusReadFC[v]; !ok {
			return ConnectorMapping{}, fmt.Errorf("mapping.functionCode must be 01/02/03/04")
		}
		out.FunctionCode = &v
	}
	if out.WriteFunctionCode != nil {
		v := strings.ToUpper(strings.TrimSpace(*out.WriteFunctionCode))
		if _, ok := modbusWriteFC[v]; !ok {
			return ConnectorMapping{}, fmt.Errorf("mapping.writeFunctionCode must be 05/06/0F/10")
		}
		out.WriteFunctionCode = &v
	}
	if out.WritePayloadHex != nil {
		if !out.Writable {
			return ConnectorMapping{}, fmt.Errorf("mapping.writePayloadHex requires writable=true")
		}
		v := strings.ToUpper(strings.TrimSpace(*out.WritePayloadHex))
		if len(v) < 2 || len(v) > 8192 || !evenHexRe.MatchString(v) {
			return ConnectorMapping{}, fmt.Errorf("mapping.writePayloadHex must be 1..4096 bytes even hex")
		}
		out.WritePayloadHex = &v
	}
	if out.WritePriority != nil && (*out.WritePriority < 1 || *out.WritePriority > 16) {
		return ConnectorMapping{}, fmt.Errorf("mapping.writePriority must be in 1..16")
	}
	if out.SlaveAddress != nil && (*out.SlaveAddress < 1 || *out.SlaveAddress > 255) {
		return ConnectorMapping{}, fmt.Errorf("mapping.slaveAddress out of range")
	}
	if out.RegisterAddress != nil && (*out.RegisterAddress < 0 || *out.RegisterAddress > 65535) {
		return ConnectorMapping{}, fmt.Errorf("mapping.registerAddress out of range")
	}
	if out.Scale != nil {
		sc, err := NormalizeDecimal(*out.Scale, MaxDecimalIntegerDigits)
		if err != nil {
			return ConnectorMapping{}, fmt.Errorf("mapping.scale: %w", err)
		}
		if sc == "0" {
			return ConnectorMapping{}, fmt.Errorf("mapping.scale must not be 0")
		}
		out.Scale = &sc
	}
	if out.Offset != nil {
		off, err := NormalizeDecimal(*out.Offset, MaxDecimalIntegerDigits)
		if err != nil {
			return ConnectorMapping{}, fmt.Errorf("mapping.offset: %w", err)
		}
		out.Offset = &off
	}
	if out.SourceTopic, err = normOptText(out.SourceTopic, "mapping.sourceTopic", 256, false); err != nil {
		return ConnectorMapping{}, err
	}
	if out.WriteTopic != nil {
		if err := ValidateRequiredText(*out.WriteTopic, "mapping.writeTopic", 256); err != nil {
			return ConnectorMapping{}, err
		}
		v := strings.TrimSpace(*out.WriteTopic)
		if strings.ContainsAny(v, "#+") {
			return ConnectorMapping{}, fmt.Errorf("mapping.writeTopic must not contain wildcards")
		}
		out.WriteTopic = &v
	}
	if out.WriteURL != nil {
		if err := ValidateRequiredText(*out.WriteURL, "mapping.writeUrl", 512); err != nil {
			return ConnectorMapping{}, err
		}
		v := strings.TrimSpace(*out.WriteURL)
		if err := validateSafeURIWithoutUserInfo(v, "mapping.writeUrl", httpURISchemes); err != nil {
			return ConnectorMapping{}, err
		}
		out.WriteURL = &v
	}
	return out, nil
}

func validateConnectorContract(c Connector) error {
	ep := c.Endpoint
	switch c.ConnectorType {
	case "MODBUS_RTU":
		if err := requirePollInterval(c.PollIntervalMs, c.ConnectorType); err != nil {
			return err
		}
		if ep.SerialDevice == nil || ep.BaudRate == nil {
			return fmt.Errorf("MODBUS_RTU requires serialDevice and baudRate")
		}
		for _, m := range c.Mappings {
			if m.SlaveAddress == nil || m.FunctionCode == nil || m.RegisterAddress == nil {
				return fmt.Errorf("MODBUS_RTU mapping requires slaveAddress, functionCode, registerAddress")
			}
		}
	case "MODBUS_TCP":
		if err := requirePollInterval(c.PollIntervalMs, c.ConnectorType); err != nil {
			return err
		}
		if ep.Host == nil || ep.Port == nil {
			return fmt.Errorf("MODBUS_TCP requires host and port")
		}
		for _, m := range c.Mappings {
			if m.SlaveAddress == nil || m.FunctionCode == nil || m.RegisterAddress == nil {
				return fmt.Errorf("MODBUS_TCP mapping requires slaveAddress, functionCode, registerAddress")
			}
		}
	case "DLT645_2007":
		if err := requirePollInterval(c.PollIntervalMs, c.ConnectorType); err != nil {
			return err
		}
		if ep.Transport == nil {
			return fmt.Errorf("DLT645_2007 requires endpoint.transport")
		}
		if _, ok := dltTransports[*ep.Transport]; !ok {
			return fmt.Errorf("DLT645_2007 endpoint.transport must be SERIAL or TCP")
		}
		if *ep.Transport == "SERIAL" && (ep.SerialDevice == nil || ep.BaudRate == nil) {
			return fmt.Errorf("DLT645_2007 SERIAL requires serialDevice and baudRate")
		}
		if *ep.Transport == "TCP" && (ep.Host == nil || ep.Port == nil) {
			return fmt.Errorf("DLT645_2007 TCP requires host and port")
		}
		for _, m := range c.Mappings {
			if m.MeterAddress == nil || m.DIHex == nil {
				return fmt.Errorf("DLT645_2007 mapping requires meterAddress and diHex")
			}
		}
	case "HJ212_2017":
		if c.PollIntervalMs != 0 {
			return fmt.Errorf("HJ212_2017 pollIntervalMs must be 0")
		}
		if ep.Mode == nil {
			return fmt.Errorf("HJ212_2017 requires endpoint.mode")
		}
		if _, ok := hjModes[*ep.Mode]; !ok {
			return fmt.Errorf("HJ212_2017 endpoint.mode must be TCP_SERVER or TCP_CLIENT")
		}
		if *ep.Mode == "TCP_SERVER" && ep.ListenAddr == nil {
			return fmt.Errorf("HJ212_2017 TCP_SERVER requires listenAddr")
		}
		if *ep.Mode == "TCP_CLIENT" && (ep.Host == nil || ep.Port == nil) {
			return fmt.Errorf("HJ212_2017 TCP_CLIENT requires host and port")
		}
		for _, m := range c.Mappings {
			if m.FactorCode == nil {
				return fmt.Errorf("HJ212_2017 mapping requires factorCode")
			}
		}
	case "MQTT_BRIDGE":
		if c.PollIntervalMs != 0 {
			return fmt.Errorf("MQTT_BRIDGE pollIntervalMs must be 0")
		}
		if ep.BrokerURI == nil {
			return fmt.Errorf("MQTT_BRIDGE requires brokerUri")
		}
		lower := strings.ToLower(*ep.BrokerURI)
		isTLS := strings.HasPrefix(lower, "tls://") || strings.HasPrefix(lower, "ssl://") || strings.HasPrefix(lower, "wss://")
		isPlain := strings.HasPrefix(lower, "tcp://") || strings.HasPrefix(lower, "mqtt://")
		if !isTLS && !isPlain {
			return fmt.Errorf("MQTT_BRIDGE brokerUri scheme unsupported")
		}
		if isPlain && (ep.AllowLanPlaintext == nil || !*ep.AllowLanPlaintext) {
			return fmt.Errorf("MQTT_BRIDGE plaintext requires allowLanPlaintext=true")
		}
		for _, m := range c.Mappings {
			if m.SourceTopic == nil && !m.Writable {
				return fmt.Errorf("MQTT_BRIDGE read mapping requires sourceTopic")
			}
		}
	case "HTTP_REST":
		if ep.Mode == nil {
			return fmt.Errorf("HTTP_REST requires endpoint.mode")
		}
		if _, ok := httpModes[*ep.Mode]; !ok {
			return fmt.Errorf("HTTP_REST endpoint.mode must be POLL or WEBHOOK")
		}
		if *ep.Mode == "POLL" {
			if err := requirePollInterval(c.PollIntervalMs, "HTTP_REST(POLL)"); err != nil {
				return err
			}
			if ep.URL == nil {
				return fmt.Errorf("HTTP_REST POLL requires url")
			}
			if ep.Method != nil {
				if _, ok := httpMethods[*ep.Method]; !ok {
					return fmt.Errorf("HTTP_REST POLL method must be GET or POST")
				}
			}
			if ep.AuthScheme != nil {
				if _, ok := httpPollAuth[*ep.AuthScheme]; !ok {
					return fmt.Errorf("HTTP_REST POLL authScheme invalid")
				}
				if *ep.AuthScheme != "NONE" && ep.SecretRef == nil {
					return fmt.Errorf("HTTP_REST POLL auth requires secretRef")
				}
			}
		} else {
			if c.PollIntervalMs != 0 {
				return fmt.Errorf("HTTP_REST WEBHOOK pollIntervalMs must be 0")
			}
			if ep.ListenAddr == nil || ep.WebhookPath == nil {
				return fmt.Errorf("HTTP_REST WEBHOOK requires listenAddr and webhookPath")
			}
			if ep.AuthScheme != nil {
				if _, ok := httpWebhookAuth[*ep.AuthScheme]; !ok {
					return fmt.Errorf("HTTP_REST WEBHOOK authScheme invalid")
				}
				if *ep.AuthScheme != "NONE" && ep.SecretRef == nil {
					return fmt.Errorf("HTTP_REST WEBHOOK auth requires secretRef")
				}
			}
		}
	case "OPC_UA":
		if err := requirePollInterval(c.PollIntervalMs, c.ConnectorType); err != nil {
			return err
		}
		if ep.EndpointURL == nil {
			return fmt.Errorf("OPC_UA requires endpointUrl")
		}
		if ep.SecurityPolicy == nil || ep.SecurityMode == nil {
			return fmt.Errorf("OPC_UA requires securityPolicy and securityMode")
		}
		if *ep.SecurityPolicy == "None" {
			if *ep.SecurityMode != "None" {
				return fmt.Errorf("OPC_UA securityPolicy=None requires securityMode=None")
			}
			if ep.AllowLanPlaintext == nil || !*ep.AllowLanPlaintext {
				return fmt.Errorf("OPC_UA securityPolicy=None requires allowLanPlaintext=true")
			}
		} else if *ep.SecurityMode == "None" {
			return fmt.Errorf("OPC_UA encrypted securityPolicy requires securityMode Sign or SignAndEncrypt")
		}
		if ep.AuthMode == nil {
			return fmt.Errorf("OPC_UA requires authMode")
		}
		if *ep.AuthMode == "USERNAME" && (ep.Username == nil || ep.SecretRef == nil) {
			return fmt.Errorf("OPC_UA authMode=USERNAME requires username and secretRef")
		}
		if *ep.AuthMode == "X509" && (ep.ClientCertFile == nil || ep.SecretRef == nil) {
			return fmt.Errorf("OPC_UA authMode=X509 requires clientCertFile and secretRef")
		}
		for _, m := range c.Mappings {
			if m.NodeID == nil {
				return fmt.Errorf("OPC_UA mapping requires nodeId")
			}
		}
	case "SIEMENS_S7":
		if err := requirePollInterval(c.PollIntervalMs, c.ConnectorType); err != nil {
			return err
		}
		if ep.Host == nil || ep.Port == nil || ep.Rack == nil || ep.Slot == nil || ep.PLCModel == nil {
			return fmt.Errorf("SIEMENS_S7 requires host, port, rack, slot, and plcModel")
		}
		for _, m := range c.Mappings {
			if m.S7Address == nil {
				return fmt.Errorf("SIEMENS_S7 mapping requires s7Address")
			}
			if m.DataType != nil {
				if _, ok := s7DataTypes[*m.DataType]; !ok {
					return fmt.Errorf("SIEMENS_S7 invalid dataType %q", *m.DataType)
				}
			}
		}
	case "BACNET_IP":
		if err := requirePollInterval(c.PollIntervalMs, c.ConnectorType); err != nil {
			return err
		}
		if ep.Host == nil || ep.Port == nil || ep.DeviceInstance == nil {
			return fmt.Errorf("BACNET_IP requires host, port, and deviceInstance")
		}
		for _, m := range c.Mappings {
			if m.ObjectType == nil || m.ObjectInstance == nil || m.PropertyID == nil {
				return fmt.Errorf("BACNET_IP mapping requires objectType, objectInstance, and propertyId")
			}
		}
	case "RAW_SOCKET":
		if c.PollIntervalMs != 0 {
			return fmt.Errorf("RAW_SOCKET pollIntervalMs must be 0")
		}
		if ep.Mode == nil {
			return fmt.Errorf("RAW_SOCKET requires endpoint.mode")
		}
		if _, ok := rawSocketModes[*ep.Mode]; !ok {
			return fmt.Errorf("RAW_SOCKET endpoint.mode must be TCP_SERVER, TCP_CLIENT, or UDP_SERVER")
		}
		if (*ep.Mode == "TCP_SERVER" || *ep.Mode == "UDP_SERVER") && ep.ListenAddr == nil {
			return fmt.Errorf("RAW_SOCKET %s requires listenAddr", *ep.Mode)
		}
		if *ep.Mode == "TCP_CLIENT" && (ep.Host == nil || ep.Port == nil) {
			return fmt.Errorf("RAW_SOCKET TCP_CLIENT requires host and port")
		}
		if ep.FrameMode == nil {
			return fmt.Errorf("RAW_SOCKET requires frameMode")
		}
		if *ep.Mode == "UDP_SERVER" && *ep.FrameMode != "DATAGRAM" {
			return fmt.Errorf("RAW_SOCKET UDP_SERVER requires frameMode=DATAGRAM")
		}
		if *ep.Mode != "UDP_SERVER" && *ep.FrameMode == "DATAGRAM" {
			return fmt.Errorf("RAW_SOCKET frameMode=DATAGRAM requires mode=UDP_SERVER")
		}
		switch *ep.FrameMode {
		case "DELIMITER":
			if ep.DelimiterHex == nil {
				return fmt.Errorf("RAW_SOCKET DELIMITER requires delimiterHex")
			}
			if ep.FixedFrameBytes != nil {
				return fmt.Errorf("RAW_SOCKET DELIMITER forbids fixedFrameBytes")
			}
		case "FIXED_LENGTH":
			if ep.FixedFrameBytes == nil {
				return fmt.Errorf("RAW_SOCKET FIXED_LENGTH requires fixedFrameBytes")
			}
			if ep.DelimiterHex != nil {
				return fmt.Errorf("RAW_SOCKET FIXED_LENGTH forbids delimiterHex")
			}
			if ep.MaxFrameBytes != nil && *ep.FixedFrameBytes > *ep.MaxFrameBytes {
				return fmt.Errorf("RAW_SOCKET fixedFrameBytes exceeds maxFrameBytes")
			}
		default:
			if ep.DelimiterHex != nil || ep.FixedFrameBytes != nil {
				return fmt.Errorf("RAW_SOCKET %s forbids delimiterHex and fixedFrameBytes", *ep.FrameMode)
			}
		}
	}
	return nil
}

func validateSafeURIWithoutUserInfo(raw, field string, allowedSchemes map[string]struct{}) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a valid URI: %w", field, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if _, ok := allowedSchemes[scheme]; !ok {
		return fmt.Errorf("%s scheme %q is not allowed", field, u.Scheme)
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return fmt.Errorf("%s must not embed userinfo credentials; use secretRef", field)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("%s must contain a non-empty valid host", field)
	}
	if p := u.Port(); p != "" {
		portNum, err := strconv.Atoi(p)
		if err != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("%s port %q out of range", field, p)
		}
	}
	return nil
}

func requirePollInterval(ms int, kind string) error {
	if ms < 200 || ms > 86400000 {
		return fmt.Errorf("%s pollIntervalMs must be in 200..86400000", kind)
	}
	return nil
}

func normOptText(p *string, field string, maxLen int, upper bool) (*string, error) {
	if p == nil {
		return nil, nil
	}
	if err := ValidateRequiredText(*p, field, maxLen); err != nil {
		return nil, err
	}
	v := strings.TrimSpace(*p)
	if upper {
		v = strings.ToUpper(v)
	}
	return &v, nil
}

// ConnectorsDigestInput generates the byte-identical canonical JSON digest input matching Java EdgeConnectorsConfig.
func ConnectorsDigestInput(version int64, connectors []Connector) (string, error) {
	if version < 1 {
		return "", fmt.Errorf("deployment version must be positive")
	}
	ordered, err := sortConnectors(connectors)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(256 + len(ordered)*512)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, ConnectorsConfigType)
	b.WriteString(`,"connectors":[`)
	for i, c := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendConnector(&b, c)
	}
	b.WriteString(`],"schemaVersion":`)
	b.WriteString(strconv.Itoa(ConnectorsSchemaVersion))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	return b.String(), nil
}

// ConnectorsDigest computes "sha256:<64 hex>" byte-identical to Java EdgeConnectorsConfig.digest.
func ConnectorsDigest(version int64, connectors []Connector) (string, error) {
	input, err := ConnectorsDigestInput(version, connectors)
	if err != nil {
		return "", err
	}
	return SHA256Digest(input), nil
}

// ConnectorsPayloadJSON builds the canonical wire JSON with digest injected in sorted key position and <= 64 KiB.
func ConnectorsPayloadJSON(version int64, digest string, connectors []Connector) (string, error) {
	if err := RequireValidConnectors(version, digest, connectors); err != nil {
		return "", err
	}
	ordered, err := sortConnectors(connectors)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(320 + len(ordered)*512)
	b.WriteString(`{"configType":`)
	appendQuotedString(&b, ConnectorsConfigType)
	b.WriteString(`,"connectors":[`)
	for i, c := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		appendConnector(&b, c)
	}
	b.WriteString(`],"digest":`)
	appendQuotedString(&b, digest)
	b.WriteString(`,"schemaVersion":`)
	b.WriteString(strconv.Itoa(ConnectorsSchemaVersion))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('}')
	res := b.String()
	if len(res) > MaxConnectorsPayloadBytes {
		return "", fmt.Errorf("EDGE_CONNECTORS payload size %d exceeds %d bytes", len(res), MaxConnectorsPayloadBytes)
	}
	return res, nil
}

// RequireValidConnectors verifies connector invariants, canonical digest match, and 64 KiB bound.
func RequireValidConnectors(version int64, digest string, connectors []Connector) error {
	input, err := ConnectorsDigestInput(version, connectors)
	if err != nil {
		return err
	}
	expected := SHA256Digest(input)
	if digest != expected {
		return fmt.Errorf("CONFIG_DIGEST_MISMATCH: expected %s, got %s", expected, digest)
	}
	if len(input)+12+len(digest) > MaxConnectorsPayloadBytes {
		return fmt.Errorf("EDGE_CONNECTORS payload exceeds %d bytes", MaxConnectorsPayloadBytes)
	}
	return nil
}

func sortConnectors(connectors []Connector) ([]Connector, error) {
	if len(connectors) > MaxConnectorsPerGateway {
		return nil, fmt.Errorf("max %d connectors per gateway, got %d", MaxConnectorsPerGateway, len(connectors))
	}
	ordered := make([]Connector, len(connectors))
	totalMappings := 0
	for i, c := range connectors {
		valid, err := c.ValidateAndNormalize()
		if err != nil {
			return nil, fmt.Errorf("connector[%d]: %w", i, err)
		}
		totalMappings += len(valid.Mappings)
		if totalMappings > MaxTotalMappingsPerGateway {
			return nil, fmt.Errorf("max %d total mappings per gateway", MaxTotalMappingsPerGateway)
		}
		ordered[i] = valid
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].ConnectorID < ordered[j].ConnectorID
	})
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].ConnectorID == ordered[i].ConnectorID {
			return nil, fmt.Errorf("duplicate connectorId: %s", ordered[i].ConnectorID)
		}
	}
	return ordered, nil
}

func appendConnector(b *strings.Builder, c Connector) {
	b.WriteString(`{"connectorId":`)
	appendQuotedString(b, c.ConnectorID)
	b.WriteString(`,"connectorType":`)
	appendQuotedString(b, c.ConnectorType)
	b.WriteString(`,"definitionVersion":`)
	b.WriteString(strconv.FormatInt(c.DefinitionVersion, 10))
	b.WriteString(`,"enabled":`)
	if c.Enabled {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString(`,"endpoint":`)
	appendConnectorEndpoint(b, c.Endpoint)
	b.WriteString(`,"mappings":[`)
	for i, m := range c.Mappings {
		if i > 0 {
			b.WriteByte(',')
		}
		appendConnectorMapping(b, m)
	}
	b.WriteString(`],"name":`)
	appendQuotedString(b, c.Name)
	b.WriteString(`,"pollIntervalMs":`)
	b.WriteString(strconv.Itoa(c.PollIntervalMs))
	b.WriteByte('}')
}

func appendConnectorEndpoint(b *strings.Builder, e ConnectorEndpoint) {
	b.WriteByte('{')
	first := true
	first = appendOptBool(b, first, "allowLanPlaintext", e.AllowLanPlaintext)
	first = appendOptStr(b, first, "authHeaderName", e.AuthHeaderName)
	first = appendOptStr(b, first, "authMode", e.AuthMode)
	first = appendOptStr(b, first, "authScheme", e.AuthScheme)
	first = appendOptBool(b, first, "autoAck", e.AutoAck)
	first = appendOptInt(b, first, "baudRate", e.BaudRate)
	first = appendOptStr(b, first, "brokerUri", e.BrokerURI)
	first = appendOptStr(b, first, "caCertFile", e.CACertFile)
	first = appendOptStr(b, first, "clientCertFile", e.ClientCertFile)
	first = appendOptStr(b, first, "clientId", e.ClientID)
	first = appendOptInt(b, first, "dataBits", e.DataBits)
	first = appendOptStr(b, first, "delimiterHex", e.DelimiterHex)
	first = appendOptInt(b, first, "deviceInstance", e.DeviceInstance)
	first = appendOptStr(b, first, "endpointUrl", e.EndpointURL)
	first = appendOptInt(b, first, "fixedFrameBytes", e.FixedFrameBytes)
	first = appendOptStr(b, first, "frameMode", e.FrameMode)
	first = appendOptStr(b, first, "host", e.Host)
	first = appendOptStr(b, first, "listenAddr", e.ListenAddr)
	first = appendOptInt(b, first, "maxFrameBytes", e.MaxFrameBytes)
	first = appendOptStr(b, first, "method", e.Method)
	first = appendOptStr(b, first, "mn", e.MN)
	first = appendOptStr(b, first, "mode", e.Mode)
	first = appendOptStr(b, first, "parity", e.Parity)
	first = appendOptStr(b, first, "plcModel", e.PLCModel)
	first = appendOptInt(b, first, "port", e.Port)
	first = appendOptInt(b, first, "preambleBytes", e.PreambleBytes)
	first = appendOptInt(b, first, "qos", e.QoS)
	first = appendOptInt(b, first, "rack", e.Rack)
	first = appendOptInt(b, first, "rateLimitPerSec", e.RateLimitPerSec)
	first = appendOptStr(b, first, "requestBody", e.RequestBody)
	first = appendOptStr(b, first, "secretRef", e.SecretRef)
	first = appendOptStr(b, first, "securityMode", e.SecurityMode)
	first = appendOptStr(b, first, "securityPolicy", e.SecurityPolicy)
	first = appendOptStr(b, first, "serialDevice", e.SerialDevice)
	first = appendOptInt(b, first, "slot", e.Slot)
	first = appendOptStr(b, first, "st", e.ST)
	first = appendOptInt(b, first, "stopBits", e.StopBits)
	first = appendOptInt(b, first, "timeoutMs", e.TimeoutMs)
	first = appendOptStr(b, first, "transport", e.Transport)
	first = appendOptStr(b, first, "url", e.URL)
	first = appendOptStr(b, first, "username", e.Username)
	appendOptStr(b, first, "webhookPath", e.WebhookPath)
	b.WriteByte('}')
}

func appendConnectorMapping(b *strings.Builder, m ConnectorMapping) {
	b.WriteByte('{')
	first := true
	first = appendOptStr(b, first, "byteOrder", m.ByteOrder)
	if !first {
		b.WriteByte(',')
	}
	b.WriteString(`"converters":[`)
	for i, s := range m.Converters {
		if i > 0 {
			b.WriteByte(',')
		}
		appendConverterStep(b, s)
	}
	b.WriteByte(']')
	first = false
	first = appendOptStr(b, first, "dataType", m.DataType)
	first = appendOptStr(b, first, "diHex", m.DIHex)
	first = appendOptStr(b, first, "factorCode", m.FactorCode)
	first = appendOptStr(b, first, "functionCode", m.FunctionCode)
	first = appendOptStr(b, first, "meterAddress", m.MeterAddress)
	first = appendOptStr(b, first, "metricSuffix", m.MetricSuffix)
	first = appendOptStr(b, first, "modelVersion", m.ModelVersion)
	first = appendOptStr(b, first, "nodeId", m.NodeID)
	first = appendOptInt(b, first, "objectInstance", m.ObjectInstance)
	first = appendOptStr(b, first, "objectType", m.ObjectType)
	first = appendOptStr(b, first, "offset", m.Offset)
	first = appendOptStr(b, first, "propertyId", m.PropertyID)
	b.WriteString(`,"propertyKey":`)
	appendQuotedString(b, m.PropertyKey)
	appendOptInt(b, false, "registerAddress", m.RegisterAddress)
	appendOptStr(b, false, "s7Address", m.S7Address)
	appendOptStr(b, false, "scale", m.Scale)
	appendOptInt(b, false, "slaveAddress", m.SlaveAddress)
	appendOptStr(b, false, "sourceTopic", m.SourceTopic)
	b.WriteString(`,"subDeviceKey":`)
	appendQuotedString(b, m.SubDeviceKey)
	b.WriteString(`,"writable":`)
	if m.Writable {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	appendOptStr(b, false, "writeFunctionCode", m.WriteFunctionCode)
	appendOptStr(b, false, "writePayloadHex", m.WritePayloadHex)
	appendOptInt(b, false, "writePriority", m.WritePriority)
	appendOptStr(b, false, "writeTopic", m.WriteTopic)
	appendOptStr(b, false, "writeUrl", m.WriteURL)
	b.WriteByte('}')
}

func appendConverterStep(b *strings.Builder, s ConverterStep) {
	b.WriteByte('{')
	first := true
	first = appendOptInt(b, first, "bitLength", s.BitLength)
	first = appendOptInt(b, first, "bitOffset", s.BitOffset)
	first = appendOptInt(b, first, "byteLength", s.ByteLength)
	first = appendOptInt(b, first, "byteOffset", s.ByteOffset)
	first = appendOptStr(b, first, "byteOrder", s.ByteOrder)
	first = appendOptStr(b, first, "constValue", s.ConstValue)
	first = appendOptStr(b, first, "constValueType", s.ConstValueType)
	if !first {
		b.WriteByte(',')
	}
	b.WriteString(`"converterType":`)
	appendQuotedString(b, s.ConverterType)
	first = false
	first = appendOptInt(b, first, "decimalPlaces", s.DecimalPlaces)
	if s.EnumMap != nil {
		keys := make([]string, 0, len(s.EnumMap))
		for k := range s.EnumMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(`,"enumMap":{`)
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			appendQuotedString(b, k)
			b.WriteByte(':')
			appendQuotedString(b, s.EnumMap[k])
		}
		b.WriteByte('}')
	}
	appendOptStr(b, false, "expression", s.Expression)
	appendOptStr(b, false, "groupName", s.GroupName)
	appendOptStr(b, false, "offset", s.Offset)
	appendOptStr(b, false, "scale", s.Scale)
	appendOptBool(b, false, "signed", s.Signed)
	b.WriteByte('}')
}

func appendOptStr(b *strings.Builder, first bool, key string, val *string) bool {
	if val == nil {
		return first
	}
	if !first {
		b.WriteByte(',')
	}
	b.WriteByte('"')
	b.WriteString(key)
	b.WriteString(`":`)
	appendQuotedString(b, *val)
	return false
}

func appendOptInt(b *strings.Builder, first bool, key string, val *int) bool {
	if val == nil {
		return first
	}
	if !first {
		b.WriteByte(',')
	}
	b.WriteByte('"')
	b.WriteString(key)
	b.WriteString(`":`)
	b.WriteString(strconv.Itoa(*val))
	return false
}

func appendOptBool(b *strings.Builder, first bool, key string, val *bool) bool {
	if val == nil {
		return first
	}
	if !first {
		b.WriteByte(',')
	}
	b.WriteByte('"')
	b.WriteString(key)
	b.WriteString(`":`)
	if *val {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	return false
}

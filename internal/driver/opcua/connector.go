package opcua

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gopcua "github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/driver/converter"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

type parsedMapping struct {
	cfg    canonical.ConnectorMapping
	nodeID *ua.NodeID
}

// Connector implements an OPC-UA client southbound connector backed by pure-Go gopcua (MIT, zero CGO).
// Enforces zero-plaintext secretRef resolution, explicit allowLanPlaintext + LAN host guard for
// securityPolicy=None, symlink-contained clientCertFile loading, batch Read polling, automatic
// reconnect on link loss, and synchronous Write write-back.
type Connector struct {
	cfg            canonical.Connector
	secretsBaseDir string
	configBaseDir  string
	onError        func(errCode string)
	logger         *slog.Logger

	endpointURL    string
	securityPolicy string
	securityMode   ua.MessageSecurityMode
	authMode       string
	username       string
	secret         secrets.SecretString
	hasSecret      bool
	certDER        []byte
	privKey        *rsa.PrivateKey
	timeout        time.Duration
	pollInterval   time.Duration

	mappings []parsedMapping
	writeMap map[string]parsedMapping // subDeviceKey + "\x00" + propertyKey

	clientMu sync.Mutex
	client   *gopcua.Client

	runMu      sync.Mutex
	running    bool
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	generation uint64
	emit       api.SampleHandler

	healthMu     sync.RWMutex
	errorCount   atomic.Uint64
	lastError    string
	lastErrorAt  time.Time
	lastSampleAt time.Time
}

// NewConnector constructs an OPC_UA connector using default /etc/thingslink-edge directories.
func NewConnector(cfg canonical.Connector, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithBaseDirs(cfg, "", "", onError, logger)
}

// NewConnectorWithSecretsDir allows overriding the secrets base directory in tests.
func NewConnectorWithSecretsDir(cfg canonical.Connector, secretsBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	return NewConnectorWithBaseDirs(cfg, secretsBaseDir, "", onError, logger)
}

// NewConnectorWithBaseDirs allows overriding both secrets and config base directories in tests.
func NewConnectorWithBaseDirs(cfg canonical.Connector, secretsBaseDir, configBaseDir string, onError func(errCode string), logger *slog.Logger) (*Connector, error) {
	valid, err := cfg.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	if valid.ConnectorType != "OPC_UA" {
		return nil, fmt.Errorf("expected connectorType OPC_UA, got %s", valid.ConnectorType)
	}
	if logger == nil {
		logger = slog.Default()
	}

	epURL := strings.TrimSpace(*valid.Endpoint.EndpointURL)
	u, err := url.Parse(epURL)
	if err != nil || u.Scheme != "opc.tcp" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("invalid OPC_UA endpointUrl")
	}

	secPolicyName := *valid.Endpoint.SecurityPolicy
	secPolicyURI, err := mapSecurityPolicyURI(secPolicyName)
	if err != nil {
		return nil, err
	}
	secMode, err := mapSecurityMode(*valid.Endpoint.SecurityMode)
	if err != nil {
		return nil, err
	}

	if secPolicyName == "None" {
		if valid.Endpoint.AllowLanPlaintext == nil || !*valid.Endpoint.AllowLanPlaintext {
			return nil, fmt.Errorf("OPC_UA securityPolicy=None requires allowLanPlaintext=true")
		}
		if err := requireLANOrLoopbackHost(u.Hostname()); err != nil {
			return nil, fmt.Errorf("OPC_UA securityPolicy=None refused for non-LAN host %q: %w", u.Hostname(), err)
		}
	}

	authMode := *valid.Endpoint.AuthMode
	c := &Connector{
		cfg:            valid,
		secretsBaseDir: secretsBaseDir,
		configBaseDir:  configBaseDir,
		onError:        onError,
		logger:         logger,
		endpointURL:    epURL,
		securityPolicy: secPolicyURI,
		securityMode:   secMode,
		authMode:       authMode,
		timeout:        5 * time.Second,
		pollInterval:   time.Duration(valid.PollIntervalMs) * time.Millisecond,
		writeMap:       make(map[string]parsedMapping),
	}
	if valid.Endpoint.TimeoutMs != nil && *valid.Endpoint.TimeoutMs > 0 {
		c.timeout = time.Duration(*valid.Endpoint.TimeoutMs) * time.Millisecond
	}
	if valid.Endpoint.Username != nil {
		c.username = *valid.Endpoint.Username
	}
	if valid.Endpoint.SecretRef != nil && *valid.Endpoint.SecretRef != "" {
		sec, err := secrets.ResolveSecretRefWithBaseDir(*valid.Endpoint.SecretRef, secretsBaseDir)
		if err != nil {
			return nil, fmt.Errorf("resolve OPC_UA secretRef: %w", err)
		}
		c.secret = sec
		c.hasSecret = true
	}

	if authMode == "X509" {
		if valid.Endpoint.ClientCertFile == nil || !c.hasSecret {
			return nil, fmt.Errorf("OPC_UA authMode=X509 requires clientCertFile and secretRef")
		}
		certPEM, err := secrets.LoadContainedFile(*valid.Endpoint.ClientCertFile, configBaseDir, 1048576)
		if err != nil {
			return nil, fmt.Errorf("load OPC_UA clientCertFile: %w", err)
		}
		der, err := parseCertDER(certPEM)
		if err != nil {
			return nil, fmt.Errorf("parse OPC_UA clientCertFile: %w", err)
		}
		key, err := parseRSAPrivateKey([]byte(c.secret.Value()))
		if err != nil {
			return nil, fmt.Errorf("parse OPC_UA X509 private key from secretRef: %w", err)
		}
		c.certDER = der
		c.privKey = key
	} else if secPolicyName != "None" {
		// Encrypted/signed OPC-UA channels require an application instance cert/key pair.
		if valid.Endpoint.ClientCertFile != nil && c.hasSecret && authMode == "ANONYMOUS" {
			certPEM, err := secrets.LoadContainedFile(*valid.Endpoint.ClientCertFile, configBaseDir, 1048576)
			if err != nil {
				return nil, fmt.Errorf("load OPC_UA clientCertFile: %w", err)
			}
			der, err := parseCertDER(certPEM)
			if err != nil {
				return nil, fmt.Errorf("parse OPC_UA clientCertFile: %w", err)
			}
			key, err := parseRSAPrivateKey([]byte(c.secret.Value()))
			if err != nil {
				return nil, fmt.Errorf("parse OPC_UA private key: %w", err)
			}
			c.certDER = der
			c.privKey = key
		} else {
			der, key, err := generateEphemeralAppCert()
			if err != nil {
				return nil, fmt.Errorf("generate OPC_UA channel app cert: %w", err)
			}
			c.certDER = der
			c.privKey = key
		}
	}

	c.mappings = make([]parsedMapping, 0, len(valid.Mappings))
	for i, m := range valid.Mappings {
		if m.NodeID == nil || strings.TrimSpace(*m.NodeID) == "" {
			return nil, fmt.Errorf("mappings[%d].nodeId is required", i)
		}
		nid, err := ua.ParseNodeID(*m.NodeID)
		if err != nil {
			return nil, fmt.Errorf("mappings[%d].nodeId %q: %w", i, *m.NodeID, err)
		}
		pm := parsedMapping{cfg: m, nodeID: nid}
		c.mappings = append(c.mappings, pm)
		if m.Writable {
			c.writeMap[m.SubDeviceKey+"\x00"+m.PropertyKey] = pm
		}
	}

	return c, nil
}

func (c *Connector) ID() string   { return c.cfg.ConnectorID }
func (c *Connector) Type() string { return c.cfg.ConnectorType }

// Start begins periodic OPC-UA batch Read polling with automatic reconnect on failures.
func (c *Connector) Start(ctx context.Context, generation uint64, emit api.SampleHandler) error {
	c.runMu.Lock()
	if c.running {
		c.runMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.running = true
	c.cancel = cancel
	c.generation = generation
	c.emit = emit
	c.wg.Add(1)
	c.runMu.Unlock()

	go c.pollLoop(runCtx, generation, emit)
	return nil
}

// Stop cancels the poll loop and closes any active OPC-UA session cleanly.
func (c *Connector) Stop(ctx context.Context) error {
	c.runMu.Lock()
	if !c.running {
		c.runMu.Unlock()
		c.closeClient()
		return nil
	}
	c.running = false
	cancel := c.cancel
	c.cancel = nil
	c.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	c.closeClient()
	return nil
}

// Health returns thread-safe runtime health for this OPC_UA connector.
func (c *Connector) Health() api.ConnectorHealth {
	c.runMu.Lock()
	running := c.running
	c.runMu.Unlock()

	c.healthMu.RLock()
	lastErr := c.lastError
	lastErrAt := c.lastErrorAt
	lastSampleAt := c.lastSampleAt
	c.healthMu.RUnlock()

	return api.ConnectorHealth{
		ID:           c.cfg.ConnectorID,
		Name:         c.cfg.Name,
		Type:         c.cfg.ConnectorType,
		Running:      running,
		ErrorCount:   c.errorCount.Load(),
		LastError:    lastErr,
		LastErrorAt:  lastErrAt,
		LastSampleAt: lastSampleAt,
	}
}

// Write writes a property value back to the mapped OPC-UA NodeID.
func (c *Connector) Write(ctx context.Context, cmd api.WriteCommand) error {
	pm, ok := c.writeMap[cmd.SubDeviceKey+"\x00"+cmd.PropertyKey]
	if !ok {
		return fmt.Errorf("OPC_UA mapping for %s.%s is not writable", cmd.SubDeviceKey, cmd.PropertyKey)
	}
	writeCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	client, err := c.ensureConnected(writeCtx)
	if err != nil {
		c.recordErr("OPCUA_CONNECT_ERROR", err)
		return err
	}

	// Probe existing node type when available so integer/float32/float64 types match server expectations.
	var targetType ua.TypeID
	if probeResp, pErr := client.Read(writeCtx, &ua.ReadRequest{
		MaxAge:             0,
		TimestampsToReturn: ua.TimestampsToReturnNeither,
		NodesToRead: []*ua.ReadValueID{{
			NodeID:      pm.nodeID,
			AttributeID: ua.AttributeIDValue,
		}},
	}); pErr == nil && probeResp != nil && len(probeResp.Results) == 1 &&
		probeResp.Results[0].Status == ua.StatusOK && probeResp.Results[0].Value != nil {
		targetType = probeResp.Results[0].Value.Type()
	}

	variant, err := jsonToVariant(cmd.Value, targetType)
	if err != nil {
		c.recordErr("OPCUA_WRITE_ENCODE_ERROR", err)
		return err
	}

	resp, err := client.Write(writeCtx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{{
			NodeID:      pm.nodeID,
			AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{
				EncodingMask: ua.DataValueValue,
				Value:        variant,
			},
		}},
	})
	if err != nil {
		c.closeClient()
		c.recordErr("OPCUA_WRITE_ERROR", err)
		return err
	}
	if resp == nil || len(resp.Results) == 0 || resp.Results[0] != ua.StatusOK {
		status := ua.StatusBadUnexpectedError
		if resp != nil && len(resp.Results) > 0 {
			status = resp.Results[0]
		}
		err := fmt.Errorf("OPC_UA write %s returned status %v", pm.nodeID.String(), status)
		c.recordErr("OPCUA_WRITE_REJECTED", err)
		return err
	}
	return nil
}

func (c *Connector) pollLoop(ctx context.Context, generation uint64, emit api.SampleHandler) {
	defer c.wg.Done()
	// Execute immediate initial poll before waiting on ticker.
	c.pollOnce(ctx, generation, emit)

	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pollOnce(ctx, generation, emit)
		}
	}
}

func (c *Connector) pollOnce(ctx context.Context, generation uint64, emit api.SampleHandler) {
	pollCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	client, err := c.ensureConnected(pollCtx)
	if err != nil {
		c.recordErr("OPCUA_CONNECT_ERROR", err)
		return
	}

	readIDs := make([]*ua.ReadValueID, len(c.mappings))
	for i, pm := range c.mappings {
		readIDs[i] = &ua.ReadValueID{
			NodeID:      pm.nodeID,
			AttributeID: ua.AttributeIDValue,
		}
	}

	resp, err := client.Read(pollCtx, &ua.ReadRequest{
		MaxAge:             0,
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead:        readIDs,
	})
	if err != nil {
		c.closeClient()
		c.recordErr("OPCUA_READ_ERROR", err)
		return
	}
	if resp == nil || len(resp.Results) != len(c.mappings) {
		c.recordErr("OPCUA_READ_MISMATCH", fmt.Errorf("unexpected OPC_UA read result length"))
		return
	}

	now := time.Now().UTC()
	type groupKey struct {
		subDeviceKey string
		modelVersion string
	}
	grouped := make(map[groupKey]map[string]json.RawMessage)

	for i, res := range resp.Results {
		pm := c.mappings[i]
		if res.Status != ua.StatusOK || res.Value == nil {
			c.recordErr("OPCUA_NODE_BAD_STATUS", fmt.Errorf("node %s status=%v", pm.nodeID.String(), res.Status))
			continue
		}
		val, err := variantToGoValue(res.Value)
		if err != nil {
			c.recordErr("OPCUA_DECODE_ERROR", err)
			continue
		}
		rawJSON, err := converter.Pipeline(val, pm.cfg.Converters)
		if err != nil {
			c.recordErr("OPCUA_CONVERTER_ERROR", err)
			continue
		}
		mv := "1.0.0"
		if pm.cfg.ModelVersion != nil && *pm.cfg.ModelVersion != "" {
			mv = *pm.cfg.ModelVersion
		}
		gk := groupKey{subDeviceKey: pm.cfg.SubDeviceKey, modelVersion: mv}
		if grouped[gk] == nil {
			grouped[gk] = make(map[string]json.RawMessage)
		}
		grouped[gk][pm.cfg.PropertyKey] = rawJSON
	}

	for gk, props := range grouped {
		if len(props) == 0 {
			continue
		}
		c.healthMu.Lock()
		c.lastSampleAt = now
		c.healthMu.Unlock()
		if emit != nil {
			emit(ctx, api.PointSample{
				ConnectorID:   c.cfg.ConnectorID,
				ConnectorType: c.cfg.ConnectorType,
				SubDeviceKey:  gk.subDeviceKey,
				ModelVersion:  gk.modelVersion,
				Properties:    props,
				ObservedAt:    now,
				Generation:    generation,
			})
		}
	}
}

func (c *Connector) ensureConnected(ctx context.Context) (*gopcua.Client, error) {
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	if c.client != nil && c.client.State() == gopcua.Connected {
		return c.client, nil
	}
	if c.client != nil {
		_ = c.client.Close(context.Background())
		c.client = nil
	}

	endpoints, err := gopcua.GetEndpoints(ctx, c.endpointURL, gopcua.DialTimeout(c.timeout), gopcua.RequestTimeout(c.timeout))
	if err != nil {
		return nil, fmt.Errorf("OPC_UA GetEndpoints: %w", err)
	}
	ep, err := gopcua.SelectEndpoint(endpoints, c.securityPolicy, c.securityMode)
	if err != nil {
		return nil, fmt.Errorf("OPC_UA SelectEndpoint(%s/%s): %w", c.securityPolicy, c.securityMode, err)
	}

	opts := []gopcua.Option{
		gopcua.DialTimeout(c.timeout),
		gopcua.RequestTimeout(c.timeout),
		gopcua.AutoReconnect(false),
	}

	switch c.authMode {
	case "ANONYMOUS":
		opts = append(opts, gopcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), gopcua.AuthAnonymous())
	case "USERNAME":
		opts = append(opts,
			gopcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName),
			gopcua.AuthUsername(c.username, c.secret.Value()),
		)
	case "X509":
		opts = append(opts,
			gopcua.SecurityFromEndpoint(ep, ua.UserTokenTypeCertificate),
			gopcua.Certificate(c.certDER),
			gopcua.PrivateKey(c.privKey),
			gopcua.AuthCertificate(c.certDER),
			gopcua.AuthPrivateKey(c.privKey),
		)
	default:
		return nil, fmt.Errorf("unsupported OPC_UA authMode %q", c.authMode)
	}

	if c.authMode != "X509" && len(c.certDER) > 0 && c.privKey != nil {
		opts = append(opts, gopcua.Certificate(c.certDER), gopcua.PrivateKey(c.privKey))
	}

	client, err := gopcua.NewClient(c.endpointURL, opts...)
	if err != nil {
		return nil, fmt.Errorf("OPC_UA NewClient: %w", err)
	}
	if err := client.Connect(ctx); err != nil {
		_ = client.Close(context.Background())
		return nil, fmt.Errorf("OPC_UA Connect: %w", err)
	}
	c.client = client
	return client, nil
}

func (c *Connector) closeClient() {
	c.clientMu.Lock()
	cl := c.client
	c.client = nil
	c.clientMu.Unlock()
	if cl != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = cl.Close(closeCtx)
		cancel()
	}
}

func (c *Connector) recordErr(code string, err error) {
	c.errorCount.Add(1)
	c.healthMu.Lock()
	c.lastError = err.Error()
	c.lastErrorAt = time.Now().UTC()
	c.healthMu.Unlock()
	if c.onError != nil {
		c.onError(code)
	}
	c.logger.Warn("opcua connector error", "connectorId", c.cfg.ConnectorID, "code", code, "error", err)
}

// ProbeEndpoint performs a controlled GetEndpoints discovery probe against a single explicit opc.tcp:// endpoint.
func ProbeEndpoint(ctx context.Context, endpointURL string, timeout time.Duration) (serverName string, securityPolicies []string, err error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoints, err := gopcua.GetEndpoints(pCtx, endpointURL, gopcua.DialTimeout(timeout), gopcua.RequestTimeout(timeout))
	if err != nil {
		return "", nil, err
	}
	seen := make(map[string]struct{})
	for _, ep := range endpoints {
		if ep == nil {
			continue
		}
		if serverName == "" && ep.Server != nil && ep.Server.ApplicationName != nil && ep.Server.ApplicationName.Text != "" {
			serverName = ep.Server.ApplicationName.Text
		}
		if ep.SecurityPolicyURI != "" {
			short := strings.TrimPrefix(ep.SecurityPolicyURI, ua.SecurityPolicyURIPrefix)
			if _, ok := seen[short]; !ok {
				seen[short] = struct{}{}
				securityPolicies = append(securityPolicies, short)
			}
		}
	}
	return serverName, securityPolicies, nil
}

func mapSecurityPolicyURI(policy string) (string, error) {
	switch policy {
	case "None":
		return ua.SecurityPolicyURINone, nil
	case "Basic256Sha256":
		return ua.SecurityPolicyURIBasic256Sha256, nil
	case "Aes128Sha256RsaOaep":
		return ua.SecurityPolicyURIAes128Sha256RsaOaep, nil
	default:
		return "", fmt.Errorf("unsupported OPC_UA securityPolicy %q", policy)
	}
}

func mapSecurityMode(mode string) (ua.MessageSecurityMode, error) {
	switch mode {
	case "None":
		return ua.MessageSecurityModeNone, nil
	case "Sign":
		return ua.MessageSecurityModeSign, nil
	case "SignAndEncrypt":
		return ua.MessageSecurityModeSignAndEncrypt, nil
	default:
		return ua.MessageSecurityModeInvalid, fmt.Errorf("unsupported OPC_UA securityMode %q", mode)
	}
}

func variantToGoValue(v *ua.Variant) (any, error) {
	if v == nil {
		return nil, fmt.Errorf("nil variant")
	}
	raw := v.Value()
	switch n := raw.(type) {
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("non-finite float32 value")
		}
		return f, nil
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, fmt.Errorf("non-finite float64 value")
		}
		return n, nil
	case int8:
		return int64(n), nil
	case int16:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case int64:
		return n, nil
	case uint8:
		return int64(n), nil
	case uint16:
		return int64(n), nil
	case uint32:
		return int64(n), nil
	case uint64:
		return strconv.FormatUint(n, 10), nil
	case bool:
		return n, nil
	case string:
		return n, nil
	case time.Time:
		return n.UTC().Format(time.RFC3339Nano), nil
	default:
		return fmt.Sprintf("%v", raw), nil
	}
}

func jsonToVariant(raw json.RawMessage, targetType ua.TypeID) (*ua.Variant, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("decode write JSON value: %w", err)
	}
	switch typed := val.(type) {
	case bool:
		return ua.NewVariant(typed)
	case string:
		return ua.NewVariant(typed)
	case json.Number:
		switch targetType {
		case ua.TypeIDFloat:
			f, err := typed.Float64()
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("invalid float32 number")
			}
			return ua.NewVariant(float32(f))
		case ua.TypeIDInt16:
			n, err := typed.Int64()
			if err != nil {
				return nil, err
			}
			return ua.NewVariant(int16(n))
		case ua.TypeIDInt32:
			n, err := typed.Int64()
			if err != nil {
				return nil, err
			}
			return ua.NewVariant(int32(n))
		case ua.TypeIDInt64:
			n, err := typed.Int64()
			if err != nil {
				return nil, err
			}
			return ua.NewVariant(n)
		case ua.TypeIDUint16:
			n, err := typed.Int64()
			if err != nil || n < 0 {
				return nil, fmt.Errorf("invalid uint16")
			}
			return ua.NewVariant(uint16(n))
		case ua.TypeIDUint32:
			n, err := typed.Int64()
			if err != nil || n < 0 {
				return nil, fmt.Errorf("invalid uint32")
			}
			return ua.NewVariant(uint32(n))
		case ua.TypeIDDouble:
			f, err := typed.Float64()
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("invalid float64 number")
			}
			return ua.NewVariant(f)
		default:
			if i, err := typed.Int64(); err == nil {
				return ua.NewVariant(i)
			}
			f, err := typed.Float64()
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("invalid numeric value")
			}
			return ua.NewVariant(f)
		}
	default:
		return nil, fmt.Errorf("unsupported OPC_UA write value type %T", val)
	}
}

func parseCertDER(pemOrDER []byte) ([]byte, error) {
	block, _ := pem.Decode(pemOrDER)
	if block != nil {
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, err
		}
		return block.Bytes, nil
	}
	if _, err := x509.ParseCertificate(pemOrDER); err != nil {
		return nil, err
	}
	return pemOrDER, nil
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("private key is not valid PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse RSA private key: %w", err)
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("OPC_UA private key must be RSA")
	}
	return rsaKey, nil
}

func generateEphemeralAppCert() ([]byte, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	appURI, _ := url.Parse("urn:thingslink:edge:opcua-client")
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "thingslink-edge-opcua-client"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageContentCommitment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:         []*url.URL{appURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return der, key, nil
}

func requireLANOrLoopbackHost(host string) error {
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("host %q must be a literal loopback or RFC1918 IP for securityPolicy=None", host)
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return nil
	}
	return fmt.Errorf("IP %s is not loopback or RFC1918 private LAN", ip.String())
}

package https

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

const (
	headerDeviceKey      = "X-TC-Device-Key"
	headerDeviceSecret   = "X-TC-Device-Secret"
	maxManifestBytes     = 64 * 1024
	maxSnapshotBytes     = 4 * 1024 * 1024 // 4 MiB hard cap on read-only snapshots
	maxBackfillRespBytes = 512 * 1024      // 512 KiB hard cap on backfill response
)

// ErrNotFound signals HTTP 404 (used for graceful legacy-cloud fallback from HTTPS gzip backfill to MQTT).
var ErrNotFound = errors.New("cloud endpoint returned HTTP 404")

var safeErrorCodeRe = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)

// Client communicates with ThingsLink Access HTTPS endpoints (/device-access/v1/edge/**)
// reusing hardened TLS/mTLS settings and device identity headers.
type Client struct {
	baseURL    string
	deviceKey  string
	creds      *secrets.Credentials
	httpClient *http.Client
}

// NewClient constructs a hardened HTTPS sync client enforcing TLS 1.2+ and hostname verification.
func NewClient(cfg config.CloudConfig, creds *secrets.Credentials) (*Client, error) {
	if creds == nil {
		return nil, fmt.Errorf("credentials are required")
	}
	parsed, err := url.Parse(strings.TrimSpace(cfg.HTTPSBaseURL))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("https_base_url must be a valid https:// URL")
	}

	tlsCfg := creds.TLSConfigForHost(parsed.Hostname())
	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}

	return &Client{
		baseURL:   strings.TrimRight(parsed.String(), "/"),
		deviceKey: cfg.ProjectKey + "/" + cfg.GatewayKey,
		creds:     creds,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   20 * time.Second,
		},
	}, nil
}

// CloseIdleConnections releases pooled idle HTTPS sockets.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// FetchSyncManifest calls GET /device-access/v1/edge/sync-manifest and returns the validated manifest + RTT.
// Never logs or returns accessToken contents on error.
func (c *Client) FetchSyncManifest(ctx context.Context) (envelope.SyncManifest, time.Duration, error) {
	endpoint := c.baseURL + envelope.SyncManifestPath()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return envelope.SyncManifest{}, 0, fmt.Errorf("create sync-manifest request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set(headerDeviceKey, c.deviceKey)
	if c.creds.Mode == config.AuthModeToken {
		req.Header.Set(headerDeviceSecret, c.creds.AccessToken())
	}

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	rtt := time.Since(start)
	if err != nil {
		return envelope.SyncManifest{}, rtt, fmt.Errorf("request sync-manifest: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		return envelope.SyncManifest{}, rtt, fmt.Errorf("read sync-manifest response: %w", err)
	}
	if len(body) > maxManifestBytes {
		return envelope.SyncManifest{}, rtt, fmt.Errorf("sync-manifest response exceeded %d bytes", maxManifestBytes)
	}
	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			ErrorCode string `json:"errorCode"`
		}
		if json.Unmarshal(body, &errBody) == nil && safeErrorCodeRe.MatchString(errBody.ErrorCode) {
			return envelope.SyncManifest{}, rtt, fmt.Errorf("sync-manifest returned HTTP %d (%s)", resp.StatusCode, errBody.ErrorCode)
		}
		return envelope.SyncManifest{}, rtt, fmt.Errorf("sync-manifest returned HTTP %d", resp.StatusCode)
	}

	manifest, err := envelope.DecodeSyncManifest(body)
	if err != nil {
		return envelope.SyncManifest{}, rtt, fmt.Errorf("decode sync-manifest: %w", err)
	}
	return manifest, rtt, nil
}

// FetchTopologySnapshot calls GET /device-access/v1/edge/snapshots/topology with optional If-None-Match.
func (c *Client) FetchTopologySnapshot(ctx context.Context, ifNoneMatch string) (*envelope.TopologySnapshot, string, bool, error) {
	raw, etag, notModified, err := c.fetchSnapshotRaw(ctx, envelope.TopologySnapshotPath(), ifNoneMatch)
	if err != nil || notModified {
		return nil, etag, notModified, err
	}
	var snap envelope.TopologySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, "", false, fmt.Errorf("decode topology snapshot: %w", err)
	}
	return &snap, etag, false, nil
}

// FetchThingModelsSnapshot calls GET /device-access/v1/edge/snapshots/thing-models with optional If-None-Match.
func (c *Client) FetchThingModelsSnapshot(ctx context.Context, ifNoneMatch string) (*envelope.ThingModelsSnapshot, string, bool, error) {
	raw, etag, notModified, err := c.fetchSnapshotRaw(ctx, envelope.ThingModelsSnapshotPath(), ifNoneMatch)
	if err != nil || notModified {
		return nil, etag, notModified, err
	}
	var snap envelope.ThingModelsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, "", false, fmt.Errorf("decode thing-models snapshot: %w", err)
	}
	return &snap, etag, false, nil
}

// FetchShadowsSnapshot calls GET /device-access/v1/edge/snapshots/shadows with optional If-None-Match.
func (c *Client) FetchShadowsSnapshot(ctx context.Context, ifNoneMatch string) (*envelope.GatewayShadowsSnapshot, string, bool, error) {
	raw, etag, notModified, err := c.fetchSnapshotRaw(ctx, envelope.ShadowsSnapshotPath(), ifNoneMatch)
	if err != nil || notModified {
		return nil, etag, notModified, err
	}
	var snap envelope.GatewayShadowsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, "", false, fmt.Errorf("decode shadows snapshot: %w", err)
	}
	return &snap, etag, false, nil
}

func (c *Client) fetchSnapshotRaw(ctx context.Context, path, ifNoneMatch string) ([]byte, string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, "", false, fmt.Errorf("create snapshot request %s: %w", path, err)
	}
	c.applyAuthHeaders(req)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if strings.TrimSpace(ifNoneMatch) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(ifNoneMatch))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("request snapshot %s: %w", path, err)
	}
	defer resp.Body.Close()

	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if etag == "" {
			etag = strings.TrimSpace(ifNoneMatch)
		}
		return nil, etag, true, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", false, fmt.Errorf("%s: %w", path, ErrNotFound)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBytes+1))
	if err != nil {
		return nil, "", false, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	if len(body) > maxSnapshotBytes {
		return nil, "", false, fmt.Errorf("snapshot %s exceeded %d bytes", path, maxSnapshotBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, formatSafeHTTPError(path, resp.StatusCode, body)
	}
	return body, etag, false, nil
}

// EncodeBackfillBatchGzip serializes req and compresses it with pure-Go stdlib gzip,
// enforcing client-side raw (<= 1.8 MiB) and compressed (<= 480 KiB) bounds so we never hit server limits.
func EncodeBackfillBatchGzip(req envelope.HTTPBackfillBatchRequest, maxRawBytes, maxCompressedBytes int) (rawLen int, gzBytes []byte, err error) {
	if maxRawBytes <= 0 || maxRawBytes > envelope.HTTPBackfillSafeRawBytes {
		maxRawBytes = envelope.HTTPBackfillSafeRawBytes
	}
	if maxCompressedBytes <= 0 || maxCompressedBytes > envelope.HTTPBackfillSafeCompressedBytes {
		maxCompressedBytes = envelope.HTTPBackfillSafeCompressedBytes
	}
	if len(req.Items) < 1 || len(req.Items) > envelope.HTTPBackfillMaxItems {
		return 0, nil, fmt.Errorf("backfill batch items count %d out of 1..%d", len(req.Items), envelope.HTTPBackfillMaxItems)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return 0, nil, fmt.Errorf("marshal backfill batch: %w", err)
	}
	if len(raw) > maxRawBytes {
		return len(raw), nil, fmt.Errorf("backfill raw JSON %d exceeds safe cap %d", len(raw), maxRawBytes)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return len(raw), nil, fmt.Errorf("gzip backfill batch: %w", err)
	}
	if err := gz.Close(); err != nil {
		return len(raw), nil, fmt.Errorf("close gzip backfill writer: %w", err)
	}
	if buf.Len() > maxCompressedBytes {
		return len(raw), nil, fmt.Errorf("backfill gzip body %d exceeds safe cap %d", buf.Len(), maxCompressedBytes)
	}
	return len(raw), buf.Bytes(), nil
}

// SendBackfillBatchGzip submits a gzip-compressed batch to POST /device-access/v1/edge/backfill/batch.
func (c *Client) SendBackfillBatchGzip(
	ctx context.Context,
	reqPayload envelope.HTTPBackfillBatchRequest,
	maxRawBytes int,
	maxCompressedBytes int,
) (envelope.HTTPBackfillBatchResponse, error) {
	_, gzBytes, err := EncodeBackfillBatchGzip(reqPayload, maxRawBytes, maxCompressedBytes)
	if err != nil {
		return envelope.HTTPBackfillBatchResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+envelope.BackfillBatchPath(), bytes.NewReader(gzBytes))
	if err != nil {
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("create backfill batch request: %w", err)
	}
	c.applyAuthHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("post backfill batch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("backfill batch: %w", ErrNotFound)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBackfillRespBytes+1))
	if err != nil {
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("read backfill batch response: %w", err)
	}
	if len(body) > maxBackfillRespBytes {
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("backfill batch response exceeded %d bytes", maxBackfillRespBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return envelope.HTTPBackfillBatchResponse{}, formatSafeHTTPError("backfill batch", resp.StatusCode, body)
	}
	var parsed envelope.HTTPBackfillBatchResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("decode backfill batch response: %w", err)
	}
	if parsed.BatchID != reqPayload.BatchID || len(parsed.Results) == 0 {
		return envelope.HTTPBackfillBatchResponse{}, fmt.Errorf("backfill batch unexpected response (batchId=%q results=%d)",
			parsed.BatchID, len(parsed.Results))
	}
	return parsed, nil
}

func (c *Client) applyAuthHeaders(req *http.Request) {
	req.Header.Set(headerDeviceKey, c.deviceKey)
	if c.creds.Mode == config.AuthModeToken {
		req.Header.Set(headerDeviceSecret, c.creds.AccessToken())
	}
}

func formatSafeHTTPError(op string, statusCode int, body []byte) error {
	var errBody struct {
		ErrorCode string `json:"errorCode"`
	}
	if json.Unmarshal(body, &errBody) == nil && safeErrorCodeRe.MatchString(errBody.ErrorCode) {
		return fmt.Errorf("%s returned HTTP %d (%s)", op, statusCode, errBody.ErrorCode)
	}
	return fmt.Errorf("%s returned HTTP %d", op, statusCode)
}

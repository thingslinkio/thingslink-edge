package https

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

func newTestHTTPSClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "access.token")
	if err := os.WriteFile(tokPath, []byte("test-token-123\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	caPath := filepath.Join(dir, "ca.crt")
	certDER := srv.TLS.Certificates[0].Certificate[0]
	if _, err := x509.ParseCertificate(certDER); err != nil {
		t.Fatalf("parse server cert: %v", err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	cfg := config.DefaultConfig().Cloud
	cfg.HTTPSBaseURL = srv.URL
	cfg.ProjectKey = "proj-1"
	cfg.GatewayKey = "gw-1"
	cfg.Auth.Mode = config.AuthModeToken
	cfg.Auth.AccessTokenFile = tokPath
	cfg.TLS.CACertFile = caPath

	creds, err := secrets.Load(cfg)
	if err != nil {
		t.Fatalf("secrets.Load: %v", err)
	}
	cli, err := NewClient(cfg, creds)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return cli
}

func TestSnapshotsETag304AndGzipBackfillBatch(t *testing.T) {
	ctx := context.Background()
	return404 := false
	returnBad200 := false
	var sawGzipEncoding bool
	var receivedItems int

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case envelope.TopologySnapshotPath():
			if r.Header.Get("If-None-Match") == `"sha256:topo1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"sha256:topo1"`)
			_ = json.NewEncoder(w).Encode(envelope.TopologySnapshot{
				GatewayID:        "gw-1",
				TopologyRevision: "rev-1",
				SubDevices: []envelope.TopologySubDeviceItem{
					{SubDeviceID: "sd-1", SubDeviceKey: "esp32-01", DeviceTypeID: "dt-1", ModelVersion: "1.0.0", Enabled: true},
				},
			})

		case envelope.ThingModelsSnapshotPath():
			if r.Header.Get("If-None-Match") == `"sha256:tm1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"sha256:tm1"`)
			_ = json.NewEncoder(w).Encode(envelope.ThingModelsSnapshot{
				GatewayID: "gw-1",
				Models: []envelope.ThingModelSchemaItem{
					{DeviceTypeID: "dt-1", TypeKey: "t1", ModelVersion: "1.0.0", SchemaDigest: "sha256:abc"},
				},
			})

		case envelope.ShadowsSnapshotPath():
			if r.Header.Get("If-None-Match") == `"sha256:sh1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"sha256:sh1"`)
			_ = json.NewEncoder(w).Encode(envelope.GatewayShadowsSnapshot{
				GatewayID: "gw-1",
				Shadows: []envelope.SubDeviceDesiredShadowItem{
					{SubDeviceID: "sd-1", SubDeviceKey: "esp32-01", DesiredVersion: 4, Desired: json.RawMessage(`{"target":22}`)},
				},
			})

		case envelope.BackfillBatchPath():
			if return404 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if returnBad200 {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(envelope.HTTPBackfillBatchResponse{
					BatchID: "00000000-0000-7000-8000-000000000000",
					Results: nil,
				})
				return
			}
			sawGzipEncoding = r.Header.Get("Content-Encoding") == "gzip"
			gr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer gr.Close()
			raw, _ := io.ReadAll(gr)
			var req envelope.HTTPBackfillBatchRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			receivedItems = len(req.Items)
			results := make([]envelope.HTTPBackfillItemResult, 0, len(req.Items))
			for _, it := range req.Items {
				results = append(results, envelope.HTTPBackfillItemResult{
					MessageID: it.MessageID,
					Status:    "PERSISTED",
				})
			}
			_ = json.NewEncoder(w).Encode(envelope.HTTPBackfillBatchResponse{
				BatchID:    req.BatchID,
				ServerTime: "2026-12-30T12:00:00Z",
				Results:    results,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := newTestHTTPSClient(t, srv)
	defer cli.CloseIdleConnections()

	// 1. Topology 200 -> 304
	topo, etag, notMod, err := cli.FetchTopologySnapshot(ctx, "")
	if err != nil || notMod || etag != `"sha256:topo1"` || topo == nil || len(topo.SubDevices) != 1 {
		t.Fatalf("FetchTopologySnapshot 200 failed: topo=%+v etag=%s notMod=%v err=%v", topo, etag, notMod, err)
	}
	topo304, _, notMod, err := cli.FetchTopologySnapshot(ctx, etag)
	if err != nil || !notMod || topo304 != nil {
		t.Fatalf("FetchTopologySnapshot 304 failed: notMod=%v err=%v", notMod, err)
	}

	// 2. ThingModels 200 -> 304
	tm, tmEtag, notMod, err := cli.FetchThingModelsSnapshot(ctx, "")
	if err != nil || notMod || tmEtag != `"sha256:tm1"` || tm == nil || len(tm.Models) != 1 {
		t.Fatalf("FetchThingModelsSnapshot 200 failed: %v", err)
	}
	if _, _, notMod, err := cli.FetchThingModelsSnapshot(ctx, tmEtag); err != nil || !notMod {
		t.Fatalf("FetchThingModelsSnapshot 304 failed: notMod=%v err=%v", notMod, err)
	}

	// 3. Shadows 200 -> 304
	sh, shEtag, notMod, err := cli.FetchShadowsSnapshot(ctx, "")
	if err != nil || notMod || shEtag != `"sha256:sh1"` || sh == nil || len(sh.Shadows) != 1 {
		t.Fatalf("FetchShadowsSnapshot 200 failed: %v", err)
	}
	if _, _, notMod, err := cli.FetchShadowsSnapshot(ctx, shEtag); err != nil || !notMod {
		t.Fatalf("FetchShadowsSnapshot 304 failed: notMod=%v err=%v", notMod, err)
	}

	// 4. Streaming gzip backfill batch
	batchID, _ := envelope.NewUUIDv7()
	msgID, _ := envelope.NewUUIDv7()
	resp, err := cli.SendBackfillBatchGzip(ctx, envelope.HTTPBackfillBatchRequest{
		BatchID: batchID,
		Items: []envelope.HTTPBackfillItem{{
			MessageID:    msgID,
			SubDeviceKey: "esp32-01",
			ModelVersion: "1.0.0",
			OccurredAt:   "2026-12-30T11:59:00Z",
			Properties:   json.RawMessage(`{"temp":24.1}`),
		}},
	}, envelope.HTTPBackfillSafeRawBytes, envelope.HTTPBackfillSafeCompressedBytes)
	if err != nil || !sawGzipEncoding || receivedItems != 1 || len(resp.Results) != 1 || resp.Results[0].Status != "PERSISTED" {
		t.Fatalf("SendBackfillBatchGzip failed: gzip=%v count=%d resp=%+v err=%v", sawGzipEncoding, receivedItems, resp, err)
	}

	// 5. Unexpected 200 OK payload (mismatched batchId / empty results) returns a normal error
	//    and MUST NOT wrap ErrNotFound (only true HTTP 404 may trigger MQTT fallback).
	returnBad200 = true
	_, err = cli.SendBackfillBatchGzip(ctx, envelope.HTTPBackfillBatchRequest{
		BatchID: batchID,
		Items: []envelope.HTTPBackfillItem{{
			MessageID:    msgID,
			SubDeviceKey: "esp32-01",
			OccurredAt:   "2026-12-30T11:59:00Z",
			Properties:   json.RawMessage(`{"temp":24.1}`),
		}},
	}, envelope.HTTPBackfillSafeRawBytes, envelope.HTTPBackfillSafeCompressedBytes)
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected non-ErrNotFound error on malformed 200 response, got %v", err)
	}
	returnBad200 = false

	// 6. Legacy cloud 404 returns ErrNotFound so Pacer falls back to MQTT.
	return404 = true
	if _, err := cli.SendBackfillBatchGzip(ctx, envelope.HTTPBackfillBatchRequest{
		BatchID: batchID,
		Items: []envelope.HTTPBackfillItem{{
			MessageID:    msgID,
			SubDeviceKey: "esp32-01",
			OccurredAt:   "2026-12-30T11:59:00Z",
			Properties:   json.RawMessage(`{"temp":24.1}`),
		}},
	}, envelope.HTTPBackfillSafeRawBytes, envelope.HTTPBackfillSafeCompressedBytes); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on 404, got %v", err)
	}
}

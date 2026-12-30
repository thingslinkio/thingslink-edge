package httpproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/lan/broker"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

func TestLANHTTPProxyAuthSpoofGuardAndShadowDesired(t *testing.T) {
	secret := "tlelc1.httpproxysecret00000000000000000000"
	salt := []byte("0123456789abcdef")
	hash := pbkdf2.Key([]byte(secret), salt, 100000, 32, sha256.New)

	auth := broker.NewAuthenticator("proj1", time.Now)
	auth.UpdateFromSnapshot(envelope.TopologySnapshot{
		GatewayID:        "gw1",
		TopologyRevision: "1",
		SubDevices: []envelope.TopologySubDeviceItem{
			{
				SubDeviceID:  "s1",
				SubDeviceKey: "sensor_http_1",
				ModelVersion: "1.0.0",
				Enabled:      true,
				LocalCredentials: []envelope.LocalCredentialHashView{
					{
						CredentialID:     "c1",
						CredentialPrefix: secret[:15],
						HashAlgorithm:    "PBKDF2_HMAC_SHA256",
						HashIterations:   100000,
						SaltB64:          base64.StdEncoding.EncodeToString(salt),
						SecretHashB64:    base64.StdEncoding.EncodeToString(hash),
					},
				},
			},
		},
	})

	reported := false
	proxy := New(config.LANHTTPProxyConfig{
		Enabled:         true,
		ListenAddr:      "127.0.0.1:0",
		MaxBodyBytes:    4096,
		RateLimitPerSec: 50,
	}, auth, Handlers{
		OnPropertyReport: func(_ context.Context, subKey, _ string, props map[string]json.RawMessage, _ time.Time) {
			if subKey == "sensor_http_1" && string(props["humidity"]) == "55" {
				reported = true
			}
		},
		GetDesiredShadow: func(_ context.Context, subKey string) (*DesiredShadowView, error) {
			return &DesiredShadowView{
				SubDeviceKey:   subKey,
				DesiredVersion: 4,
				Desired:        map[string]any{"interval": 30},
				Delta:          map[string]any{"interval": 30},
			}, nil
		},
	}, nil)

	addr, err := proxy.Start()
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer func() { _ = proxy.Shutdown(context.Background()) }()

	// Cross-device spoofing -> 403
	spoofReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/lan/v1/sub-devices/other_dev/properties", bytes.NewBufferString(`{"humidity":55}`))
	spoofReq.SetBasicAuth("proj1/sensor_http_1", secret)
	resp, err := http.DefaultClient.Do(spoofReq)
	if err != nil {
		t.Fatalf("spoof req: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-device spoof, got %d", resp.StatusCode)
	}

	// Valid POST properties -> 202
	postReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/lan/v1/sub-devices/sensor_http_1/properties", bytes.NewBufferString(`{"humidity":55}`))
	postReq.SetBasicAuth("proj1/sensor_http_1", secret)
	resp2, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatalf("post req: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusAccepted || !reported {
		t.Fatalf("expected 202 and reported=true, got status=%d reported=%v", resp2.StatusCode, reported)
	}

	// Valid GET desired shadow -> 200
	getReq, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/lan/v1/sub-devices/sensor_http_1/shadow/desired", nil)
	getReq.Header.Set("X-TC-Device-Key", "proj1/sensor_http_1")
	getReq.Header.Set("X-TC-Device-Secret", secret)
	resp3, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("get shadow: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp3.StatusCode)
	}
	var view DesiredShadowView
	if err := json.NewDecoder(resp3.Body).Decode(&view); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	if view.DesiredVersion != 4 || view.Delta["interval"].(float64) != 30 {
		t.Fatalf("unexpected desired view: %+v", view)
	}
}

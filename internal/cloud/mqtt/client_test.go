package mqtt

import (
	"testing"

	paho "github.com/eclipse/paho.mqtt.golang"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/storage/secrets"
)

func TestApplyConnectAuthSetsCanonicalUsernameInX509MTLSMode(t *testing.T) {
	cfg := config.CloudConfig{
		ProjectKey: "proj_mtls_1",
		GatewayKey: "gw_mtls_1",
	}

	opts := paho.NewClientOptions()
	applyConnectAuth(opts, cfg, &secrets.Credentials{
		Mode: config.AuthModeX509MTLS,
	})
	if opts.Username != "proj_mtls_1/gw_mtls_1" {
		t.Fatalf("expected canonical username proj_mtls_1/gw_mtls_1 in x509_mtls mode, got %q", opts.Username)
	}
	if opts.Password != "" {
		t.Fatalf("expected empty password in x509_mtls mode, got len=%d", len(opts.Password))
	}
}

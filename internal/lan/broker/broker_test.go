package broker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"
	"golang.org/x/crypto/pbkdf2"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
)

func makeLocalCred(id, secret string, exp *string) envelope.LocalCredentialHashView {
	salt := []byte("0123456789abcdef")
	hash := pbkdf2.Key([]byte(secret), salt, 100000, 32, sha256.New)
	return envelope.LocalCredentialHashView{
		CredentialID:     id,
		CredentialPrefix: secret[:15],
		HashAlgorithm:    "PBKDF2_HMAC_SHA256",
		HashIterations:   100000,
		SaltB64:          base64.StdEncoding.EncodeToString(salt),
		SecretHashB64:    base64.StdEncoding.EncodeToString(hash),
		ExpiresAt:        exp,
	}
}

func TestBrokerPBKDF2AuthACLIsolationAndKickOnRevoke(t *testing.T) {
	const projectKey = "proj_l2c"
	secret1 := "tlelc1.validsecretpayload000000000000000000"
	expiredAt := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)

	auth := NewAuthenticator(projectKey, time.Now)
	auth.UpdateFromSnapshot(envelope.TopologySnapshot{
		GatewayID:        "gw-1",
		TopologyRevision: "1",
		SubDevices: []envelope.TopologySubDeviceItem{
			{
				SubDeviceID:  "sub-1",
				SubDeviceKey: "esp32_01",
				ModelVersion: "1.2.0",
				Enabled:      true,
				LocalCredentials: []envelope.LocalCredentialHashView{
					makeLocalCred("cred-1", secret1, nil),
					makeLocalCred("cred-exp", "tlelc1.expiredsecret00000000000000000000", &expiredAt),
				},
			},
		},
	})

	// Expired credential must be rejected.
	if dec := auth.Authenticate("127.0.0.1:12345", projectKey+"/esp32_01", "tlelc1.expiredsecret00000000000000000000"); dec.Allowed {
		t.Fatalf("expected expired credential rejected")
	}

	var gotMu sync.Mutex
	var gotKey, gotMV string
	var gotProps map[string]json.RawMessage
	reportedCh := make(chan struct{}, 1)

	brk := New(config.LANMQTTBrokerConfig{
		Enabled:         true,
		ListenAddr:      "127.0.0.1:0",
		MaxClients:      16,
		MaxPayloadBytes: 65536,
	}, projectKey, auth, Callbacks{
		OnPropertyReport: func(_ context.Context, subKey, mv string, props map[string]json.RawMessage, _ time.Time) {
			gotMu.Lock()
			gotKey, gotMV, gotProps = subKey, mv, props
			gotMu.Unlock()
			select {
			case reportedCh <- struct{}{}:
			default:
			}
		},
	}, nil)

	addr, err := brk.Start(context.Background())
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer func() { _ = brk.Stop() }()

	// Wrong secret must be refused.
	badOpts := paho.NewClientOptions().AddBroker("tcp://" + addr).SetClientID("bad-client").
		SetUsername(projectKey + "/esp32_01").SetPassword("tlelc1.wrongsecret").SetConnectTimeout(2 * time.Second)
	badCli := paho.NewClient(badOpts)
	if tok := badCli.Connect(); tok.Wait() && tok.Error() == nil {
		badCli.Disconnect(50)
		t.Fatalf("expected bad secret rejected")
	}

	// Valid secret connects and receives own shadow/desired while cross-device ACL is blocked.
	lostCh := make(chan error, 1)
	goodOpts := paho.NewClientOptions().AddBroker("tcp://" + addr).SetClientID("esp32-client-1").
		SetUsername(projectKey + "/esp32_01").SetPassword(secret1).
		SetAutoReconnect(false).SetConnectTimeout(2 * time.Second).
		SetConnectionLostHandler(func(_ paho.Client, err error) {
			select {
			case lostCh <- err:
			default:
			}
		})
	goodCli := paho.NewClient(goodOpts)
	if tok := goodCli.Connect(); !tok.Wait() || tok.Error() != nil {
		t.Fatalf("connect valid client: %v", tok.Error())
	}
	defer goodCli.Disconnect(50)

	// Cross-device wildcard subscribe MUST be rejected (SUBACK 0x80).
	crossSub := goodCli.Subscribe("tc/v1/"+projectKey+"/other_dev/down/#", 1, nil)
	crossSub.Wait()
	if st, ok := crossSub.(*paho.SubscribeToken); ok {
		if code := st.Result()["tc/v1/"+projectKey+"/other_dev/down/#"]; code < 0x80 {
			t.Fatalf("expected cross-device subscribe denied (0x80), got 0x%02x", code)
		}
	}

	// Own down/# subscribe succeeds and receives shadow push.
	shadowCh := make(chan []byte, 1)
	ownSub := goodCli.Subscribe("tc/v1/"+projectKey+"/esp32_01/down/#", 1, func(_ paho.Client, m paho.Message) {
		shadowCh <- append([]byte(nil), m.Payload()...)
	})
	ownSub.Wait()
	if ownSub.Error() != nil {
		t.Fatalf("own subscribe failed: %v", ownSub.Error())
	}

	if err := brk.PublishDownlinkShadowDesired("esp32_01", 3, map[string]any{"setpoint": 22.5}); err != nil {
		t.Fatalf("publish shadow desired: %v", err)
	}
	select {
	case msg := <-shadowCh:
		if len(msg) == 0 {
			t.Fatalf("empty shadow payload")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for downlink shadow desired")
	}

	// Publish own up/property/report reaches callback.
	pubTok := goodCli.Publish("tc/v1/"+projectKey+"/esp32_01/up/property/report", 1, false, `{"temp":24.5}`)
	pubTok.Wait()
	if pubTok.Error() != nil {
		t.Fatalf("publish own property: %v", pubTok.Error())
	}
	select {
	case <-reportedCh:
		gotMu.Lock()
		if gotKey != "esp32_01" || gotMV != "1.2.0" || string(gotProps["temp"]) != "24.5" {
			t.Fatalf("unexpected reported payload: key=%s mv=%s props=%v", gotKey, gotMV, gotProps)
		}
		gotMu.Unlock()
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for property callback")
	}

	// Revoke credential in snapshot -> KickRevokedSessions disconnects active client immediately!
	auth.UpdateFromSnapshot(envelope.TopologySnapshot{
		GatewayID:        "gw-1",
		TopologyRevision: "2",
		SubDevices:       nil,
	})
	if kicked := brk.KickRevokedSessions(time.Now().UTC()); kicked != 1 {
		t.Fatalf("expected 1 kicked session, got %d", kicked)
	}
	select {
	case <-lostCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected active LAN client disconnected after revocation")
	}
}

func TestBrokerSameClientIDTakeoverAndAuthFailurePreservesSession(t *testing.T) {
	const (
		projectKey = "proj_takeover"
		subKey     = "esp32_01"
		clientID   = "esp32-same-id"
		secret1    = "tlelc1.validtakeoversecret00000000000000000"
	)

	auth := NewAuthenticator(projectKey, time.Now)
	auth.UpdateFromSnapshot(envelope.TopologySnapshot{
		GatewayID:        "gw-1",
		TopologyRevision: "1",
		SubDevices: []envelope.TopologySubDeviceItem{{
			SubDeviceID:      "sub-1",
			SubDeviceKey:     subKey,
			ModelVersion:     "1.0.0",
			Enabled:          true,
			LocalCredentials: []envelope.LocalCredentialHashView{makeLocalCred("cred-1", secret1, nil)},
		}},
	})

	reportedCh := make(chan string, 4)
	brk := New(config.LANMQTTBrokerConfig{
		Enabled:         true,
		ListenAddr:      "127.0.0.1:0",
		MaxClients:      1, // Strict 1-client cap to verify takeover is NOT blocked by self.
		MaxPayloadBytes: 65536,
	}, projectKey, auth, Callbacks{
		OnPropertyReport: func(_ context.Context, _ string, _ string, props map[string]json.RawMessage, _ time.Time) {
			reportedCh <- string(props["seq"])
		},
	}, nil)

	addr, err := brk.Start(context.Background())
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer func() { _ = brk.Stop() }()

	// 1. Connect legitimate client #1.
	c1Lost := make(chan error, 1)
	c1 := paho.NewClient(paho.NewClientOptions().
		AddBroker("tcp://" + addr).
		SetClientID(clientID).
		SetUsername(projectKey + "/" + subKey).
		SetPassword(secret1).
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second).
		SetConnectionLostHandler(func(_ paho.Client, err error) {
			select {
			case c1Lost <- err:
			default:
			}
		}))
	if tok := c1.Connect(); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("c1 connect failed: %v", tok.Error())
	}
	defer c1.Disconnect(50)

	// 2. Unauthorized attacker uses SAME clientID + wrong password -> rejected, c1 session MUST stay intact!
	attacker := paho.NewClient(paho.NewClientOptions().
		AddBroker("tcp://" + addr).
		SetClientID(clientID).
		SetUsername(projectKey + "/" + subKey).
		SetPassword("tlelc1.attackerwrongsecret000000000000000").
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second))
	if tok := attacker.Connect(); tok.WaitTimeout(2*time.Second) && tok.Error() == nil {
		attacker.Disconnect(50)
		t.Fatal("attacker with wrong secret must be rejected")
	}
	time.Sleep(50 * time.Millisecond)
	if got := brk.ActiveClientCount(); got != 1 {
		t.Fatalf("failed attacker auth must not delete active session: ActiveClientCount=%d", got)
	}
	if tok := c1.Publish("tc/v1/"+projectKey+"/"+subKey+"/up/property/report", 1, false, `{"seq":1}`); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("c1 publish after attacker rejection failed: %v", tok.Error())
	}
	select {
	case seq := <-reportedCh:
		if seq != "1" {
			t.Fatalf("expected seq=1 from c1, got %q", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("c1 telemetry blocked after attacker auth failure")
	}

	// 3. Legitimate client #2 takes over SAME clientID under MaxClients=1 -> succeeds;
	//    c1 disconnect callback MUST NOT delete c2's active session!
	c2 := paho.NewClient(paho.NewClientOptions().
		AddBroker("tcp://" + addr).
		SetClientID(clientID).
		SetUsername(projectKey + "/" + subKey).
		SetPassword(secret1).
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second))
	if tok := c2.Connect(); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("c2 same-clientID takeover under MaxClients=1 failed: %v", tok.Error())
	}
	defer c2.Disconnect(50)

	// Wait for evicted c1 to disconnect and its OnDisconnect hook to finish.
	select {
	case <-c1Lost:
	case <-time.After(2 * time.Second):
		t.Fatal("expected evicted c1 to be disconnected on takeover")
	}
	time.Sleep(80 * time.Millisecond)

	if got := brk.ActiveClientCount(); got != 1 {
		t.Fatalf("old c1 disconnect deleted replacement c2 session: ActiveClientCount=%d", got)
	}
	if tok := c2.Publish("tc/v1/"+projectKey+"/"+subKey+"/up/property/report", 1, false, `{"seq":2}`); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("c2 publish after takeover failed: %v", tok.Error())
	}
	select {
	case seq := <-reportedCh:
		if seq != "2" {
			t.Fatalf("expected seq=2 from c2 after takeover, got %q", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("c2 telemetry blocked by OnACLCheck after old c1 disconnected")
	}
}

func TestBrokerKickNaturallyExpiredCredentialSession(t *testing.T) {
	const (
		projectKey = "proj_expiry"
		subKey     = "esp32_exp"
		secret1    = "tlelc1.expiringsecret000000000000000000000"
	)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	expStr := now.Add(10 * time.Second).Format(time.RFC3339)

	auth := NewAuthenticator(projectKey, nowFn)
	auth.UpdateFromSnapshot(envelope.TopologySnapshot{
		GatewayID:        "gw-1",
		TopologyRevision: "1",
		SubDevices: []envelope.TopologySubDeviceItem{{
			SubDeviceID:      "sub-exp",
			SubDeviceKey:     subKey,
			ModelVersion:     "1.0.0",
			Enabled:          true,
			LocalCredentials: []envelope.LocalCredentialHashView{makeLocalCred("cred-exp-soon", secret1, &expStr)},
		}},
	})

	brk := New(config.LANMQTTBrokerConfig{
		Enabled:         true,
		ListenAddr:      "127.0.0.1:0",
		MaxClients:      8,
		MaxPayloadBytes: 65536,
	}, projectKey, auth, Callbacks{}, nil)

	addr, err := brk.Start(context.Background())
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer func() { _ = brk.Stop() }()

	lostCh := make(chan error, 1)
	cli := paho.NewClient(paho.NewClientOptions().
		AddBroker("tcp://" + addr).
		SetClientID("esp32-exp-client").
		SetUsername(projectKey + "/" + subKey).
		SetPassword(secret1).
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second).
		SetConnectionLostHandler(func(_ paho.Client, err error) {
			select {
			case lostCh <- err:
			default:
			}
		}))
	if tok := cli.Connect(); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("connect before expiry failed: %v", tok.Error())
	}
	defer cli.Disconnect(50)

	// Before expiry -> NOT kicked.
	if kicked := brk.KickRevokedSessions(nowFn()); kicked != 0 {
		t.Fatalf("expected 0 kicked before expiry, got %d", kicked)
	}

	// Advance past natural expiresAt -> periodic KickRevokedSessions disconnects the client!
	clockMu.Lock()
	now = now.Add(15 * time.Second)
	clockMu.Unlock()

	if kicked := brk.KickRevokedSessions(nowFn()); kicked != 1 {
		t.Fatalf("expected 1 kicked after natural credential expiry, got %d", kicked)
	}
	select {
	case <-lostCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected naturally expired LAN client to be disconnected")
	}
}

func TestBrokerCleanSessionReceivesShadowDesiredOnSubscribe(t *testing.T) {
	const (
		projectKey = "proj_sub_sh"
		subKey     = "esp32_sh_1"
		secret1    = "tlelc1.shadowsubsecret000000000000000000"
	)

	auth := NewAuthenticator(projectKey, nil)
	auth.UpdateFromSnapshot(envelope.TopologySnapshot{
		GatewayID:        "gw-1",
		TopologyRevision: "1",
		SubDevices: []envelope.TopologySubDeviceItem{{
			SubDeviceID:      "sub-sh",
			SubDeviceKey:     subKey,
			ModelVersion:     "1.0.0",
			Enabled:          true,
			LocalCredentials: []envelope.LocalCredentialHashView{makeLocalCred("cred-sh-1", secret1, nil)},
		}},
	})

	var brk *Broker
	brk = New(config.LANMQTTBrokerConfig{
		Enabled:         true,
		ListenAddr:      "127.0.0.1:0",
		MaxClients:      8,
		MaxPayloadBytes: 65536,
	}, projectKey, auth, Callbacks{
		OnClientConnected: func(subDeviceKey string) {
			_ = brk.PublishDownlinkShadowDesired(subDeviceKey, 7, map[string]any{"setpoint": 26.5})
		},
	}, nil)

	addr, err := brk.Start(context.Background())
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer func() { _ = brk.Stop() }()

	received := make(chan string, 2)
	cli := paho.NewClient(paho.NewClientOptions().
		AddBroker("tcp://" + addr).
		SetClientID("esp32-clean-sub").
		SetCleanSession(true).
		SetUsername(projectKey + "/" + subKey).
		SetPassword(secret1).
		SetAutoReconnect(false).
		SetConnectTimeout(2 * time.Second))
	if tok := cli.Connect(); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("connect failed: %v", tok.Error())
	}
	defer cli.Disconnect(50)

	// Clean-session client subscribes AFTER CONNACK; OnSubscribed must deliver down/shadow/desired!
	time.Sleep(50 * time.Millisecond)
	downTopic := "tc/v1/" + projectKey + "/" + subKey + "/down/#"
	if tok := cli.Subscribe(downTopic, 1, func(_ paho.Client, msg paho.Message) {
		if msg.Topic() == "tc/v1/"+projectKey+"/"+subKey+"/down/shadow/desired" {
			select {
			case received <- string(msg.Payload()):
			default:
			}
		}
	}); !tok.WaitTimeout(2*time.Second) || tok.Error() != nil {
		t.Fatalf("subscribe failed: %v", tok.Error())
	}

	select {
	case body := <-received:
		if !strings.Contains(body, `"setpoint":26.5`) {
			t.Fatalf("unexpected shadow payload: %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("clean-session LAN client did not receive down/shadow/desired after subscribe")
	}
}

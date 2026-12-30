package socket

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

func TestRawSocketTCPServerStickySplitOversizeAndWrite(t *testing.T) {
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000401",
		ConnectorType:     "RAW_SOCKET",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "tcp-delim",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			DelimiterHex:  strPtr("0D0A"),
			FrameMode:     strPtr("DELIMITER"),
			ListenAddr:    strPtr("127.0.0.1:0"),
			MaxFrameBytes: intPtr(64),
			Mode:          strPtr("TCP_SERVER"),
			TimeoutMs:     intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{{
			Converters: []canonical.ConverterStep{{
				ConverterType: "REGEX_NAMED_GROUPS",
				Expression:    strPtr(`TEMP=(?P<v>[0-9.]+)`),
				GroupName:     strPtr("v"),
			}},
			ModelVersion:    strPtr("1.0.0"),
			PropertyKey:     "boiler_temp",
			SubDeviceKey:    "sock_01",
			Writable:        true,
			WritePayloadHex: strPtr("AABB01"),
		}},
	}

	var errCodes []string
	var errMu sync.Mutex
	conn, err := NewConnector(cfg, func(code string) {
		errMu.Lock()
		errCodes = append(errCodes, code)
		errMu.Unlock()
	}, nil)
	if err != nil {
		t.Fatalf("NewConnector failed: %v", err)
	}

	sampleCh := make(chan api.PointSample, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Start(ctx, 3, func(_ context.Context, s api.PointSample) {
		sampleCh <- s
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = conn.Stop(context.Background()) }()

	// 1. Send sticky frames (two frames in one packet) AND split frame (chunked across writes).
	client, err := net.DialTimeout("tcp", conn.BoundAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial TCP_SERVER: %v", err)
	}
	defer client.Close()

	_, _ = client.Write([]byte("TEMP=31.2\r\nTEMP=32.4\r\n"))
	_, _ = client.Write([]byte("TEMP="))
	time.Sleep(20 * time.Millisecond)
	_, _ = client.Write([]byte("33.6\r\n"))

	var got []string
	for len(got) < 3 {
		select {
		case s := <-sampleCh:
			got = append(got, string(s.Properties["boiler_temp"]))
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for 3 frames, got %v", got)
		}
	}
	if strings.Join(got, ",") != `"31.2","32.4","33.6"` {
		t.Fatalf("unexpected sticky/split frame values: %v", got)
	}

	// 2. Verify Write transmits WritePayloadHex (AABB01) to connected peer.
	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "sock_01", PropertyKey: "boiler_temp", Value: json.RawMessage(`1`),
	}); err != nil {
		t.Fatalf("RAW_SOCKET Write failed: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	n, err := client.Read(buf)
	if err != nil || strings.ToUpper(hex.EncodeToString(buf[:n])) != "AABB01" {
		t.Fatalf("expected peer to receive AABB01, got %x err=%v", buf[:n], err)
	}

	// 3. Adversarial Anti-OOM: send oversized frame (> 64 bytes) without delimiter -> rejected and closed.
	badClient, err := net.DialTimeout("tcp", conn.BoundAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer badClient.Close()
	_, _ = badClient.Write([]byte(strings.Repeat("A", 100)))

	deadline := time.Now().Add(2 * time.Second)
	foundTooLarge := false
	for time.Now().Before(deadline) {
		errMu.Lock()
		for _, c := range errCodes {
			if c == "SOCKET_FRAME_TOO_LARGE" {
				foundTooLarge = true
				break
			}
		}
		errMu.Unlock()
		if foundTooLarge {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !foundTooLarge {
		t.Fatalf("expected SOCKET_FRAME_TOO_LARGE error for oversized frame, got %v", errCodes)
	}
}

func TestRawSocketSlowlorisConnectionLimitAndIdleTimeout(t *testing.T) {
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000402",
		ConnectorType:     "RAW_SOCKET",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "slowloris-guard",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			DelimiterHex:  strPtr("0A"),
			FrameMode:     strPtr("DELIMITER"),
			ListenAddr:    strPtr("127.0.0.1:0"),
			MaxFrameBytes: intPtr(64),
			Mode:          strPtr("TCP_SERVER"),
			TimeoutMs:     intPtr(150),
		},
		Mappings: []canonical.ConnectorMapping{{
			PropertyKey:  "raw",
			SubDeviceKey: "sock_02",
		}},
	}
	var mu sync.Mutex
	counts := map[string]int{}
	conn, err := NewConnector(cfg, func(code string) {
		mu.Lock()
		counts[code]++
		mu.Unlock()
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Lower cap in test to verify enforcement quickly without opening 65 sockets.
	conn.maxServerConns = 2

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Start(ctx, 1, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Stop(context.Background()) }()

	c1, _ := net.DialTimeout("tcp", conn.BoundAddr(), time.Second)
	c2, _ := net.DialTimeout("tcp", conn.BoundAddr(), time.Second)
	defer c1.Close()
	defer c2.Close()

	// Wait until both are registered.
	deadline := time.Now().Add(time.Second)
	for conn.ActiveConnCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// 3rd connection must be rejected immediately.
	c3, err := net.DialTimeout("tcp", conn.BoundAddr(), time.Second)
	if err == nil {
		defer c3.Close()
	}

	// Wait for idle timeout (150ms) to also clean up c1 and c2.
	time.Sleep(400 * time.Millisecond)
	mu.Lock()
	maxExceeded := counts["SOCKET_MAX_CONNECTIONS_EXCEEDED"]
	readTimeout := counts["SOCKET_READ_TIMEOUT"]
	mu.Unlock()

	if maxExceeded < 1 {
		t.Fatalf("expected SOCKET_MAX_CONNECTIONS_EXCEEDED >= 1, got %d", maxExceeded)
	}
	if readTimeout < 1 {
		t.Fatalf("expected SOCKET_READ_TIMEOUT >= 1 for idle Slowloris peers, got %d", readTimeout)
	}
	if conn.ActiveConnCount() != 0 {
		t.Fatalf("expected idle Slowloris peers dropped to 0 active conns, got %d", conn.ActiveConnCount())
	}
}

func TestRawSocketLengthPrefixAndUDPDatagramModes(t *testing.T) {
	// 1. LENGTH_PREFIX_BE over TCP_CLIENT
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		body := []byte(`{"rpm":1450}`)
		pkt := make([]byte, 2+len(body))
		binary.BigEndian.PutUint16(pkt[:2], uint16(len(body)))
		copy(pkt[2:], body)
		_, _ = c.Write(pkt)
		time.Sleep(300 * time.Millisecond)
	}()
	ta := ln.Addr().(*net.TCPAddr)
	tcpCfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000403",
		ConnectorType:     "RAW_SOCKET",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "tcp-len-be",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			FrameMode:     strPtr("LENGTH_PREFIX_BE"),
			Host:          strPtr(ta.IP.String()),
			MaxFrameBytes: intPtr(256),
			Mode:          strPtr("TCP_CLIENT"),
			Port:          intPtr(ta.Port),
			TimeoutMs:     intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{{
			Converters: []canonical.ConverterStep{{
				ConverterType: "JSON_PATH",
				Expression:    strPtr("$.rpm"),
			}},
			ModelVersion: strPtr("1.0.0"),
			PropertyKey:  "rpm",
			SubDeviceKey: "sock_03",
		}},
	}
	tcpConn, err := NewConnector(tcpCfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan api.PointSample, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := tcpConn.Start(ctx, 2, func(_ context.Context, s api.PointSample) { ch <- s }); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-ch:
		if string(s.Properties["rpm"]) != "1450" {
			t.Fatalf("expected rpm=1450, got %s", string(s.Properties["rpm"]))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TCP_CLIENT LENGTH_PREFIX_BE sample")
	}
	_ = tcpConn.Stop(context.Background())

	// 2. UDP_SERVER DATAGRAM mode
	udpCfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000404",
		ConnectorType:     "RAW_SOCKET",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "udp-dgram",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			FrameMode:     strPtr("DATAGRAM"),
			ListenAddr:    strPtr("127.0.0.1:0"),
			MaxFrameBytes: intPtr(256),
			Mode:          strPtr("UDP_SERVER"),
			TimeoutMs:     intPtr(2000),
		},
		Mappings: []canonical.ConnectorMapping{{
			Converters: []canonical.ConverterStep{{
				ConverterType: "JSON_PATH",
				Expression:    strPtr("$.flow"),
			}},
			ModelVersion: strPtr("1.0.0"),
			PropertyKey:  "flow",
			SubDeviceKey: "sock_04",
		}},
	}
	udpConn, err := NewConnector(udpCfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	udpCh := make(chan api.PointSample, 4)
	if err := udpConn.Start(ctx, 2, func(_ context.Context, s api.PointSample) { udpCh <- s }); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpConn.Stop(context.Background()) }()

	sender, err := net.Dial("udp", udpConn.BoundAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	_, _ = sender.Write([]byte(`{"flow":88.5}`))

	select {
	case s := <-udpCh:
		if string(s.Properties["flow"]) != "88.5" {
			t.Fatalf("expected flow=88.5, got %s", string(s.Properties["flow"]))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UDP_SERVER sample")
	}
}

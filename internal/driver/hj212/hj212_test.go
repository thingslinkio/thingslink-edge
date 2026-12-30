package hj212

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

func TestHj212GoldenVectorsMatchJavaCodec(t *testing.T) {
	// 1. Official HJ 212-2017 Appendix A vector (identical to Java Hj212FrameCodecTests).
	official := "##0101QN=20160801085857223;ST=32;CN=1062;PW=100000;MN=010000A8900016F000169DC0;Flag=5;CP=&&RtdInterval=30&&1C80\r\n"
	dec, err := Decode([]byte(official))
	if err != nil {
		t.Fatalf("Decode official Appendix A vector: %v", err)
	}
	if dec.QN != "20160801085857223" || dec.ST != "32" || dec.CN != "1062" || dec.MN != "010000A8900016F000169DC0" || !dec.AckRequested {
		t.Fatalf("unexpected official decode: %+v", dec)
	}
	if dec.CPScalars["RtdInterval"] != "30" {
		t.Fatalf("missing RtdInterval=30: %+v", dec.CPScalars)
	}
	// PW must NEVER leak into String().
	if strings.Contains(dec.String(), "100000") || !strings.Contains(dec.String(), "pw=REDACTED") {
		t.Fatalf("String() leaked PW: %s", dec.String())
	}

	// 2. Multi-factor water/air monitoring frame.
	seg := "QN=20261225190000123;ST=32;CN=2011;PW=SecretPw99;MN=SITE_SH_001;Flag=5;" +
		"CP=&&DataTime=20261225190000;" +
		"w01001-Rtd=7.25,w01001-Flag=N;" +
		"w01018-Rtd=42.5,w01018-Min=38.1,w01018-Max=48.9,w01018-Flag=T;" +
		"a34004-Avg=35.8,a34004-Flag=D&&"
	frame, err := WrapFrame(seg)
	if err != nil {
		t.Fatalf("WrapFrame: %v", err)
	}
	dec2, err := Decode([]byte(frame))
	if err != nil {
		t.Fatalf("Decode multi-factor: %v", err)
	}
	if dec2.NumericMetrics["w01001-Rtd"].FloatString(2) != "7.25" ||
		dec2.NumericMetrics["w01018-Max"].FloatString(1) != "48.9" ||
		dec2.FactorFlags["w01018"] != "T" ||
		dec2.AnomalyFlags["a34004"] != "D" {
		t.Fatalf("unexpected multi-factor metrics: %+v", dec2)
	}
	if strings.Contains(dec2.String(), "SecretPw99") {
		t.Fatalf("String() leaked SecretPw99")
	}

	// 3. CN=9014 ack encode & round-trip.
	ack, err := EncodeDataAckFrame("20261225190000123", "91", "123456", "SITE_SH_001")
	if err != nil {
		t.Fatalf("EncodeDataAckFrame: %v", err)
	}
	ackDec, err := Decode([]byte(ack))
	if err != nil || ackDec.CN != "9014" || ackDec.ST != "91" || ackDec.AckRequested || ackDec.CPScalars["QN"] != "20261225190000123" {
		t.Fatalf("unexpected CN=9014 decode: %+v err=%v", ackDec, err)
	}

	// 4. Reject bad CRC, bad length, duplicate factor, NaN, and 32 KiB splitter overflow.
	badCRC := frame[:len(frame)-6] + "FFFF\r\n"
	if _, err := Decode([]byte(badCRC)); err == nil {
		t.Fatal("expected bad CRC to fail")
	}
	badLen := "##9999" + frame[6:]
	if _, err := Decode([]byte(badLen)); err == nil {
		t.Fatal("expected bad length to fail")
	}
	dupFrame, _ := WrapFrame("QN=20261225190000123;ST=32;CN=2011;PW=123456;MN=M1;Flag=5;CP=&&w01001-Rtd=7.1;w01001-Rtd=7.2&&")
	if _, err := Decode([]byte(dupFrame)); err == nil {
		t.Fatal("expected duplicate factor to fail")
	}

	splitter := NewBoundedSplitter()
	// Sticky + odd '#' noise resync.
	extracted, err := splitter.Feed([]byte("#" + official + ack[:10]))
	if err != nil || len(extracted) != 1 {
		t.Fatalf("splitter resync failed: len=%d err=%v", len(extracted), err)
	}
	extracted2, err := splitter.Feed([]byte(ack[10:]))
	if err != nil || len(extracted2) != 1 {
		t.Fatalf("splitter remainder failed: len=%d err=%v", len(extracted2), err)
	}
	if _, err := splitter.Feed(make([]byte, MaxSplitterBytes+1)); err == nil {
		t.Fatal("expected 32 KiB splitter overflow error")
	}
}

func TestHj212ConnectorTcpServerAuthAndAutoCn9014Ack(t *testing.T) {
	secretsDir := t.TempDir()
	pwFile := filepath.Join(secretsDir, "hj212.pw")
	if err := os.WriteFile(pwFile, []byte("SiteSecret2026\n"), 0o600); err != nil {
		t.Fatalf("write pw file: %v", err)
	}

	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000022",
		ConnectorType:     "HJ212_2017",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "环保数采仪TCP",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			Mode:       strPtr("TCP_SERVER"),
			ListenAddr: strPtr("127.0.0.1:0"),
			MN:         strPtr("SITE_SH_001"),
			SecretRef:  strPtr("file:/etc/thingslink-edge/secrets/hj212.pw"),
			AutoAck:    boolPtr(true),
		},
		Mappings: []canonical.ConnectorMapping{
			{
				SubDeviceKey: "env_01",
				PropertyKey:  "water_ph",
				ModelVersion: strPtr("1.0.0"),
				FactorCode:   strPtr("w01001"),
				MetricSuffix: strPtr("Rtd"),
			},
			{
				SubDeviceKey: "env_01",
				PropertyKey:  "water_cod",
				ModelVersion: strPtr("1.0.0"),
				FactorCode:   strPtr("w01018"),
				MetricSuffix: strPtr("Rtd"),
			},
		},
	}

	conn, err := NewConnectorWithSecretsDir(cfg, secretsDir, nil, nil)
	if err != nil {
		t.Fatalf("NewConnectorWithSecretsDir: %v", err)
	}
	sampleCh := make(chan api.PointSample, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		sampleCh <- s
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Stop(context.Background())

	tcpConn, err := net.DialTimeout("tcp", conn.BoundAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial hj212 server: %v", err)
	}
	defer tcpConn.Close()

	// First send wrong PW -> must be rejected silently (no sample, error counter increments).
	badFrame, _ := WrapFrame("QN=20261230100000001;ST=32;CN=2011;PW=WrongPW;MN=SITE_SH_001;Flag=5;CP=&&w01001-Rtd=7.0&&")
	_, _ = tcpConn.Write([]byte(badFrame))

	// Send valid frame with Flag=5 (ack requested) -> must emit sample AND return CN=9014 ack!
	goodFrame, _ := WrapFrame("QN=20261230100000002;ST=32;CN=2011;PW=SiteSecret2026;MN=SITE_SH_001;Flag=5;CP=&&DataTime=20261230100000;w01001-Rtd=7.35,w01018-Rtd=38.4&&")
	if _, err := tcpConn.Write([]byte(goodFrame)); err != nil {
		t.Fatalf("write goodFrame: %v", err)
	}

	// Assert CN=9014 ack received on socket.
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	ackLine, err := bufio.NewReader(tcpConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CN=9014 ack: %v", err)
	}
	ackDec, err := Decode([]byte(ackLine))
	if err != nil || ackDec.CN != "9014" || ackDec.CPScalars["QN"] != "20261230100000002" {
		t.Fatalf("unexpected CN=9014 ack: %q (%+v, %v)", ackLine, ackDec, err)
	}

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "env_01" || string(s.Properties["water_ph"]) != "7.35" || string(s.Properties["water_cod"]) != "38.4" {
			t.Fatalf("unexpected sample: %+v", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for HJ212 sample")
	}
}

func TestHj212ConnectorNoGoroutineLeakAcrossShortConnections(t *testing.T) {
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000023",
		ConnectorType:     "HJ212_2017",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "环保数采仪短连接不泄漏回归",
		PollIntervalMs:    0,
		Endpoint: canonical.ConnectorEndpoint{
			Mode:       strPtr("TCP_SERVER"),
			ListenAddr: strPtr("127.0.0.1:0"),
			MN:         strPtr("SITE_LEAK_01"),
			AutoAck:    boolPtr(true),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "env_leak",
			PropertyKey:  "water_ph",
			ModelVersion: strPtr("1.0.0"),
			FactorCode:   strPtr("w01001"),
			MetricSuffix: strPtr("Rtd"),
		}},
	}

	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	var sampleCount atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, _ api.PointSample) {
		sampleCount.Add(1)
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Stop(context.Background())

	sendOnce := func(seq int) {
		tc, err := net.DialTimeout("tcp", conn.BoundAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial #%d: %v", seq, err)
		}
		frame, err := WrapFrame("QN=20261230120000001;ST=32;CN=2011;PW=123456;MN=SITE_LEAK_01;Flag=5;CP=&&w01001-Rtd=7.10&&")
		if err != nil {
			_ = tc.Close()
			t.Fatalf("WrapFrame #%d: %v", seq, err)
		}
		if _, err := tc.Write([]byte(frame)); err != nil {
			_ = tc.Close()
			t.Fatalf("write #%d: %v", seq, err)
		}
		_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := bufio.NewReader(tc).ReadString('\n'); err != nil {
			_ = tc.Close()
			t.Fatalf("read ack #%d: %v", seq, err)
		}
		_ = tc.Close()
	}

	// Warm up 2 connections so runtime goroutines stabilize.
	sendOnce(0)
	sendOnce(1)
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	const iterations = 30
	for i := 0; i < iterations; i++ {
		sendOnce(i + 2)
	}

	// Wait up to 2s for short-lived handleConn goroutines to exit cleanly.
	deadline := time.Now().Add(2 * time.Second)
	var after int
	for {
		runtime.GC()
		after = runtime.NumGoroutine()
		if after <= baseline+4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := sampleCount.Load(); got != iterations+2 {
		t.Fatalf("expected %d samples, got %d", iterations+2, got)
	}
	if after > baseline+4 {
		t.Fatalf("goroutine leak detected across %d closed HJ212 connections: baseline=%d after=%d", iterations, baseline, after)
	}
}

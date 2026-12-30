//go:build linux || darwin

package dlt645

import (
	"context"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func TestDlt645ConnectorOverPosixPTY(t *testing.T) {
	master, slavePath, err := openDltTestPTY()
	if err != nil {
		t.Skipf("virtual PTY unavailable in this sandbox: %v", err)
	}
	defer master.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		var acc []byte
		for {
			n, err := master.Read(buf)
			if n > 0 {
				acc = append(acc, buf[:n]...)
				frames, rem := SplitFrames(acc)
				acc = rem
				for _, f := range frames {
					req, decErr := Decode(f)
					if decErr != nil || req.ControlCode != CtrlReadRequest {
						continue
					}
					reply, _ := EncodeReadReplyFrame(req.MeterAddress, req.DIHex, []byte{0x56, 0x34, 0x12, 0x00}, 4)
					_, _ = master.Write(reply)
				}
			}
			if err != nil {
				return
			}
		}
	}()

	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000012",
		ConnectorType:     "DLT645_2007",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "PTY电表测试",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Transport:     strPtr("SERIAL"),
			SerialDevice:  strPtr(slavePath),
			BaudRate:      intPtr(9600),
			DataBits:      intPtr(8),
			Parity:        strPtr("E"),
			StopBits:      intPtr(1),
			PreambleBytes: intPtr(4),
			TimeoutMs:     intPtr(1000),
		},
		Mappings: []canonical.ConnectorMapping{{
			SubDeviceKey: "pty_meter_01",
			PropertyKey:  "positive_active_energy",
			ModelVersion: strPtr("1.0.0"),
			MeterAddress: strPtr("000000000123"),
			DIHex:        strPtr("00010000"),
		}},
	}
	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	sampleCh := make(chan api.PointSample, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Start(ctx, 1, func(_ context.Context, s api.PointSample) {
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = conn.Stop(context.Background())
		_ = master.Close()
		<-done
	}()

	select {
	case s := <-sampleCh:
		if s.SubDeviceKey != "pty_meter_01" || string(s.Properties["positive_active_energy"]) != "1234.56" {
			t.Fatalf("unexpected PTY sample: %+v", s)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for DLT645 PTY sample")
	}
}

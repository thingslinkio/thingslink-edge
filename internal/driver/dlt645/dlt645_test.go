package dlt645

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

func TestDlt645GoldenVectorsMatchJavaCodec(t *testing.T) {
	if len(BuiltinPresets()) != 16 {
		t.Fatalf("expected 16 built-in DLT645 presets, got %d", len(BuiltinPresets()))
	}

	// 1. Positive active energy DI=00010000, 1234.56 kWh -> LE BCD [0x56, 0x34, 0x12, 0x00] with 4 FE preamble.
	energyFrame, err := EncodeReadReplyFrame("000000000123", "00010000", []byte{0x56, 0x34, 0x12, 0x00}, 4)
	if err != nil {
		t.Fatalf("EncodeReadReplyFrame energy: %v", err)
	}
	energy, err := Decode(energyFrame)
	if err != nil {
		t.Fatalf("Decode energy: %v", err)
	}
	if energy.MeterAddress != "000000000123" || energy.DIHex != "00010000" || energy.StrippedPreambleBytes != 4 || energy.NumericValue.FloatString(2) != "1234.56" {
		t.Fatalf("unexpected energy decode: %+v", energy)
	}

	// 2. Voltage A DI=02010100, 220.5 V -> [0x05, 0x22] with 2 FE preamble.
	voltFrame, _ := EncodeReadReplyFrame("202612250001", "02010100", []byte{0x05, 0x22}, 2)
	volt, err := Decode(voltFrame)
	if err != nil || volt.NumericValue.FloatString(1) != "220.5" {
		t.Fatalf("unexpected voltage decode: %+v err=%v", volt, err)
	}

	// 3. Negative Current A DI=02020100, -12.345 A -> [0x45, 0x23, 0x81].
	currFrame, _ := EncodeReadReplyFrame("202612250001", "02020100", []byte{0x45, 0x23, 0x81}, 0)
	curr, err := Decode(currFrame)
	if err != nil || curr.NumericValue.FloatString(3) != "-12.345" {
		t.Fatalf("unexpected negative current decode: %+v err=%v", curr, err)
	}

	// 4. Negative Power DI=02030000, -1.2345 kW -> [0x45, 0x23, 0x81].
	pwrFrame, _ := EncodeReadReplyFrame("202612250001", "02030000", []byte{0x45, 0x23, 0x81}, 0)
	pwr, err := Decode(pwrFrame)
	if err != nil || pwr.NumericValue.FloatString(4) != "-1.2345" {
		t.Fatalf("unexpected negative power decode: %+v err=%v", pwr, err)
	}

	// 5. Power Factor DI=02060000, 0.985 -> [0x85, 0x09].
	pfFrame, _ := EncodeReadReplyFrame("202612250001", "02060000", []byte{0x85, 0x09}, 0)
	pf, err := Decode(pfFrame)
	if err != nil || pf.NumericValue.FloatString(3) != "0.985" {
		t.Fatalf("unexpected power factor decode: %+v err=%v", pf, err)
	}

	// 6. Exception reply 0xD1 with error code 0x02 (+0x33 -> 0x35).
	exc := []byte{0x68, 0x23, 0x01, 0x00, 0x00, 0x00, 0x00, 0x68, 0xD1, 0x01, 0x35, 0x00, 0x16}
	exc[11] = ComputeChecksum(exc, 0, 11)
	excDec, err := Decode(exc)
	if err != nil || !excDec.ExceptionReply || excDec.ExceptionCode != 0x02 {
		t.Fatalf("unexpected exception decode: %+v err=%v", excDec, err)
	}

	// 7. Reject checksum mismatch, >4 FE preamble, and oversized frame.
	badCS := append([]byte(nil), energyFrame...)
	badCS[len(badCS)-2] ^= 0x01
	if _, err := Decode(badCS); err == nil {
		t.Fatal("expected bad checksum to fail")
	}
	fiveFE := append([]byte{0xFE, 0xFE, 0xFE, 0xFE, 0xFE}, voltFrame[2:]...)
	if _, err := Decode(fiveFE); err == nil {
		t.Fatal("expected 5 FE preamble to fail")
	}
	if _, err := Decode(make([]byte, 513)); err == nil {
		t.Fatal("expected >512B frame to fail")
	}

	// 8. Active read frame round trip and sticky frame split.
	reqFrame, err := EncodeReadFrame("000000000123", "00010000", 4)
	if err != nil || len(reqFrame) != 20 {
		t.Fatalf("EncodeReadFrame unexpected: len=%d err=%v", len(reqFrame), err)
	}
	reqDec, err := Decode(reqFrame)
	if err != nil || reqDec.ControlCode != CtrlReadRequest || reqDec.DIHex != "00010000" {
		t.Fatalf("Decode read request failed: %+v err=%v", reqDec, err)
	}

	stream := append(append(append([]byte(nil), energyFrame...), voltFrame...), voltFrame[:6]...)
	frames, rem := SplitFrames(stream)
	if len(frames) != 2 || len(rem) != 6 {
		t.Fatalf("SplitFrames got %d frames, rem=%d", len(frames), len(rem))
	}
}

func TestDlt645ConnectorPollingOverVirtualPipe(t *testing.T) {
	clientConn, meterConn := net.Pipe()
	defer meterConn.Close()

	// Simulated smart electricity meter responder.
	go func() {
		buf := make([]byte, 256)
		var acc []byte
		for {
			n, err := meterConn.Read(buf)
			if n > 0 {
				acc = append(acc, buf[:n]...)
				frames, rem := SplitFrames(acc)
				acc = rem
				for _, f := range frames {
					req, decErr := Decode(f)
					if decErr != nil || req.ControlCode != CtrlReadRequest {
						continue
					}
					var reply []byte
					switch req.DIHex {
					case "00010000":
						reply, _ = EncodeReadReplyFrame(req.MeterAddress, "00010000", []byte{0x56, 0x34, 0x12, 0x00}, 4)
					case "02010100":
						reply, _ = EncodeReadReplyFrame(req.MeterAddress, "02010100", []byte{0x05, 0x22}, 2)
					}
					if len(reply) > 0 {
						_, _ = meterConn.Write(reply)
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()

	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000011",
		ConnectorType:     "DLT645_2007",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "虚拟串口电表",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			Transport:     strPtr("SERIAL"),
			SerialDevice:  strPtr("/dev/null"),
			BaudRate:      intPtr(2400),
			DataBits:      intPtr(8),
			Parity:        strPtr("E"),
			StopBits:      intPtr(1),
			PreambleBytes: intPtr(4),
			TimeoutMs:     intPtr(1000),
		},
		Mappings: []canonical.ConnectorMapping{
			{
				SubDeviceKey: "meter_01",
				PropertyKey:  "positive_active_energy",
				ModelVersion: strPtr("1.0.0"),
				MeterAddress: strPtr("000000000123"),
				DIHex:        strPtr("00010000"),
			},
			{
				SubDeviceKey: "meter_01",
				PropertyKey:  "voltage_a",
				ModelVersion: strPtr("1.0.0"),
				MeterAddress: strPtr("000000000123"),
				DIHex:        strPtr("02010100"),
			},
		},
	}

	conn, err := NewConnectorWithOpener(cfg, func(_ context.Context) (io.ReadWriteCloser, error) {
		return clientConn, nil
	}, nil, nil)
	if err != nil {
		t.Fatalf("NewConnectorWithOpener: %v", err)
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
	defer conn.Stop(context.Background())

	select {
	case sample := <-sampleCh:
		if sample.SubDeviceKey != "meter_01" {
			t.Fatalf("unexpected subDeviceKey %s", sample.SubDeviceKey)
		}
		if string(sample.Properties["positive_active_energy"]) != "1234.56" {
			t.Fatalf("unexpected energy: %s", sample.Properties["positive_active_energy"])
		}
		if string(sample.Properties["voltage_a"]) != "220.5" {
			t.Fatalf("unexpected voltage: %s", sample.Properties["voltage_a"])
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for DLT645 connector sample")
	}
}

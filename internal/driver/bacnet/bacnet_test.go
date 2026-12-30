package bacnet

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/driver/api"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/canonical"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

// simBACnetSlave implements a pure-Go loopback UDP BACnet/IP device supporting
// ReadProperty, WriteProperty (recording priority), and Who-Is -> I-Am discovery.
type simBACnetSlave struct {
	pc           net.PacketConn
	deviceID     uint32
	vendorID     uint32
	mu           sync.Mutex
	analogIn1    float32
	analogOut2   float32
	binaryVal3   bool
	lastPriority uint32
	done         chan struct{}
}

func startSimBACnetSlave(t *testing.T, deviceID, vendorID uint32) *simBACnetSlave {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sim BACnet UDP: %v", err)
	}
	s := &simBACnetSlave{
		pc:         pc,
		deviceID:   deviceID,
		vendorID:   vendorID,
		analogIn1:  23.5,
		analogOut2: 45.0,
		binaryVal3: true,
		done:       make(chan struct{}),
	}
	go s.serve()
	return s
}

func (s *simBACnetSlave) addr() (string, int) {
	ua := s.pc.LocalAddr().(*net.UDPAddr)
	return ua.IP.String(), ua.Port
}

func (s *simBACnetSlave) close() {
	_ = s.pc.Close()
	<-s.done
}

func (s *simBACnetSlave) serve() {
	defer close(s.done)
	buf := make([]byte, MaxBACnetPacketLen)
	for {
		n, peer, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		apdu, err := unwrapBVLCAndNPDU(buf[:n])
		if err != nil || len(apdu) < 2 {
			continue
		}
		pduType := apdu[0] & 0xF0
		switch pduType {
		case PDUUnconfirmedReq:
			if apdu[1] == SvcWhoIs {
				iam := EncodeIAmResponse(IAmInfo{
					DeviceInstance: s.deviceID,
					MaxAPDULength:  1476,
					Segmentation:   3,
					VendorID:       s.vendorID,
				})
				_, _ = s.pc.WriteTo(iam, peer)
			}
		case PDUConfirmedReq:
			if len(apdu) < 4 {
				continue
			}
			invokeID := apdu[2]
			svc := apdu[3]
			switch svc {
			case SvcReadProperty:
				s.handleReadProperty(peer, invokeID, apdu[4:])
			case SvcWriteProperty:
				s.handleWriteProperty(peer, invokeID, apdu[4:])
			}
		}
	}
}

func (s *simBACnetSlave) handleReadProperty(peer net.Addr, invokeID byte, body []byte) {
	if len(body) < 5 || body[0] != 0x0C {
		return
	}
	objID := binary.BigEndian.Uint32(body[1:5])
	objType, inst := DecodeObjectID(objID)

	s.mu.Lock()
	var appVal []byte
	switch {
	case objType == ObjAnalogInput && inst == 1:
		appVal = make([]byte, 5)
		appVal[0] = 0x44
		binary.BigEndian.PutUint32(appVal[1:], math.Float32bits(s.analogIn1))
	case objType == ObjAnalogOutput && inst == 2:
		appVal = make([]byte, 5)
		appVal[0] = 0x44
		binary.BigEndian.PutUint32(appVal[1:], math.Float32bits(s.analogOut2))
	case objType == ObjBinaryValue && inst == 3:
		b := byte(0)
		if s.binaryVal3 {
			b = 1
		}
		appVal = []byte{0x91, b}
	}
	s.mu.Unlock()
	if len(appVal) == 0 {
		return
	}

	apdu := []byte{PDUComplexACK, invokeID, SvcReadProperty, 0x0C}
	apdu = binary.BigEndian.AppendUint32(apdu, objID)
	apdu = appendContextUnsigned(apdu, 1, PropPresentValue)
	apdu = append(apdu, 0x3E)
	apdu = append(apdu, appVal...)
	apdu = append(apdu, 0x3F)
	_, _ = s.pc.WriteTo(wrapBVLC(BVLCFuncUnicast, false, apdu), peer)
}

func (s *simBACnetSlave) handleWriteProperty(peer net.Addr, invokeID byte, body []byte) {
	if len(body) < 5 || body[0] != 0x0C {
		return
	}
	objID := binary.BigEndian.Uint32(body[1:5])
	objType, inst := DecodeObjectID(objID)

	pos := 5
	// Skip propertyId context tag 1
	_, _, _, next, err := skipTag(body, pos)
	if err != nil {
		return
	}
	pos = next
	if pos >= len(body) || body[pos] != 0x3E {
		return
	}
	pos++
	val, next, err := decodeAppTag(body, pos)
	if err != nil || next >= len(body) || body[next] != 0x3F {
		return
	}
	pos = next + 1

	var prio uint32
	if pos+2 <= len(body) && (body[pos]&0xF8) == 0x48 { // Context tag 4 (priority)
		l := int(body[pos] & 0x07)
		if pos+1+l <= len(body) && l == 1 {
			prio = uint32(body[pos+1])
		}
	}

	s.mu.Lock()
	s.lastPriority = prio
	if objType == ObjAnalogOutput && inst == 2 {
		if f, ok := val.(float64); ok {
			s.analogOut2 = float32(f)
		}
	}
	s.mu.Unlock()

	ack := wrapBVLC(BVLCFuncUnicast, false, []byte{PDUSimpleACK, invokeID, SvcWriteProperty})
	_, _ = s.pc.WriteTo(ack, peer)
}

func TestBACnetConnectorReadWriteAndWhoIsLoopback(t *testing.T) {
	slave := startSimBACnetSlave(t, 1001, 99)
	defer slave.close()
	host, port := slave.addr()

	// 1. Verify Who-Is / I-Am discovery.
	discovered, err := WhoIs(context.Background(), slave.pc.LocalAddr().String(), 500*time.Millisecond)
	if err != nil {
		t.Fatalf("WhoIs failed: %v", err)
	}
	if len(discovered) != 1 || discovered[0].Info.DeviceInstance != 1001 || discovered[0].Info.VendorID != 99 {
		t.Fatalf("unexpected WhoIs result: %+v", discovered)
	}

	// 2. Connector ReadProperty polling and WriteProperty with priority=8.
	cfg := canonical.Connector{
		ConnectorID:       "01944000-0000-7000-8000-000000000301",
		ConnectorType:     "BACNET_IP",
		DefinitionVersion: 1,
		Enabled:           true,
		Name:              "sim-bacnet",
		PollIntervalMs:    200,
		Endpoint: canonical.ConnectorEndpoint{
			DeviceInstance: intPtr(1001),
			Host:           strPtr(host),
			Port:           intPtr(port),
			TimeoutMs:      intPtr(1500),
		},
		Mappings: []canonical.ConnectorMapping{
			{ModelVersion: strPtr("1.0.0"), ObjectInstance: intPtr(1), ObjectType: strPtr("ANALOG_INPUT"), PropertyID: strPtr("PRESENT_VALUE"), PropertyKey: "room_temp", SubDeviceKey: "hvac_01"},
			{ModelVersion: strPtr("1.0.0"), ObjectInstance: intPtr(2), ObjectType: strPtr("ANALOG_OUTPUT"), PropertyID: strPtr("PRESENT_VALUE"), PropertyKey: "valve_open", SubDeviceKey: "hvac_01", Writable: true, WritePriority: intPtr(8)},
			{ModelVersion: strPtr("1.0.0"), ObjectInstance: intPtr(3), ObjectType: strPtr("BINARY_VALUE"), PropertyID: strPtr("PRESENT_VALUE"), PropertyKey: "fan_on", SubDeviceKey: "hvac_01"},
		},
	}

	conn, err := NewConnector(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewConnector failed: %v", err)
	}
	sampleCh := make(chan api.PointSample, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Start(ctx, 11, func(_ context.Context, s api.PointSample) {
		select {
		case sampleCh <- s:
		default:
		}
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = conn.Stop(context.Background()) }()

	select {
	case s := <-sampleCh:
		if string(s.Properties["room_temp"]) != "23.5" || string(s.Properties["valve_open"]) != "45" || string(s.Properties["fan_on"]) != "true" {
			t.Fatalf("unexpected BACnet sample properties: %v", s.Properties)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for BACnet sample; health=%+v", conn.Health())
	}

	if err := conn.Write(context.Background(), api.WriteCommand{
		SubDeviceKey: "hvac_01", PropertyKey: "valve_open", Value: json.RawMessage(`72.5`),
	}); err != nil {
		t.Fatalf("BACnet WriteProperty failed: %v", err)
	}

	slave.mu.Lock()
	gotValve := slave.analogOut2
	gotPrio := slave.lastPriority
	slave.mu.Unlock()
	if gotValve != 72.5 || gotPrio != 8 {
		t.Fatalf("expected valve_open=72.5 priority=8, got %v prio=%d", gotValve, gotPrio)
	}
}

func TestBACnetMalformedExtended32BitLengthNeverPanics(t *testing.T) {
	badLens := []uint32{0x80000000, 0xFFFFFFFF, 0x7FFFFFFF}

	for _, badLen := range badLens {
		// 1. ReadPropertyAck hitting skipTag with context tag ext=255 + 32-bit overflowing length.
		skipAPDU := []byte{PDUComplexACK, 1, SvcReadProperty, 0x0D, 0xFF} // context tag 0, lvt=5, ext=255
		skipAPDU = binary.BigEndian.AppendUint32(skipAPDU, badLen)
		skipAPDU = append(skipAPDU, 0x00, 0x01, 0x02, 0x03)
		if _, err := DecodeReadPropertyAck(wrapBVLC(BVLCFuncUnicast, false, skipAPDU), 1); err == nil {
			t.Fatalf("expected skipTag ext=255 len=0x%08X to fail", badLen)
		}

		// 2. ReadPropertyAck hitting decodeAppTag with application tag ext=255 + 32-bit overflowing length.
		appAPDU := []byte{PDUComplexACK, 1, SvcReadProperty, 0x3E, 0x75, 0xFF} // app tag 7 (CharString), lvt=5, ext=255
		appAPDU = binary.BigEndian.AppendUint32(appAPDU, badLen)
		appAPDU = append(appAPDU, 0x00, 'A', 0x3F)
		if _, err := DecodeReadPropertyAck(wrapBVLC(BVLCFuncUnicast, false, appAPDU), 1); err == nil {
			t.Fatalf("expected decodeAppTag ReadPropertyAck ext=255 len=0x%08X to fail", badLen)
		}

		// 3. I-Am hitting decodeAppTag with application tag ext=255 + 32-bit overflowing length.
		iamAPDU := []byte{PDUUnconfirmedReq, SvcIAm, 0xC5, 0xFF} // app tag 12, lvt=5, ext=255
		iamAPDU = binary.BigEndian.AppendUint32(iamAPDU, badLen)
		iamAPDU = append(iamAPDU, 0x02, 0x00, 0x00, 0x01)
		if _, err := DecodeIAmResponse(wrapBVLC(BVLCFuncBroadcast, false, iamAPDU)); err == nil {
			t.Fatalf("expected DecodeIAmResponse ext=255 len=0x%08X to fail", badLen)
		}
	}
}

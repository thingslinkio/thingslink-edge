package discovery

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/thingslinkio/thingslink-edge/internal/config"
	"github.com/thingslinkio/thingslink-edge/internal/driver/bacnet"
	"github.com/thingslinkio/thingslink-edge/internal/observability"
	"github.com/thingslinkio/thingslink-edge/internal/protocol/envelope"
	"github.com/thingslinkio/thingslink-edge/internal/storage/sqlite"
)

func TestControlledDiscoveryScansAllowlistDedupsAndEnqueuesP0(t *testing.T) {
	// 1. Start a loopback BACnet Who-Is responder.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 8 && buf[0] == bacnet.BVLCTypeBACnetIP {
				iam := bacnet.EncodeIAmResponse(bacnet.IAmInfo{
					DeviceInstance: 2026,
					MaxAPDULength:  1476,
					Segmentation:   3,
					VendorID:       42,
				})
				_, _ = pc.WriteTo(iam, peer)
			}
		}
	}()

	// 2. Start a loopback Modbus TCP responder.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req := make([]byte, 12)
				if _, err := c.Read(req); err != nil {
					return
				}
				// Valid MBAP response echoing TxID + FC03 1 register = 0x0001
				resp := []byte{req[0], req[1], 0x00, 0x00, 0x00, 0x05, req[6], 0x03, 0x02, 0x00, 0x01}
				_, _ = c.Write(resp)
			}(conn)
		}
	}()

	store, err := sqlite.Open(context.Background(), sqlite.Options{
		Path: filepath.Join(t.TempDir(), "edge.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	metrics := observability.NewMetrics()
	scanner := New(config.DiscoveryConfig{
		Enabled:          true,
		ScanIntervalSec:  60,
		ProbeTimeoutMs:   500,
		BACnetTargets:    []string{pc.LocalAddr().String()},
		ModbusTCPTargets: []string{ln.Addr().String()},
	}, store, envelope.NewClockGuard(time.Now), Options{
		Metrics: metrics,
	})

	// First scan discovers both explicit targets and enqueues 1 P0 control batch on up/edge/discovery.
	reported, err := scanner.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("first ScanOnce failed: %v", err)
	}
	if reported != 2 {
		t.Fatalf("expected 2 discovered devices on first scan, got %d", reported)
	}

	// Second scan MUST deduplicate unchanged devices and report 0!
	reported2, err := scanner.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("second ScanOnce failed: %v", err)
	}
	if reported2 != 0 {
		t.Fatalf("expected 0 devices on unchanged repeat scan (local dedup), got %d", reported2)
	}

	// Verify P0 SQLite control queue received valid up/edge/discovery batch.
	msgs, err := store.ClaimReadyControl(context.Background(), 10, time.Now().UTC().Add(time.Second).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].TopicSuffix != envelope.TopicUpEdgeDiscovery {
		t.Fatalf("expected 1 control message on %s, got %+v", envelope.TopicUpEdgeDiscovery, msgs)
	}

	var batch envelope.DiscoveryBatchPayload
	if err := json.Unmarshal(msgs[0].PayloadBytes, &batch); err != nil {
		t.Fatalf("unmarshal discovery batch: %v", err)
	}
	if err := batch.Validate(); err != nil {
		t.Fatalf("discovery batch failed wire validation: %v", err)
	}
	if len(batch.Items) != 2 {
		t.Fatalf("expected 2 items in batch, got %d", len(batch.Items))
	}

	// Verify disabled discovery performs zero scans.
	disabled := New(config.DiscoveryConfig{
		Enabled:          false,
		ScanIntervalSec:  60,
		ProbeTimeoutMs:   500,
		ModbusTCPTargets: []string{ln.Addr().String()},
	}, store, nil, Options{})
	if n, err := disabled.ScanOnce(context.Background()); err != nil || n != 0 {
		t.Fatalf("expected disabled scanner to return 0, got %d err=%v", n, err)
	}
	_ = binary.BigEndian
}

func TestDiscoverySeenCacheBoundedAtMaxEntries(t *testing.T) {
	s := New(config.DiscoveryConfig{Enabled: true, ScanIntervalSec: 60, ProbeTimeoutMs: 500}, nil, nil, Options{})
	items := make([]envelope.DiscoveryItem, 0, maxSeenEntries+500)
	for i := 0; i < maxSeenEntries+500; i++ {
		items = append(items, envelope.DiscoveryItem{
			Protocol:           "MODBUS_TCP",
			Fingerprint:        fmt.Sprintf("modbus:10.0.%d.%d:502", i/256, i%256),
			EndpointHint:       fmt.Sprintf("10.0.%d.%d:502", i/256, i%256),
			SuggestedDeviceKey: fmt.Sprintf("mb_%d", i),
			SuggestedName:      fmt.Sprintf("Modbus %d", i),
		})
	}
	s.markSeen(items)
	s.mu.Lock()
	gotLen := len(s.seen)
	s.mu.Unlock()
	if gotLen > maxSeenEntries || gotLen == 0 {
		t.Fatalf("expected 0 < len(seen) <= %d, got %d", maxSeenEntries, gotLen)
	}
}

package api

import (
	"context"
	"encoding/json"
	"time"
)

// PointSample represents one normalized telemetry batch emitted by any southbound Connector.
// Generation tags the sample with the ConnectorHub config generation captured before acquisition
// so stale post-reload samples are deterministically dropped.
type PointSample struct {
	ConnectorID   string
	ConnectorType string
	SubDeviceKey  string
	ModelVersion  string
	Properties    map[string]json.RawMessage
	ObservedAt    time.Time
	Generation    uint64
}

// WriteCommand represents a protocol-agnostic southbound property write routed via ConnectorHub.
type WriteCommand struct {
	SubDeviceKey string
	PropertyKey  string
	Value        json.RawMessage
}

// ConnectorHealth reports thread-safe runtime health and error counters for one southbound Connector.
type ConnectorHealth struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	Running      bool      `json:"running"`
	ErrorCount   uint64    `json:"errorCount"`
	LastError    string    `json:"lastError,omitempty"`
	LastErrorAt  time.Time `json:"lastErrorAt,omitempty"`
	LastSampleAt time.Time `json:"lastSampleAt,omitempty"`
}

// SampleHandler receives normalized telemetry samples emitted by a Connector.
type SampleHandler func(ctx context.Context, sample PointSample)

// Connector is the protocol-agnostic southbound acquisition & control interface (Wave L2-A).
type Connector interface {
	ID() string
	Type() string
	Start(ctx context.Context, generation uint64, emit SampleHandler) error
	Write(ctx context.Context, cmd WriteCommand) error
	Stop(ctx context.Context) error
	Health() ConnectorHealth
}

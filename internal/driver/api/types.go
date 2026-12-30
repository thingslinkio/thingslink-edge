package api

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	// KindModbusRTU identifies a serial RS485/RS232 Modbus RTU bus.
	KindModbusRTU = "modbus_rtu"
	// KindModbusTCP identifies an Ethernet Modbus TCP endpoint.
	KindModbusTCP = "modbus_tcp"
)

// Frozen structured southbound driver error codes.
const (
	ErrCodeDriverNotConfigured = "MODBUS_DRIVER_NOT_CONFIGURED"
	ErrCodeBusNotFound         = "MODBUS_BUS_NOT_FOUND"
	ErrCodeInvalidRequest      = "MODBUS_INVALID_REQUEST"
	ErrCodeTimeout             = "MODBUS_TIMEOUT"
	ErrCodeCRCMismatch         = "MODBUS_CRC_MISMATCH"
	ErrCodeFrameInvalid        = "MODBUS_FRAME_INVALID"
	ErrCodeTransactionMismatch = "MODBUS_TX_MISMATCH"
	ErrCodeException           = "MODBUS_EXCEPTION"
	ErrCodeIO                  = "MODBUS_IO_ERROR"
	ErrCodeDynamicAddress      = "MODBUS_DYNAMIC_ADDRESS_INVALID"
)

// ModbusError represents a structured industrial bus/protocol error suitable for
// telemetry diagnostics, local rule execution audits, and command replies.
type ModbusError struct {
	Code          string
	ExceptionCode byte
	BusID         string
	Message       string
	Cause         error
}

// Error implements the error interface.
func (e *ModbusError) Error() string {
	if e == nil {
		return ""
	}
	prefix := e.Code
	if e.ExceptionCode != 0 {
		prefix = fmt.Sprintf("%s(0x%02X)", e.Code, e.ExceptionCode)
	}
	if e.BusID != "" {
		prefix = prefix + "[" + e.BusID + "]"
	}
	switch {
	case e.Message != "" && e.Cause != nil:
		return fmt.Sprintf("%s: %s: %v", prefix, e.Message, e.Cause)
	case e.Message != "":
		return fmt.Sprintf("%s: %s", prefix, e.Message)
	case e.Cause != nil:
		return fmt.Sprintf("%s: %v", prefix, e.Cause)
	default:
		return prefix
	}
}

// Unwrap returns the underlying cause error if present.
func (e *ModbusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// ErrorCode extracts a stable error code from err, defaulting to MODBUS_IO_ERROR.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var me *ModbusError
	if errors.As(err, &me) && me.Code != "" {
		return me.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrCodeTimeout
	}
	return ErrCodeIO
}

// ReadRequest represents a southbound Modbus read transaction (FC 01/02/03/04).
type ReadRequest struct {
	BusID              string
	TargetSubDeviceKey string
	SlaveAddress       byte
	FunctionCode       string // "01" | "02" | "03" | "04"
	RegisterAddress    uint16
	Quantity           uint16
}

// ReadResult holds raw coils or 16-bit registers returned by a Modbus read transaction.
type ReadResult struct {
	BusID       string
	Coils       []bool
	Registers   []uint16
	RawResponse []byte
	Latency     time.Duration
}

// WriteRequest represents a southbound Modbus write transaction (FC 05/06/0F/10).
type WriteRequest struct {
	BusID              string
	TargetSubDeviceKey string
	SlaveAddress       byte
	FunctionCode       string // "05" | "06" | "0F" | "10"
	RegisterAddress    uint16
	Quantity           uint16
	RegisterValue      uint16   // FC 05 (0x0000 or 0xFF00) or FC 06 (0..65535)
	CoilValues         []bool   // FC 0F
	RegisterValues     []uint16 // FC 10
}

// BusHealth reports thread-safe runtime health and error counters for a single bus/endpoint.
type BusHealth struct {
	ID            string
	Kind          string
	Endpoint      string
	Healthy       bool
	ErrorCount    uint64
	LastError     string
	LastErrorAt   time.Time
	LastSuccessAt time.Time
}

// ModbusClient abstracts a single Modbus RTU serial bus, Modbus TCP endpoint, or DriverManager.
type ModbusClient interface {
	Read(ctx context.Context, req ReadRequest) (ReadResult, error)
	Write(ctx context.Context, req WriteRequest) error
	Close() error
}

package modbus

import (
	"io"
	"time"
)

// DeadlineReadWriteCloser is optionally implemented by transports (such as POSIX serial ports
// and net.Conn / net.Pipe) that support native read/write deadlines without goroutine leaks.
type DeadlineReadWriteCloser interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// InputFlusher is optionally implemented by physical serial ports to discard stale RX noise
// before transmitting a new half-duplex Modbus RTU request.
type InputFlusher interface {
	FlushInput() error
}

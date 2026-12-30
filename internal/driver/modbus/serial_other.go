//go:build !linux && !darwin

package modbus

import (
	"fmt"
	"io"
	"runtime"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

// OpenSerial returns an explicit error on platforms without POSIX termios support.
// Callers on unsupported platforms may still inject an io.ReadWriteCloser transport for testing.
func OpenSerial(_ config.ModbusRTUBusEntry) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("native POSIX serial port is not supported on %s/%s", runtime.GOOS, runtime.GOARCH)
}

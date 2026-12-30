//go:build darwin

package modbus

import (
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

func configureTermios(fd int, cfg config.ModbusRTUBusEntry) error {
	if cfg.BaudRate < 300 || cfg.BaudRate > 921600 {
		return fmt.Errorf("unsupported Darwin serial baud rate %d", cfg.BaudRate)
	}
	t, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return err
	}

	// Configure raw binary mode without echo, canonical processing, or flow control.
	t.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP |
		unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON | unix.IXOFF | unix.IXANY
	t.Oflag &^= unix.OPOST
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN

	// Darwin <sys/termios.h>: CCTS_OFLOW (0x00010000) | CRTS_IFLOW (0x00020000)
	const darwinCRTSCTS uint64 = 0x00030000
	t.Cflag &^= unix.CSIZE | unix.PARENB | unix.PARODD | unix.CSTOPB | darwinCRTSCTS
	t.Cflag |= unix.CLOCAL | unix.CREAD

	switch cfg.DataBits {
	case 7:
		t.Cflag |= unix.CS7
	default:
		t.Cflag |= unix.CS8
	}

	switch cfg.Parity {
	case "E":
		t.Cflag |= unix.PARENB
		t.Iflag |= unix.INPCK
	case "O":
		t.Cflag |= unix.PARENB | unix.PARODD
		t.Iflag |= unix.INPCK
	default: // "N"
		t.Iflag &^= unix.INPCK
	}

	if cfg.StopBits == 2 {
		t.Cflag |= unix.CSTOPB
	}

	t.Ispeed = uint64(cfg.BaudRate)
	t.Ospeed = uint64(cfg.BaudRate)
	t.Cc[unix.VMIN] = 1
	t.Cc[unix.VTIME] = 0

	return unix.IoctlSetTermios(fd, unix.TIOCSETA, t)
}

func flushSerial(fd int) {
	_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 0)
}

//go:build darwin

package dlt645

import (
	"bytes"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openDltTestPTY() (*os.File, string, error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open /dev/ptmx: %w", err)
	}
	unix.CloseOnExec(fd)
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		_ = unix.Close(fd)
		return nil, "", fmt.Errorf("TIOCPTYGRANT: %w", err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		_ = unix.Close(fd)
		return nil, "", fmt.Errorf("TIOCPTYUNLK: %w", err)
	}
	var nameBuf [128]byte
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TIOCPTYGNAME), uintptr(unsafe.Pointer(&nameBuf[0])))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, "", fmt.Errorf("TIOCPTYGNAME: %w", errno)
	}
	slavePath := string(nameBuf[:])
	if idx := bytes.IndexByte(nameBuf[:], 0); idx >= 0 {
		slavePath = string(nameBuf[:idx])
	}
	return os.NewFile(uintptr(fd), "/dev/ptmx"), slavePath, nil
}

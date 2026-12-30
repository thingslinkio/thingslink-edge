//go:build linux || darwin

package modbus

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/thingslinkio/thingslink-edge/internal/config"
)

// posixSerialPort implements pure-Go zero-CGO serial port I/O using non-blocking file
// descriptors + unix.Poll + self-pipe close wakeup, avoiding Go netpoller character-device pitfalls.
type posixSerialPort struct {
	fd    int
	wakeR int
	wakeW int

	ioMu          sync.Mutex
	deadlineMu    sync.RWMutex
	readDeadline  time.Time
	writeDeadline time.Time

	closed    atomic.Bool
	closeOnce sync.Once
}

// OpenSerial opens and configures a POSIX serial device (RS485/RS232 or Unix PTY) in pure Go.
func OpenSerial(cfg config.ModbusRTUBusEntry) (io.ReadWriteCloser, error) {
	if cfg.Device == "" {
		return nil, fmt.Errorf("serial device path is required")
	}
	if cfg.DataBits != 7 && cfg.DataBits != 8 {
		return nil, fmt.Errorf("unsupported data_bits %d (must be 7 or 8)", cfg.DataBits)
	}
	if cfg.Parity != "N" && cfg.Parity != "E" && cfg.Parity != "O" {
		return nil, fmt.Errorf("unsupported parity %q (must be N|E|O)", cfg.Parity)
	}
	if cfg.StopBits != 1 && cfg.StopBits != 2 {
		return nil, fmt.Errorf("unsupported stop_bits %d (must be 1 or 2)", cfg.StopBits)
	}

	fd, err := unix.Open(cfg.Device, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open serial device %q: %w", cfg.Device, err)
	}
	unix.CloseOnExec(fd)

	if err := configureTermios(fd, cfg); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("configure termios for %q: %w", cfg.Device, err)
	}
	flushSerial(fd)

	var wakePipe [2]int
	if err := unix.Pipe(wakePipe[:]); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("create serial wake pipe: %w", err)
	}
	unix.CloseOnExec(wakePipe[0])
	unix.CloseOnExec(wakePipe[1])
	_ = unix.SetNonblock(wakePipe[0], true)
	_ = unix.SetNonblock(wakePipe[1], true)

	return &posixSerialPort{
		fd:    fd,
		wakeR: wakePipe[0],
		wakeW: wakePipe[1],
	}, nil
}

// SetReadDeadline sets the absolute deadline for subsequent Read calls.
func (s *posixSerialPort) SetReadDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	s.readDeadline = t
	s.deadlineMu.Unlock()
	// Wake an in-flight poll if deadline is already expired or tightened.
	if !t.IsZero() && !time.Now().Before(t) {
		s.signalWake()
	}
	return nil
}

// SetWriteDeadline sets the absolute deadline for subsequent Write calls.
func (s *posixSerialPort) SetWriteDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	s.writeDeadline = t
	s.deadlineMu.Unlock()
	if !t.IsZero() && !time.Now().Before(t) {
		s.signalWake()
	}
	return nil
}

// FlushInput clears buffered RX bytes before initiating a new Modbus RTU transaction.
func (s *posixSerialPort) FlushInput() error {
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	if s.closed.Load() {
		return os.ErrClosed
	}
	flushSerial(s.fd)
	var scratch [256]byte
	for i := 0; i < 16; i++ {
		n, err := unix.Read(s.fd, scratch[:])
		if n <= 0 || err != nil {
			break
		}
	}
	return nil
}

// Read reads bytes from the serial port honoring readDeadline and Close() wakeup.
func (s *posixSerialPort) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	for {
		if s.closed.Load() {
			return 0, os.ErrClosed
		}
		n, err := unix.Read(s.fd, p)
		if n > 0 {
			return n, nil
		}
		if err == nil {
			return 0, io.EOF
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
			return 0, err
		}

		timeoutMs, expired := s.pollTimeout(true)
		if expired {
			return 0, os.ErrDeadlineExceeded
		}

		fds := []unix.PollFd{
			{Fd: int32(s.fd), Events: unix.POLLIN},
			{Fd: int32(s.wakeR), Events: unix.POLLIN},
		}
		ready, pErr := unix.Poll(fds, timeoutMs)
		if errors.Is(pErr, unix.EINTR) {
			continue
		}
		if pErr != nil {
			return 0, pErr
		}
		if ready == 0 {
			return 0, os.ErrDeadlineExceeded
		}
		if fds[1].Revents != 0 {
			s.drainWakeLocked()
			if s.closed.Load() {
				return 0, os.ErrClosed
			}
			if _, exp := s.pollTimeout(true); exp {
				return 0, os.ErrDeadlineExceeded
			}
			continue
		}
		if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 && fds[0].Revents&unix.POLLIN == 0 {
			return 0, io.EOF
		}
	}
}

// Write writes all bytes in p to the serial port honoring writeDeadline and Close() wakeup.
func (s *posixSerialPort) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	total := 0
	for total < len(p) {
		if s.closed.Load() {
			return total, os.ErrClosed
		}
		n, err := unix.Write(s.fd, p[total:])
		if n > 0 {
			total += n
			if total == len(p) {
				return total, nil
			}
		}
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
				return total, err
			}
		}

		timeoutMs, expired := s.pollTimeout(false)
		if expired {
			return total, os.ErrDeadlineExceeded
		}
		fds := []unix.PollFd{
			{Fd: int32(s.fd), Events: unix.POLLOUT},
			{Fd: int32(s.wakeR), Events: unix.POLLIN},
		}
		ready, pErr := unix.Poll(fds, timeoutMs)
		if errors.Is(pErr, unix.EINTR) {
			continue
		}
		if pErr != nil {
			return total, pErr
		}
		if ready == 0 {
			return total, os.ErrDeadlineExceeded
		}
		if fds[1].Revents != 0 {
			s.drainWakeLocked()
			if s.closed.Load() {
				return total, os.ErrClosed
			}
			if _, exp := s.pollTimeout(false); exp {
				return total, os.ErrDeadlineExceeded
			}
			continue
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 && fds[0].Revents&unix.POLLOUT == 0 {
			return total, io.ErrClosedPipe
		}
	}
	return total, nil
}

// Close wakes any blocked Read/Write poll immediately and closes all file descriptors safely.
func (s *posixSerialPort) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.signalWake()

		s.ioMu.Lock()
		defer s.ioMu.Unlock()

		var errs []error
		if s.fd >= 0 {
			if err := unix.Close(s.fd); err != nil {
				errs = append(errs, err)
			}
			s.fd = -1
		}
		if s.wakeW >= 0 {
			_ = unix.Close(s.wakeW)
			s.wakeW = -1
		}
		if s.wakeR >= 0 {
			_ = unix.Close(s.wakeR)
			s.wakeR = -1
		}
		closeErr = errors.Join(errs...)
	})
	return closeErr
}

func (s *posixSerialPort) pollTimeout(isRead bool) (int, bool) {
	s.deadlineMu.RLock()
	d := s.writeDeadline
	if isRead {
		d = s.readDeadline
	}
	s.deadlineMu.RUnlock()
	if d.IsZero() {
		return -1, false
	}
	rem := time.Until(d)
	if rem <= 0 {
		return 0, true
	}
	ms := int(rem.Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, false
}

func (s *posixSerialPort) signalWake() {
	var b [1]byte
	_, _ = unix.Write(s.wakeW, b[:])
}

func (s *posixSerialPort) drainWakeLocked() {
	var buf [32]byte
	for {
		n, err := unix.Read(s.wakeR, buf[:])
		if n <= 0 || err != nil {
			return
		}
	}
}

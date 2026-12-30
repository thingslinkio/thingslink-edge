package socket

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// HardMaxFrameBytes caps any single raw socket frame at 16 KiB to prevent OOM.
	HardMaxFrameBytes = 16384
)

// ErrFrameTooLarge indicates a peer sent data exceeding maxFrameBytes without completing a frame.
var ErrFrameTooLarge = errors.New("raw socket frame exceeds maxFrameBytes")

// FrameSpec describes how a TCP stream is split into bounded discrete frames.
type FrameSpec struct {
	Mode            string // DELIMITER | FIXED_LENGTH | LENGTH_PREFIX_BE | LENGTH_PREFIX_LE | DATAGRAM
	Delimiter       []byte
	FixedFrameBytes int
	MaxFrameBytes   int
}

// ReadStreamFrame reads a single bounded frame from a buffered stream reader according to spec.
func ReadStreamFrame(r *bufio.Reader, spec FrameSpec) ([]byte, error) {
	maxBytes := spec.MaxFrameBytes
	if maxBytes <= 0 || maxBytes > HardMaxFrameBytes {
		maxBytes = HardMaxFrameBytes
	}

	switch spec.Mode {
	case "DELIMITER":
		return readDelimitedFrame(r, spec.Delimiter, maxBytes)
	case "FIXED_LENGTH":
		if spec.FixedFrameBytes <= 0 || spec.FixedFrameBytes > maxBytes {
			return nil, fmt.Errorf("invalid fixedFrameBytes %d (max %d)", spec.FixedFrameBytes, maxBytes)
		}
		buf := make([]byte, spec.FixedFrameBytes)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case "LENGTH_PREFIX_BE":
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		frameLen := int(binary.BigEndian.Uint16(hdr[:]))
		if frameLen <= 0 || frameLen > maxBytes {
			return nil, fmt.Errorf("%w: declared length %d exceeds 1..%d", ErrFrameTooLarge, frameLen, maxBytes)
		}
		buf := make([]byte, frameLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case "LENGTH_PREFIX_LE":
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		frameLen := int(binary.LittleEndian.Uint16(hdr[:]))
		if frameLen <= 0 || frameLen > maxBytes {
			return nil, fmt.Errorf("%w: declared length %d exceeds 1..%d", ErrFrameTooLarge, frameLen, maxBytes)
		}
		buf := make([]byte, frameLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	default:
		return nil, fmt.Errorf("unsupported stream frameMode %q", spec.Mode)
	}
}

func readDelimitedFrame(r *bufio.Reader, delim []byte, maxBytes int) ([]byte, error) {
	if len(delim) == 0 {
		return nil, fmt.Errorf("empty delimiter")
	}
	lastByte := delim[len(delim)-1]
	buf := make([]byte, 0, min(256, maxBytes+len(delim)))
	limit := maxBytes + len(delim)

	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		buf = append(buf, b)
		if b == lastByte && len(buf) >= len(delim) && bytes.Equal(buf[len(buf)-len(delim):], delim) {
			payload := buf[:len(buf)-len(delim)]
			if len(payload) > maxBytes {
				return nil, ErrFrameTooLarge
			}
			out := make([]byte, len(payload))
			copy(out, payload)
			return out, nil
		}
		if len(buf) >= limit {
			return nil, ErrFrameTooLarge
		}
	}
}

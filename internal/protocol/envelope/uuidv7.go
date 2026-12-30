package envelope

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// NewUUIDv7 generates a cryptographically random RFC 9562 UUIDv7 string in lowercase canonical form.
func NewUUIDv7() (string, error) {
	return NewUUIDv7At(time.Now().UTC())
}

// NewUUIDv7At generates an RFC 9562 UUIDv7 string for the given UTC timestamp using crypto/rand.
func NewUUIDv7At(ts time.Time) (string, error) {
	ms := ts.UTC().UnixMilli()
	if ms < 0 {
		return "", fmt.Errorf("uuidv7 timestamp must be non-negative unix milliseconds: %d", ms)
	}
	var b [16]byte
	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("read csprng bytes for uuidv7: %w", err)
	}
	// 48-bit big-endian Unix timestamp in milliseconds.
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ms))
	copy(b[0:6], tsBuf[2:8])

	// Version 7 (0111xxxx) and RFC 9562 variant (10xxxxxx).
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80

	return formatUUID(b), nil
}

// ValidateUUIDv7 verifies canonical 36-character UUID syntax, version == 7, and RFC 4122/9562 variant.
func ValidateUUIDv7(value string) error {
	if len(value) != 36 {
		return fmt.Errorf("uuidv7 must be 36 characters")
	}
	if value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return fmt.Errorf("uuidv7 hyphen positions invalid")
	}
	rawHex := strings.ReplaceAll(value, "-", "")
	var b [16]byte
	if _, err := hex.Decode(b[:], []byte(rawHex)); err != nil {
		return fmt.Errorf("uuidv7 contains invalid hex: %w", err)
	}
	if b[6]>>4 != 7 {
		return fmt.Errorf("uuid version must be 7, got %d", b[6]>>4)
	}
	if b[8]>>6 != 2 {
		return fmt.Errorf("uuid variant must be RFC 9562 (10xx)")
	}
	return nil
}

func formatUUID(b [16]byte) string {
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}

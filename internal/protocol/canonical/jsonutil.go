package canonical

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	// DigestPrefix is the standard canonical digest prefix shared with ThingsLink Cloud.
	DigestPrefix = "sha256:"
	// MaxDecimalIntegerDigits enforces the same <= 18 integer-digit bound as Java EdgeModbusConfig.
	MaxDecimalIntegerDigits = 18
)

var (
	deviceKeyRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	propertyKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	alarmCodeRe   = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,63}$`)
	sha256HexRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// SHA256Digest returns "sha256:<64 lowercase hex>" for the given canonical UTF-8 payload.
func SHA256Digest(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return DigestPrefix + hex.EncodeToString(sum[:])
}

// SHA256Hex returns the 64-character lowercase SHA-256 hex digest without prefix.
func SHA256Hex(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ValidateDigestFormat checks that digest matches "sha256:<64 lowercase hex>".
func ValidateDigestFormat(digest string) error {
	if !sha256HexRe.MatchString(digest) {
		return fmt.Errorf("digest must match sha256:<64 lowercase hex>")
	}
	return nil
}

// ValidateDeviceKey validates MQTT device key syntax matching ThingsLink Cloud.
func ValidateDeviceKey(value, field string) error {
	if !deviceKeyRe.MatchString(value) {
		return fmt.Errorf("%s is not a valid device key", field)
	}
	return nil
}

// ValidatePropertyKey validates thing model property key syntax matching ThingsLink Cloud.
func ValidatePropertyKey(value, field string) error {
	if !propertyKeyRe.MatchString(value) {
		return fmt.Errorf("%s is not a valid property key", field)
	}
	return nil
}

// ValidateRequiredText enforces non-blank text, trimmed length <= maxLen, and no ISO control chars.
// Matches EdgeModbusConfig.requiredText in Java.
func ValidateRequiredText(value, field string, maxLen int) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len([]rune(trimmed)) > maxLen {
		return fmt.Errorf("%s is blank or exceeds %d characters", field, maxLen)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

// NormalizeDecimal parses an arbitrary-precision decimal string (plain or scientific notation)
// and outputs the exact equivalent of Java BigDecimal.stripTrailingZeros().toPlainString().
// It rejects NaN, Inf, malformed strings, and values whose integer part exceeds maxIntDigits.
func NormalizeDecimal(raw string, maxIntDigits int) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("decimal value must not be empty")
	}
	negative := false
	if s[0] == '+' {
		s = s[1:]
	} else if s[0] == '-' {
		negative = true
		s = s[1:]
	}
	if s == "" {
		return "", fmt.Errorf("decimal value has no digits: %q", raw)
	}

	// Split optional exponent.
	mantissa := s
	exp := 0
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		mantissa = s[:idx]
		expStr := s[idx+1:]
		parsedExp, err := strconv.Atoi(expStr)
		if err != nil || parsedExp < -1000 || parsedExp > 1000 {
			return "", fmt.Errorf("invalid decimal exponent in %q", raw)
		}
		exp = parsedExp
	}

	// Split integer and fractional digits.
	intPart := mantissa
	fracPart := ""
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		if strings.IndexByte(mantissa[dot+1:], '.') >= 0 {
			return "", fmt.Errorf("multiple decimal points in %q", raw)
		}
		intPart = mantissa[:dot]
		fracPart = mantissa[dot+1:]
	}
	if intPart == "" && fracPart == "" {
		return "", fmt.Errorf("decimal has no digits: %q", raw)
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return "", fmt.Errorf("invalid integer digit in %q", raw)
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return "", fmt.Errorf("invalid fractional digit in %q", raw)
		}
	}

	// Combine into pure integer digits + base-10 scale (value = digits * 10^(-scale)).
	digits := intPart + fracPart
	scale := len(fracPart) - exp

	// Strip leading zeros.
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return "0", nil
	}

	// Strip trailing zeros while adjusting scale (matches BigDecimal.stripTrailingZeros()).
	for len(digits) > 0 && digits[len(digits)-1] == '0' {
		digits = digits[:len(digits)-1]
		scale--
	}

	// BigDecimal precision - scale equals integer digits when > 0.
	intDigits := len(digits) - scale
	if maxIntDigits > 0 && intDigits > maxIntDigits {
		return "", fmt.Errorf("decimal integer part exceeds %d digits: %q", maxIntDigits, raw)
	}

	// Validate digits parse cleanly as big.Int (sanity guard).
	if _, ok := new(big.Int).SetString(digits, 10); !ok {
		return "", fmt.Errorf("failed to parse decimal digits in %q", raw)
	}

	var b strings.Builder
	if negative {
		b.WriteByte('-')
	}
	switch {
	case scale <= 0:
		b.WriteString(digits)
		for i := 0; i < -scale; i++ {
			b.WriteByte('0')
		}
	case scale < len(digits):
		split := len(digits) - scale
		b.WriteString(digits[:split])
		b.WriteByte('.')
		b.WriteString(digits[split:])
	default:
		b.WriteString("0.")
		for i := 0; i < scale-len(digits); i++ {
			b.WriteByte('0')
		}
		b.WriteString(digits)
	}
	return b.String(), nil
}

// appendQuotedString writes RFC 8259 minimal JSON escaping byte-identical to Java EdgeModbusConfig.quote.
func appendQuotedString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

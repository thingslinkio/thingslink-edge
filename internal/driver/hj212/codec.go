package hj212

import (
	"bytes"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

const (
	MaxFrameBytes    = 8192
	MinFrameBytes    = 13
	MaxFactorEntries = 256
	MaxSplitterBytes = 32768
)

var (
	fourDigitsRe  = regexp.MustCompile(`^[0-9]{4}$`)
	fourHexRe     = regexp.MustCompile(`^[0-9A-Fa-f]{4}$`)
	factorKeyRe   = regexp.MustCompile(`^([A-Za-z0-9_]{1,32})-([A-Za-z0-9_]{1,16})$`)
	finiteDecRe   = regexp.MustCompile(`^[+-]?[0-9]{1,16}(\.[0-9]{1,8})?$`)
	flagCodeRe    = regexp.MustCompile(`^[A-Za-z0-9]{1,4}$`)
	qnRe          = regexp.MustCompile(`^[0-9]{17}$`)
	stRe          = regexp.MustCompile(`^[0-9]{2}$`)
	cnRe          = regexp.MustCompile(`^[0-9]{4}$`)
	mnRe          = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	flagIntRe     = regexp.MustCompile(`^[0-9]{1,3}$`)
	dataTimeRe    = regexp.MustCompile(`^[0-9]{14}$`)
	numericSuffix = map[string]struct{}{
		"Rtd": {}, "Avg": {}, "Min": {}, "Max": {}, "Cou": {},
		"ZsRtd": {}, "ZsAvg": {}, "ZsMin": {}, "ZsMax": {},
	}
)

// FrameError represents a structured HJ 212-2017 frame decoding error.
type FrameError struct {
	ReasonCode string
	Message    string
}

func (e *FrameError) Error() string {
	return fmt.Sprintf("INVALID_FRAME(%s): %s", e.ReasonCode, e.Message)
}

// DecodedFrame holds a validated HJ 212-2017 frame.
// PW is held strictly in memory for constant-time verification and is NEVER printed by String().
type DecodedFrame struct {
	QN             string
	ST             string
	CN             string
	PW             string
	MN             string
	Flag           *int
	AckRequested   bool
	DataTime       string
	NumericMetrics map[string]*big.Rat
	FactorFlags    map[string]string
	AnomalyFlags   map[string]string
	CPScalars      map[string]string
}

// String redacts PW unconditionally so credentials can never leak into logs.
func (d DecodedFrame) String() string {
	return fmt.Sprintf("Hj212Frame[qn=%s,st=%s,cn=%s,mn=%s,pw=REDACTED,metrics=%d]",
		d.QN, d.ST, d.CN, d.MN, len(d.NumericMetrics))
}

// CRC16 computes the official HJ 212-2017 Appendix A ANSI CRC16 (init 0xFFFF, poly 0xA001, high-byte XOR).
// Matches Java Hj212FrameCodec.crc16 100% bit-for-bit.
func CRC16(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc = (crc >> 8) ^ uint16(b)
		for bit := 0; bit < 8; bit++ {
			check := crc & 0x0001
			crc >>= 1
			if check != 0 {
				crc ^= 0xA001
			}
		}
	}
	return crc
}

// WrapFrame wraps an HJ 212-2017 data segment into "##LLLL<DataSegment>CCCC\r\n".
func WrapFrame(dataSegment string) (string, error) {
	if dataSegment == "" || strings.ContainsAny(dataSegment, "\r\n") {
		return "", fmt.Errorf("dataSegment must be non-empty without CR/LF")
	}
	raw := []byte(dataSegment)
	if len(raw) > MaxFrameBytes-12 || len(raw) > 9999 {
		return "", fmt.Errorf("dataSegment exceeds max frame length")
	}
	crc := CRC16(raw)
	return fmt.Sprintf("##%04d%s%04X\r\n", len(raw), dataSegment, crc), nil
}

// EncodeDataAckFrame generates a standard HJ 212-2017 CN=9014 data receipt frame.
func EncodeDataAckFrame(qn, st, pw, mn string) (string, error) {
	qn = strings.TrimSpace(qn)
	if !qnRe.MatchString(qn) {
		return "", fmt.Errorf("HJ212 QN must be 17 digits")
	}
	st = strings.TrimSpace(st)
	if st == "" {
		st = "91"
	}
	if !stRe.MatchString(st) {
		return "", fmt.Errorf("HJ212 ST must be 2 digits")
	}
	if strings.TrimSpace(pw) == "" || len(pw) > 32 || containsDelimiterOrControl(pw) {
		return "", fmt.Errorf("HJ212 PW invalid")
	}
	mn = strings.TrimSpace(mn)
	if !mnRe.MatchString(mn) {
		return "", fmt.Errorf("HJ212 MN invalid")
	}
	seg := fmt.Sprintf("QN=%s;ST=%s;CN=9014;PW=%s;MN=%s;Flag=4;CP=&&QN=%s&&", qn, st, pw, mn, qn)
	return WrapFrame(seg)
}

// Decode parses and strictly validates a single HJ 212-2017 frame.
func Decode(raw []byte) (DecodedFrame, error) {
	if len(raw) == 0 {
		return DecodedFrame{}, &FrameError{"HJ212_EMPTY_FRAME", "frame is empty"}
	}
	if len(raw) > MaxFrameBytes {
		return DecodedFrame{}, &FrameError{"HJ212_FRAME_TOO_LARGE", "frame exceeds 8192 bytes"}
	}
	if len(raw) < MinFrameBytes {
		return DecodedFrame{}, &FrameError{"HJ212_FRAME_TOO_SHORT", "frame shorter than 13 bytes"}
	}
	if raw[0] != '#' || raw[1] != '#' {
		return DecodedFrame{}, &FrameError{"HJ212_HEADER_INVALID", "missing ## prefix"}
	}
	if raw[len(raw)-2] != '\r' || raw[len(raw)-1] != '\n' {
		return DecodedFrame{}, &FrameError{"HJ212_TRAILER_INVALID", "missing CRLF trailer"}
	}

	lenText := string(raw[2:6])
	if !fourDigitsRe.MatchString(lenText) {
		return DecodedFrame{}, &FrameError{"HJ212_LENGTH_FIELD_INVALID", "non-numeric length field"}
	}
	declaredLen, _ := strconv.Atoi(lenText)
	actualLen := len(raw) - 12
	if declaredLen <= 0 || declaredLen != actualLen {
		return DecodedFrame{}, &FrameError{"HJ212_LENGTH_MISMATCH", "length mismatch"}
	}

	crcText := string(raw[6+declaredLen : 10+declaredLen])
	if !fourHexRe.MatchString(crcText) {
		return DecodedFrame{}, &FrameError{"HJ212_CRC_FORMAT_INVALID", "invalid CRC hex"}
	}
	actualCRC, _ := strconv.ParseUint(crcText, 16, 16)
	expectedCRC := CRC16(raw[6 : 6+declaredLen])
	if uint16(actualCRC) != expectedCRC {
		return DecodedFrame{}, &FrameError{"HJ212_CRC_MISMATCH", "CRC16 mismatch"}
	}

	dataBytes := raw[6 : 6+declaredLen]
	for _, b := range dataBytes {
		if b == 0 || b == '\r' || b == '\n' {
			return DecodedFrame{}, &FrameError{"HJ212_CONTROL_CHAR_FORBIDDEN", "forbidden control byte in payload"}
		}
	}
	return parseDataSegment(string(dataBytes))
}

func parseDataSegment(seg string) (DecodedFrame, error) {
	cpStart := strings.Index(seg, "CP=&&")
	if cpStart < 0 || !strings.HasSuffix(seg, "&&") || cpStart+5 > len(seg)-2 {
		return DecodedFrame{}, &FrameError{"HJ212_CP_SECTION_INVALID", "invalid CP=&&...&& section"}
	}
	cpBody := seg[cpStart+5 : len(seg)-2]
	if strings.Contains(cpBody, "&&") {
		return DecodedFrame{}, &FrameError{"HJ212_CP_NESTED_DELIMITER", "nested && in CP"}
	}

	headerPart := strings.TrimSuffix(seg[:cpStart], ";")
	if headerPart == "" {
		return DecodedFrame{}, &FrameError{"HJ212_HEADER_MISSING", "missing header fields"}
	}

	headers := make(map[string]string)
	for _, tok := range strings.Split(headerPart, ";") {
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 || eq == len(tok)-1 {
			return DecodedFrame{}, &FrameError{"HJ212_HEADER_PAIR_INVALID", "malformed header key=value"}
		}
		k, v := tok[:eq], tok[eq+1:]
		if _, dup := headers[k]; dup {
			return DecodedFrame{}, &FrameError{"HJ212_DUPLICATE_HEADER_KEY", "duplicate header key"}
		}
		headers[k] = v
	}

	qn := headers["QN"]
	st := headers["ST"]
	cn := headers["CN"]
	pw := headers["PW"]
	mn := headers["MN"]
	flagText, hasFlag := headers["Flag"]

	if qn != "" && !qnRe.MatchString(qn) {
		return DecodedFrame{}, &FrameError{"HJ212_QN_INVALID", "invalid QN"}
	}
	if !stRe.MatchString(st) {
		return DecodedFrame{}, &FrameError{"HJ212_ST_INVALID", "invalid ST"}
	}
	if !cnRe.MatchString(cn) {
		return DecodedFrame{}, &FrameError{"HJ212_CN_INVALID", "invalid CN"}
	}
	if !mnRe.MatchString(mn) {
		return DecodedFrame{}, &FrameError{"HJ212_MN_INVALID", "invalid MN"}
	}
	if pw != "" && (strings.TrimSpace(pw) == "" || len(pw) > 32 || containsDelimiterOrControl(pw)) {
		return DecodedFrame{}, &FrameError{"HJ212_PW_INVALID", "invalid PW"}
	}
	var flagVal *int
	ackRequested := false
	if hasFlag {
		if !flagIntRe.MatchString(flagText) {
			return DecodedFrame{}, &FrameError{"HJ212_FLAG_INVALID", "invalid Flag"}
		}
		n, _ := strconv.Atoi(flagText)
		flagVal = &n
		ackRequested = (n & 1) == 1
	}

	out := DecodedFrame{
		QN:             qn,
		ST:             st,
		CN:             cn,
		PW:             pw,
		MN:             mn,
		Flag:           flagVal,
		AckRequested:   ackRequested,
		NumericMetrics: make(map[string]*big.Rat),
		FactorFlags:    make(map[string]string),
		AnomalyFlags:   make(map[string]string),
		CPScalars:      make(map[string]string),
	}

	if cpBody != "" {
		totalEntries := 0
		for _, grp := range strings.Split(cpBody, ";") {
			if grp == "" {
				return DecodedFrame{}, &FrameError{"HJ212_CP_EMPTY_GROUP", "empty CP group"}
			}
			for _, item := range strings.Split(grp, ",") {
				totalEntries++
				if totalEntries > MaxFactorEntries {
					return DecodedFrame{}, &FrameError{"HJ212_FACTOR_COUNT_EXCEEDED", "exceeded 256 CP entries"}
				}
				eq := strings.IndexByte(item, '=')
				if eq <= 0 || eq == len(item)-1 {
					return DecodedFrame{}, &FrameError{"HJ212_CP_PAIR_INVALID", "malformed CP pair"}
				}
				k, v := item[:eq], item[eq+1:]
				if k == "DataTime" {
					if out.DataTime != "" || !dataTimeRe.MatchString(v) {
						return DecodedFrame{}, &FrameError{"HJ212_DATATIME_INVALID", "invalid DataTime"}
					}
					out.DataTime = v
					continue
				}
				if m := factorKeyRe.FindStringSubmatch(k); m != nil {
					fc, suffix := m[1], m[2]
					if suffix == "Flag" {
						if !flagCodeRe.MatchString(v) {
							return DecodedFrame{}, &FrameError{"HJ212_FACTOR_FLAG_INVALID", "invalid factor Flag"}
						}
						if _, dup := out.FactorFlags[fc]; dup {
							return DecodedFrame{}, &FrameError{"HJ212_DUPLICATE_FACTOR_METRIC", "duplicate factor Flag"}
						}
						out.FactorFlags[fc] = v
						if v != "N" {
							out.AnomalyFlags[fc] = v
						}
					} else if _, isNum := numericSuffix[suffix]; isNum {
						if !finiteDecRe.MatchString(v) {
							return DecodedFrame{}, &FrameError{"HJ212_FACTOR_NUMBER_INVALID", "invalid numeric metric"}
						}
						rat, ok := new(big.Rat).SetString(v)
						if !ok {
							return DecodedFrame{}, &FrameError{"HJ212_FACTOR_NUMBER_INVALID", "cannot parse rational"}
						}
						mk := fc + "-" + suffix
						if _, dup := out.NumericMetrics[mk]; dup {
							return DecodedFrame{}, &FrameError{"HJ212_DUPLICATE_FACTOR_METRIC", "duplicate metric key"}
						}
						out.NumericMetrics[mk] = rat
					} else {
						if _, dup := out.CPScalars[k]; dup {
							return DecodedFrame{}, &FrameError{"HJ212_DUPLICATE_FACTOR_METRIC", "duplicate CP scalar"}
						}
						out.CPScalars[k] = v
					}
				} else {
					if _, dup := out.CPScalars[k]; dup {
						return DecodedFrame{}, &FrameError{"HJ212_DUPLICATE_CP_KEY", "duplicate CP key"}
					}
					out.CPScalars[k] = v
				}
			}
		}
	}

	return out, nil
}

func containsDelimiterOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < 0x20 || ch == 0x7F || ch == ';' || ch == '&' || ch == '=' {
			return true
		}
	}
	return false
}

// BoundedSplitter extracts complete HJ 212-2017 frames from a TCP byte stream while bounding
// buffered memory to 32 KiB (protecting against slowloris / malicious sticky streams).
type BoundedSplitter struct {
	maxBuf int
	buf    []byte
}

// NewBoundedSplitter creates a splitter capped at 32 KiB.
func NewBoundedSplitter() *BoundedSplitter {
	return &BoundedSplitter{maxBuf: MaxSplitterBytes}
}

// Feed appends incoming bytes and returns all complete frames extracted plus any overflow error.
func (s *BoundedSplitter) Feed(chunk []byte) ([][]byte, error) {
	if len(s.buf)+len(chunk) > s.maxBuf {
		s.buf = nil
		return nil, &FrameError{"HJ212_STREAM_OVERFLOW", "stream buffer exceeded 32 KiB"}
	}
	s.buf = append(s.buf, chunk...)

	var frames [][]byte
	for len(s.buf) > 0 {
		idx := bytes.Index(s.buf, []byte("##"))
		if idx < 0 {
			// Retain a single trailing '#' in case '##' splits across packets.
			if s.buf[len(s.buf)-1] == '#' {
				s.buf = []byte{'#'}
			} else {
				s.buf = nil
			}
			break
		}
		if idx > 0 {
			s.buf = s.buf[idx:]
		}
		if len(s.buf) < 6 {
			break
		}
		lenStr := string(s.buf[2:6])
		if !fourDigitsRe.MatchString(lenStr) {
			// Resync by stepping 1 byte so odd '#' noise immediately before '##' never skips a valid frame.
			s.buf = s.buf[1:]
			continue
		}
		declaredLen, _ := strconv.Atoi(lenStr)
		totalLen := declaredLen + 12
		if declaredLen <= 0 || totalLen > MaxFrameBytes {
			s.buf = s.buf[1:]
			continue
		}
		if len(s.buf) < totalLen {
			break
		}
		if s.buf[totalLen-2] != '\r' || s.buf[totalLen-1] != '\n' {
			s.buf = s.buf[1:]
			continue
		}
		frame := append([]byte(nil), s.buf[:totalLen]...)
		frames = append(frames, frame)
		s.buf = s.buf[totalLen:]
	}
	return frames, nil
}

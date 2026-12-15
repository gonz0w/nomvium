// SPDX-License-Identifier: BSD-3-Clause
// Package filtering supplies the bounded F-to-P feed compiler. Its results are
// data, never caller, publication, process-retirement or native qualification.
package filtering

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/netip"
	"slices"
	"strings"
)

const (
	MaxSources       = 8
	MaxSourceBytes   = 16 << 20
	MaxInputBytes    = 64 << 20
	MaxArtifactBytes = 64 << 20
	MaxRunBytes      = 8 << 20
	MaxRecords       = 1000000
	MaxLine          = 1024
	fileBlockBytes   = 32 << 10
	chunkRecords     = 250000
	minRunRowBytes   = int64(len("a.b.\t0\n"))
	runRowSuffix     = int64(len("\t0\n"))
)

var (
	ErrInput = errors.New("invalid or unsupported filter input")
	ErrLimit = errors.New("filter source limit exceeded")
)

type Source struct{ ID, Format string }
type Input struct {
	Source Source
	Reader io.Reader
}
type Receipt struct {
	Source Source
	Bytes  int64
	SHA256 string
	Names  uint64
}
type RunReceipt struct {
	Bytes  int64
	SHA256 string
	Rows   uint64
}
type Manifest struct {
	Sources []Receipt
	Runs    []RunReceipt
}

func validSource(s Source) bool {
	if len(s.ID) < 1 || len(s.ID) > 32 || s.Format != "hosts" && s.Format != "domains" {
		return false
	}
	for _, c := range s.ID {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Name implements the initial exact-name grammar, not IDNA/Adblock/RPZ parsing.
func Name(s string) (string, error) {
	return dnsName(s, 2)
}
func dnsName(s string, minimumLabels int) (string, error) {
	if len(s) < 1 || len(s) > 254 {
		return "", ErrInput
	}
	// Unicode simple case folding can map non-ASCII characters to ASCII
	// (for example Kelvin sign to k). This profile accepts ASCII input only.
	for i := range len(s) {
		if s[i] > 127 {
			return "", ErrInput
		}
	}
	s = strings.ToLower(s)
	body, absolute := strings.CutSuffix(s, ".")
	labels := 0
	for label := range strings.SplitSeq(body, ".") {
		labels++
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInput
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrInput
			}
		}
	}
	if labels < minimumLabels || len(body) > 253 {
		return "", ErrInput
	}
	// The label grammar excludes IPv6 punctuation. Only four labels
	// starting with a digit can still be an IP literal. Avoid building
	// a parse error for every ordinary hostname.
	if labels == 4 && body[0] >= '0' && body[0] <= '9' {
		if _, err := netip.ParseAddr(body); err == nil {
			return "", ErrInput
		}
	}
	if absolute {
		return s, nil
	}
	return s + ".", nil
}

type lines struct {
	r                   *bufio.Reader
	sum                 hash.Hash
	bytes, limit        int64
	done, canonicalLine bool
}

func newLines(r io.Reader, limit int64, bufferSize int) *lines {
	// Limit before buffering. Leave one byte for next to detect overflow
	// so an exact fit must still reach the underlying reader's real EOF.
	bounded := io.LimitReader(r, limit+1)
	return &lines{r: bufio.NewReaderSize(bounded, bufferSize), sum: sha256.New(), limit: limit}
}
func (l *lines) next() (string, bool, error) {
	if l.done {
		return "", false, nil
	}
	b, err := l.r.ReadSlice('\n')
	if len(b) > MaxLine || errors.Is(err, bufio.ErrBufferFull) {
		return "", false, ErrLimit
	}
	// Only bare EOF is a clean terminator. A wrapped or joined EOF can
	// carry a read failure even when all expected bytes were delivered.
	if err != nil && err != io.EOF {
		return "", false, err
	}
	if l.bytes+int64(len(b)) > l.limit {
		return "", false, ErrLimit
	}
	l.bytes += int64(len(b))
	_, _ = l.sum.Write(b)
	l.canonicalLine = len(b) > 0 && b[len(b)-1] == '\n' && (len(b) < 2 || b[len(b)-2] != '\r')
	if err == io.EOF {
		l.done = true
	}
	if len(b) == 0 {
		return "", false, nil
	}
	line, lf := strings.CutSuffix(string(b), "\n")
	if lf {
		line = strings.TrimSuffix(line, "\r")
	}
	return line, true, nil
}
func (l *lines) digest() string { return hex.EncodeToString(l.sum.Sum(nil)) }

func reservedHost(lower string) bool {
	switch strings.TrimSuffix(lower, ".") {
	case "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts":
		return true
	}
	return false
}

func feedNames(line, format string, scratch []string) ([]string, error) {
	names := scratch[:0]
	// A bare CR cannot separate records or hide one inside a comment.
	if strings.ContainsRune(line, '\r') {
		return nil, ErrInput
	}
	data, comment, _ := strings.Cut(line, "#")
	// Never reinterpret site.example##.advert as a whole-site block, or
	// drop an unscoped rule as a comment. Keep hash-only divider lines.
	if marker, _, found := strings.Cut(comment, "#"); found && strings.Trim(marker, "@?$%") == "" {
		if strings.Trim(data, " \t") == "" && strings.Trim(comment, "# \t") == "" {
			return names, nil
		}
		return nil, ErrInput
	}
	// Check bytes before field splitting or folding can normalize a Unicode
	// separator or fold a non-ASCII alias into a reserved name.
	for i := range len(data) {
		if c := data[i]; c != '\t' && (c < ' ' || c > '~') {
			return nil, ErrInput
		}
	}
	fields := 0
	for s := range strings.FieldsSeq(data) {
		fields++
		if format == "hosts" {
			if fields == 1 {
				switch s {
				case "0.0.0.0", "127.0.0.1", "::", "::1":
					continue
				default:
					return nil, ErrInput
				}
			}
			s = strings.ToLower(s)
			if reservedHost(s) {
				continue
			}
		} else if fields > 1 {
			return nil, ErrInput
		}
		n, err := Name(s)
		if err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	if format == "hosts" && fields == 1 {
		return nil, ErrInput
	}
	return names, nil
}

const minFeedNameBytes = int64(len("a.b "))

// Count a separator per name. Only the last line can omit its LF.
// Call with bounded positive counts and canonical widths (4..254).
func minFeedBytes(format string, names, payload, shortest int64) int64 {
	if format != "hosts" {
		return payload - 1
	}
	// Each hosts line needs at least a sink and a separator. Whole
	// aliases can run out of slots even when their total bytes fit.
	const prefix = int64(len(":: "))
	const room = MaxLine - prefix
	beforeLast := func(total, perLine, last int64) int64 {
		return (max(0, total-last) + perLine - 1) / perLine
	}
	byCount := beforeLast(names, room/shortest, (room+1)/shortest)
	byBytes := beforeLast(payload, room, room+1)
	return payload - 1 + (1+max(byCount, byBytes))*prefix
}

func minDeclaredBytes(format string, names int64) int64 {
	return minFeedBytes(format, names, names*minFeedNameBytes, minFeedNameBytes)
}

// MinimumBytes is the shortest possible nonempty feed for a validated source.
func (s Source) MinimumBytes() int64 {
	return minDeclaredBytes(s.Format, 1)
}

// Prepare runs in F over enrolled input readers and P-precreated endpoints.
// It opens no file or connection. On any failure all outputs are partial staging;
// no Manifest is returned. The caller retains ownership, cleanup and last-good.
func Prepare(inputs []Input, endpoints [MaxSources]io.Writer) (Manifest, error) {
	var empty Manifest
	if len(inputs) < 1 || len(inputs) > MaxSources {
		return empty, ErrInput
	}
	// Every enrolled source must contribute a name. Release each minimum
	// only when that source starts, even for unknown-length streams.
	available := int64(MaxInputBytes)
	for i, in := range inputs {
		if !validSource(in.Source) || in.Reader == nil {
			return empty, ErrInput
		}
		available -= in.Source.MinimumBytes()
		for _, prior := range inputs[:i] {
			if prior.Source.ID == in.Source.ID {
				return empty, ErrInput
			}
		}
	}
	result := Manifest{}
	// Validate a complete physical line before any alias can flush a run.
	// Only the slice storage is reused across lines and sources.
	var parsed []string
	rows := make([]string, 0, 4096)
	encoded := int64(0)
	needsChunk := func(size int64) bool {
		return len(rows) == chunkRecords || encoded+size > MaxRunBytes
	}
	flush := func() error {
		if len(rows) == 0 {
			return nil
		}
		i := len(result.Runs)
		if i == MaxSources || endpoints[i] == nil {
			return ErrLimit
		}
		slices.Sort(rows)
		rows = slices.Compact(rows)
		// The pre-compaction chunk bound already limits this run to
		// MaxRunBytes. Finish its last block before recording the receipt.
		run := newArtifact(endpoints[i])
		for _, row := range rows {
			if err := run.put(row); err != nil {
				return err
			}
		}
		a, err := run.finish()
		if err != nil {
			return err
		}
		result.Runs = append(result.Runs, RunReceipt{a.Bytes, a.SHA256, uint64(len(rows))})
		clear(rows)
		rows = rows[:0]
		encoded = 0
		return nil
	}
	for i, in := range inputs {
		available += in.Source.MinimumBytes()
		limit := min(MaxSourceBytes, available)
		later := len(inputs) - i - 1
		// Keep the small source read-ahead even when local files are
		// consumed in larger blocks.
		l := newLines(in.Reader, limit, MaxLine+2)
		names := uint64(0)
		for {
			line, ok, err := l.next()
			if err != nil {
				return empty, err
			}
			if !ok {
				break
			}
			parsed, err = feedNames(line, in.Source.Format, parsed)
			if err != nil {
				return empty, err
			}
			for _, name := range parsed {
				row := name + "\t" + string(byte('0'+i)) + "\n"
				if needsChunk(int64(len(row))) {
					// Compaction cannot refund a slot in a completed sort
					// chunk. Refuse before buffering a ninth chunk.
					if len(result.Runs) == MaxSources-1 {
						return empty, ErrLimit
					}
					if err := flush(); err != nil {
						return empty, err
					}
				}
				rows = append(rows, row)
				encoded += int64(len(row))
				names++
			}
			clear(parsed)
			// In the last chunk, leave one shortest row per later source.
			// Check before reading another line or starting another request.
			if len(result.Runs) == MaxSources-1 && (len(rows)+later > chunkRecords ||
				encoded+int64(later)*minRunRowBytes > MaxRunBytes) {
				return empty, ErrLimit
			}
		}
		if names == 0 {
			return empty, ErrInput
		}
		available -= l.bytes
		result.Sources = append(result.Sources, Receipt{in.Source, l.bytes, l.digest(), names})
	}
	if err := flush(); err != nil {
		return empty, err
	}
	return result, nil
}

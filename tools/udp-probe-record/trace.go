// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	MaxTraceBytes   = 16 * 1024 * 1024 // Exclusive, matching the native decode guard.
	MaxTraceHeaders = 200000
	maxTraceLine    = 4096
)

// TraceScope must come from independently checked collector receipts. A digest
// binds these decoded bytes only; it does not authenticate raw ktrace, the decoder,
// process ownership, shutdown summary, capture or build/source provenance.
type TraceScope struct {
	PID, TID      uint32
	Case          uint32
	DecodedSHA256 [sha256.Size]byte
}

// ReturnKind keeps restart/signal returns distinct from numeric success/failure.
type ReturnKind uint8

const (
	NumericReturn ReturnKind = iota + 1
	RestartReturn
	JustReturn
)

type TraceReturn struct {
	Kind  ReturnKind
	Value int64
	Errno uint32
}

// TraceIO preserves the displayed prefix, actual byte count and paired result.
// Completed is false for a failed/restarted syscall even if GIO was recorded.
// Displayed bytes cannot supply a missing tail or establish packet correlation.
type TraceIO struct {
	FD        uint32
	Read      bool
	Bytes     uint64
	WallUS    uint64
	Displayed []byte
	Completed bool
}

type TraceCall struct {
	Name, Args            string
	StartedUS, FinishedUS uint64
	Return                TraceReturn
	IO                    []TraceIO
}

// TraceProbe records three separate native wall-clock observations. None defines
// a timer deadline or converts the payload's monotonic clock to wall time.
type TraceProbe struct {
	Record                   Record
	CallUS, UserUS, ReturnUS uint64
}

// TraceEvidence is envelope/ledger consistency, never a native capability result.
// InitialReturn is an optional attach-boundary poll/kevent return without a CALL.
// ExitUS describes the terminal exit(0) CALL; reaping remains an external gate.
type TraceEvidence struct {
	Counts                  Counts
	Headers                 uint64
	FirstUS, LastUS, ExitUS uint64
	InitialReturn           *TraceReturn
	Calls                   []TraceCall
	Probes                  []TraceProbe
}

var (
	traceHeader = regexp.MustCompile(`^ *([1-9][0-9]*)/([1-9][0-9]*) +unbound +([0-9]+)\.([0-9]{6}) +(CALL|RET|GIO|USER) +(.*)$`)
	traceCall   = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z_0-9]*)\(([^\n]*)\)$`)
	traceRet    = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z_0-9]*) (-?[0-9]+(?: errno [1-9][0-9]*)?|RESTART|JUSTRETURN)$`)
	traceIO     = regexp.MustCompile(`^fd ([0-9]+) (read|wrote) ([0-9]+) bytes$`)
	traceHex    = regexp.MustCompile(`^\t[0-9a-f]{2}(?: [0-9a-f]{2})*$`)
)

type traceEntry struct {
	kind, body string
	wall       uint64
	payload    []byte
}

type traceChecker struct {
	scope   TraceScope
	out     TraceEvidence
	pending *TraceCall
	user    *TraceProbe
	records []Record
}

// CheckTrace checks full kdump -H -T -n -d -x -m 128 -t cui output from the
// scoped single-thread fixture. Every USER must pair with exactly one successful
// utrace CALL/RET. Ordinary syscalls and GIO are checked too, not filtered away.
// The typed summary still requires independent native stderr authentication.
// Any rejection returns an empty result, including errors after complete probes.
func CheckTrace(data []byte, scope TraceScope, summary Summary) (TraceEvidence, error) {
	if len(data) == 0 || len(data) >= MaxTraceBytes || data[len(data)-1] != '\n' {
		return TraceEvidence{}, fmt.Errorf("empty, oversized or unterminated trace")
	}
	if scope.PID == 0 || scope.PID > 0x7fffffff || scope.TID == 0 || scope.TID > 0x7fffffff || scope.Case < 1 || scope.Case > 4 || scope.DecodedSHA256 == ([sha256.Size]byte{}) {
		return TraceEvidence{}, fmt.Errorf("missing or invalid trace scope")
	}
	if sha256.Sum256(data) != scope.DecodedSHA256 {
		return TraceEvidence{}, fmt.Errorf("decoded trace digest disagreement")
	}
	c := traceChecker{scope: scope}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, maxTraceLine+2), maxTraceLine+2)
	// ScanLines normally strips CR. Retain it so noncanonical input is rejected.
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) != 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	var current *traceEntry
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) > maxTraceLine {
			return TraceEvidence{}, fmt.Errorf("oversized trace line")
		}
		for i, b := range []byte(line) {
			if (b < ' ' || b > '~') && !(i == 0 && b == '\t') {
				return TraceEvidence{}, fmt.Errorf("noncanonical trace character")
			}
		}
		if m := traceHeader.FindStringSubmatch(line); m != nil {
			if current != nil {
				if err := c.step(*current); err != nil {
					return TraceEvidence{}, err
				}
			}
			pid, e1 := strconv.ParseUint(m[1], 10, 32)
			tid, e2 := strconv.ParseUint(m[2], 10, 32)
			sec, e3 := strconv.ParseUint(m[3], 10, 64)
			micro, _ := strconv.ParseUint(m[4], 10, 64)
			if e1 != nil || e2 != nil || e3 != nil || pid != uint64(scope.PID) || tid != uint64(scope.TID) || sec > (^uint64(0)-micro)/1000000 {
				return TraceEvidence{}, fmt.Errorf("trace ownership or timestamp overflow")
			}
			current = &traceEntry{kind: m[5], body: m[6], wall: sec*1000000 + micro}
		} else if current != nil && (current.kind == "GIO" || current.kind == "USER") && traceHex.MatchString(line) {
			packed := strings.ReplaceAll(line[1:], " ", "")
			if len(current.payload)+len(packed)/2 > RecordSize {
				return TraceEvidence{}, fmt.Errorf("payload display cap exceeded")
			}
			part, err := hex.DecodeString(packed)
			if err != nil {
				return TraceEvidence{}, err
			}
			current.payload = append(current.payload, part...)
		} else {
			return TraceEvidence{}, fmt.Errorf("invalid trace line")
		}
	}
	if err := scanner.Err(); err != nil {
		return TraceEvidence{}, fmt.Errorf("trace scanner: %w", err)
	}
	if current == nil {
		return TraceEvidence{}, fmt.Errorf("missing trace headers")
	}
	if err := c.step(*current); err != nil {
		return TraceEvidence{}, err
	}
	if c.pending == nil || c.pending.Name != "exit" || c.pending.Args != "0" || len(c.pending.IO) != 0 || c.user != nil {
		return TraceEvidence{}, fmt.Errorf("missing orderly terminal exit or incomplete syscall")
	}
	counts, err := CheckRecords(c.records, summary)
	if err != nil {
		return TraceEvidence{}, err
	}
	c.out.Counts, c.out.ExitUS = counts, c.pending.StartedUS
	return c.out, nil
}

func parseReturn(body string) (string, TraceReturn, error) {
	m := traceRet.FindStringSubmatch(body)
	if m == nil {
		return "", TraceReturn{}, fmt.Errorf("invalid syscall return")
	}
	r := TraceReturn{Kind: NumericReturn}
	switch m[2] {
	case "RESTART":
		r.Kind = RestartReturn
	case "JUSTRETURN":
		r.Kind = JustReturn
	default:
		parts := strings.Split(m[2], " errno ")
		value, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || value < -1 || strconv.FormatInt(value, 10) != parts[0] {
			return "", TraceReturn{}, fmt.Errorf("overflowed or invalid numeric return")
		}
		r.Value = value
		if len(parts) == 2 {
			errno, err := strconv.ParseUint(parts[1], 10, 32)
			if err != nil || value != -1 || strconv.FormatUint(errno, 10) != parts[1] {
				return "", TraceReturn{}, fmt.Errorf("invalid error return")
			}
			r.Errno = uint32(errno)
		} else if value == -1 {
			return "", TraceReturn{}, fmt.Errorf("missing syscall errno")
		}
	}
	return m[1], r, nil
}

func (c *traceChecker) step(e traceEntry) error {
	if c.out.Headers == MaxTraceHeaders {
		return fmt.Errorf("trace header cap exceeded")
	}
	if c.out.Headers > 0 && e.wall < c.out.LastUS {
		return fmt.Errorf("native wall clock went backwards")
	}
	if c.out.Headers == 0 {
		c.out.FirstUS = e.wall
	}
	c.out.Headers++
	c.out.LastUS = e.wall
	if c.pending != nil && c.pending.Name == "exit" {
		return fmt.Errorf("record after exit")
	}
	switch e.kind {
	case "CALL":
		m := traceCall.FindStringSubmatch(e.body)
		if m == nil || c.pending != nil {
			return fmt.Errorf("invalid or nested syscall call")
		}
		c.pending = &TraceCall{Name: m[1], Args: m[2], StartedUS: e.wall}
		if m[1] == "utrace" {
			args := strings.Split(m[2], ",")
			if len(args) != 3 || args[2] != "128" {
				return fmt.Errorf("invalid utrace length/arguments")
			}
			for _, arg := range args[:2] {
				if !decimal(arg) {
					return fmt.Errorf("invalid utrace pointer argument")
				}
				if _, err := strconv.ParseUint(arg, 10, 64); err != nil {
					return fmt.Errorf("utrace pointer overflow")
				}
			}
		}
	case "RET":
		name, result, err := parseReturn(e.body)
		if err != nil {
			return err
		}
		if c.pending == nil {
			if c.out.Headers != 1 || (name != "poll" && name != "kevent") {
				return fmt.Errorf("orphan syscall return")
			}
			c.out.InitialReturn = &result
			return nil
		}
		if c.pending.Name != name {
			return fmt.Errorf("syscall return does not match call")
		}
		if name == "utrace" {
			if result != (TraceReturn{Kind: NumericReturn}) || c.user == nil || len(c.pending.IO) != 0 || len(c.records) == MaxRecords {
				return fmt.Errorf("unsuccessful, missing or excess probe emission")
			}
			c.user.ReturnUS = e.wall
			c.out.Probes = append(c.out.Probes, *c.user)
			c.records = append(c.records, c.user.Record)
			c.user = nil
		}
		var total uint64
		for i := range c.pending.IO {
			item := &c.pending.IO[i]
			if total > ^uint64(0)-item.Bytes {
				return fmt.Errorf("I/O count overflow")
			}
			total += item.Bytes
			item.Completed = result.Kind == NumericReturn && result.Errno == 0
		}
		if len(c.pending.IO) > 0 && result.Kind == NumericReturn && result.Errno == 0 && total != uint64(result.Value) {
			return fmt.Errorf("I/O bytes disagree with syscall return")
		}
		c.pending.Return, c.pending.FinishedUS = result, e.wall
		c.out.Calls = append(c.out.Calls, *c.pending)
		c.pending = nil
	case "USER":
		if e.body != "nv_udp: 128 bytes" || len(e.payload) != RecordSize || c.pending == nil || c.pending.Name != "utrace" || c.user != nil {
			return fmt.Errorf("mislabeled, truncated, orphan or duplicate USER")
		}
		r, err := Decode(e.payload)
		if err != nil {
			return err
		}
		if r.Case != c.scope.Case {
			return fmt.Errorf("probe case differs from scope")
		}
		c.user = &TraceProbe{Record: r, CallUS: c.pending.StartedUS, UserUS: e.wall}
	case "GIO":
		return c.gio(e)
	}
	return nil
}

func decimal(value string) bool {
	if value == "" {
		return false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (c *traceChecker) gio(e traceEntry) error {
	m := traceIO.FindStringSubmatch(e.body)
	if m == nil || c.pending == nil {
		return fmt.Errorf("invalid or orphan I/O")
	}
	fd, e1 := strconv.ParseUint(m[1], 10, 32)
	n, e2 := strconv.ParseUint(m[3], 10, 64)
	first := strings.SplitN(c.pending.Args, ",", 2)[0]
	callFD, e3 := strconv.ParseUint(first, 10, 32)
	if e1 != nil || e2 != nil || e3 != nil || !decimal(first) || fd > 0x7fffffff || fd != callFD || uint64(len(e.payload)) != min(n, RecordSize) {
		return fmt.Errorf("I/O descriptor, count or display disagreement")
	}
	read := m[2] == "read"
	name := c.pending.Name
	validRead := name == "read" || name == "readv" || name == "recvfrom" || name == "recvmsg"
	validWrite := name == "write" || name == "writev" || name == "sendto" || name == "sendmsg"
	if (read && !validRead) || (!read && !validWrite) {
		return fmt.Errorf("I/O direction does not match syscall")
	}
	c.pending.IO = append(c.pending.IO, TraceIO{FD: uint32(fd), Read: read, Bytes: n, WallUS: e.wall, Displayed: e.payload})
	return nil
}

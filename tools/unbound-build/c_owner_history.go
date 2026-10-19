// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const cOwnerHistoryMax = 8200192
const cOwnerRowsMax = 16000

// Independent authenticated bindings. Syntax alone grants no process authority.
type cOwnerBinding struct {
	Outer, Ordinal, Job int
	// Zero preserves historical v1 models. V2 binds the caller's original end.
	Version                 int
	ExecEnd                 uint64
	Kind                    completionKind
	UID                     uint32
	Artifact, Vector, Input [32]byte
}

func cOwnerKind(job int) completionKind {
	if job == 4 || job == 11 || job == 12 {
		return completionCompile
	}
	return completionOrdinary
}
func cOwnerVector(job int) ([]string, bool) {
	modes := map[int]string{1: "zero", 2: "nonzero", 3: "alias", 5: "negative", 6: "minimum", 7: "maximum", 8: "effective-uid", 9: "signal", 10: "pending", 11: "pending"}
	if mode, ok := modes[job]; ok {
		return []string{"./fixture", mode}, true
	}
	if job == 4 || job == 12 {
		stage := bootstrapReplaySupervisor
		if job == 12 {
			stage = bootstrapBuildProbe
		}
		r, _ := bootstrapRecipe(stage)
		return r.argv(), true
	}
	return nil, false
}
func cOwnerVectorDigest(job int) ([32]byte, error) {
	v, ok := cOwnerVector(job)
	if !ok {
		return [32]byte{}, errors.New("unknown fixed C job")
	}
	return bootstrapVectorIdentity(v), nil
}
func (b cOwnerBinding) valid() bool {
	version := b.Version
	if version == 0 {
		version = 1
	}
	if version != 1 && version != 2 || version == 1 && (b.Job > 4 || b.ExecEnd != 0) || version == 2 && b.ExecEnd == 0 {
		return false
	}
	// V2 authenticates the expected command EUID independently of root parent/
	// route authority. Only the fixed distinct-UID fixture may expect nonzero.
	if version == 2 && (b.Job == 8 && b.UID == 0 || b.Job != 8 && b.UID != 0) {
		return false
	}
	return b.Outer > 1 && b.Outer <= math.MaxInt32 && b.Ordinal > 0 && b.Ordinal <= 32 && b.Job >= 1 && b.Job <= 12 && b.Kind == cOwnerKind(b.Job) && b.Artifact != ([32]byte{}) && b.Vector != ([32]byte{}) && b.Input != ([32]byte{})
}
func (b cOwnerBinding) header() string {
	version := b.Version
	if version == 0 {
		version = 1
	}
	return fmt.Sprintf("NV_C_OWNER_BEGIN\t%d\t%d\t%d\t%d\t%d\t%d\t%x\t%x\t%x", version, b.Outer, b.Ordinal, b.Job, b.Kind, b.UID, b.Artifact, b.Vector, b.Input)
}

type cOwnerStep struct {
	Fields         [28]string
	Seq, Op, Event int
	Attempted      bool
}
type cOwnerHistory struct {
	Start, Deadline            uint64
	Binding                    cOwnerBinding
	Steps                      []cOwnerStep
	Child, Calls               int
	Summary, Failed, VM, Clean bool
	original                   []byte
}

func coUint(s string, bits int) (uint64, error) {
	n, e := strconv.ParseUint(s, 10, bits)
	if e != nil || strconv.FormatUint(n, 10) != s {
		return 0, errors.New("noncanonical unsigned C history field")
	}
	return n, nil
}
func coInt(s string, bits int) (int64, error) {
	n, e := strconv.ParseInt(s, 10, bits)
	if e != nil || strconv.FormatInt(n, 10) != s {
		return 0, errors.New("noncanonical signed C history field")
	}
	return n, nil
}
func coValue(s string) int64   { n, _ := strconv.ParseInt(s, 10, 64); return n }
func coAbsent(f []string) bool { return commandAbsent(f) }

// A cursor over independently owned immutable backing preserves empty lines,
// including the final one, without allocating a slice of line headers.
type cOwnerHistoryLineCursor struct {
	remaining string
	done      bool
}

func (c *cOwnerHistoryLineCursor) next() (string, bool) {
	if c.done {
		return "", false
	}
	if at := strings.IndexByte(c.remaining, '\n'); at >= 0 {
		line := c.remaining[:at]
		c.remaining = c.remaining[at+1:]
		return line, true
	}
	line := c.remaining
	c.remaining, c.done = "", true
	return line, true
}

// One bounded complete file, exact binding/framing/widths/inventories. Retains
// failure originals without interpreting a declared successful END as authority.
func parseCOwnerHistory(data []byte, b cOwnerBinding) (cOwnerHistory, error) {
	var zero cOwnerHistory
	if !b.valid() || len(data) == 0 || len(data) > cOwnerHistoryMax || data[len(data)-1] != '\n' {
		return zero, errors.New("invalid C history size/binding")
	}
	for _, c := range data {
		if c != '\t' && c != '\n' && (c < 32 || c > 126) {
			return zero, errors.New("non-ASCII C history")
		}
	}
	// Bound line count before allocating immutable field backing or rows.
	lineCount := bytes.Count(data, []byte{'\n'})
	if lineCount > cOwnerRowsMax+2 {
		return zero, errors.New("C history row cap")
	}
	backing := string(data[:len(data)-1])
	firstEnd, lastStart := strings.IndexByte(backing, '\n'), strings.LastIndexByte(backing, '\n')+1
	if lineCount < 2 || firstEnd+1 > 4096 || len(backing)-lastStart+1 > 4096 {
		return zero, errors.New("C history BEGIN binding")
	}
	lines := cOwnerHistoryLineCursor{remaining: backing}
	begin, _ := lines.next() // At least two lines were established above.
	end := backing[lastStart:]
	var header [12]string
	if !splitCOwnerFields(begin, header[:]) {
		return zero, errors.New("C BEGIN clock shape")
	}
	if strings.Join(header[:10], "\t") != b.header() {
		return zero, errors.New("C history BEGIN binding")
	}
	start, e1 := coUint(header[10], 64)
	deadline, e2 := coUint(header[11], 64)
	span := uint64(1000000000)
	if b.Kind == completionCompile {
		span *= 30
	}
	if e1 != nil || e2 != nil || start == 0 || deadline <= start || deadline-start > span || b.Version != 2 && deadline-start != span || b.Version == 2 && deadline != b.ExecEnd {
		return zero, errors.New("C BEGIN execution deadline binding")
	}
	// Exact capacity prevents growable backing arrays. The row count is capped
	// before allocation; a later malformed row may still pay this full capacity.
	h := cOwnerHistory{Binding: b, Start: start, Deadline: deadline, original: bytes.Clone(data), Steps: make([]cOwnerStep, 0, lineCount-2)}
	seq, event, calls := 0, -1, 0
	checkEventCount := func() error {
		if len(h.Steps) == 0 {
			return nil
		}
		prior := h.Steps[len(h.Steps)-1]
		if prior.Attempted && (prior.Op == 5 || prior.Op == 7) {
			ret := coValue(prior.Fields[8])
			actual := prior.Event + 1
			if ret >= 0 && ret <= 2 && int64(actual) != ret {
				return errors.New("C queue result/event count mismatch")
			}
		}
		return nil
	}
	for rowIndex := 0; rowIndex < lineCount-2; rowIndex++ {
		line, ok := lines.next()
		if !ok {
			return zero, errors.New("C history STEP shape")
		}
		if len(line)+1 > 512 {
			return zero, errors.New("C history STEP cap")
		}
		var f [28]string
		if !splitCOwnerFields(line, f[:]) || f[0] != "NV_C_OWNER_STEP" || f[1] != "1" {
			return zero, errors.New("C history STEP shape")
		}
		for i := 2; i < 28; i++ {
			if f[i] == "-" {
				continue
			}
			bits, signed := 32, true
			switch i {
			case 2, 14, 18, 24:
				signed = false
			case 5, 10, 22:
				bits = 64
				signed = false
			case 23:
				bits = 16
			case 25:
				bits = 16
				signed = false
			case 26:
				bits = 64
			}
			// flags are 16 bits, fflags 32; UID/raw preserve uint32.
			if i == 24 {
				bits = 16
			}
			if i == 25 {
				bits = 32
			}
			var e error
			if signed {
				_, e = coInt(f[i], bits)
			} else {
				_, e = coUint(f[i], bits)
			}
			if e != nil {
				return zero, e
			}
		}
		n, _ := coUint(f[2], 32)
		op := int(coValue(f[3]))
		if n == 0 || op < 1 || op > 13 || f[4] != "0" && f[4] != "1" {
			return zero, errors.New("C history operation")
		}
		ev := -1
		if f[21] != "-" {
			ev = int(coValue(f[21]))
			if ev < 0 || ev > 1 || f[27] != "0" && f[27] != "1" {
				return zero, errors.New("C event index/token")
			}
		}
		if int(n) == seq+1 {
			if e := checkEventCount(); e != nil {
				return zero, e
			}
			seq = int(n)
			event = ev
			if ev > 0 {
				return zero, errors.New("C event starts after index zero")
			}
			if f[4] == "1" {
				calls++
			}
		} else if int(n) == seq && ev == event+1 && ev == 1 && len(h.Steps) > 0 {
			prior := h.Steps[len(h.Steps)-1]
			if prior.Event != 0 || prior.Op != op || !equalCOwnerFields(prior.Fields[:21], f[:21]) {
				return zero, errors.New("changed shared C event call")
			}
			event = ev
		} else {
			return zero, errors.New("gapped/duplicate C operation/event inventory")
		}
		if f[4] == "0" && (!coAbsent(f[8:10]) || !coAbsent(f[10:13]) || !coAbsent(f[14:28])) {
			return zero, errors.New("unattempted C operation has values")
		}
		if f[4] == "1" && (f[8] == "-" || f[9] == "-") {
			return zero, errors.New("attempted C call lacks raw return/errno")
		}
		if (f[6] == "-") != (f[7] == "-") || (f[11] == "-") != (f[12] == "-") {
			return zero, errors.New("partial C guard tuple")
		}
		if ev < 0 && !coAbsent(f[21:28]) || ev >= 0 && coAbsent(f[22:28]) {
			return zero, errors.New("partial C queue event")
		}
		for _, i := range []int{22, 23, 24, 25, 26, 27} {
			if ev >= 0 && f[i] == "-" {
				return zero, errors.New("absent C queue event field")
			}
		}
		if op != 9 && !coAbsent(f[16:21]) {
			return zero, errors.New("non-waitid C operation has siginfo")
		}
		if op != 3 && op != 8 && op != 11 && f[14] != "-" || op != 3 && op != 11 && f[15] != "-" {
			return zero, errors.New("unexpected C raw/terminal values")
		}
		if op != 5 && op != 7 && ev >= 0 {
			return zero, errors.New("non-queue C operation has events")
		}
		if op == 9 {
			if f[4] == "1" && f[8] == "0" {
				if f[16] == "-" || f[17] == "-" {
					return zero, errors.New("C waitid lacks identity")
				}
				if f[16] == "0" && f[17] == "0" {
					if !coAbsent(f[18:21]) {
						return zero, errors.New("C pending waitid invents values")
					}
				} else if coAbsent(f[18:21]) || f[18] == "-" || f[19] == "-" || f[20] == "-" {
					return zero, errors.New("partial matched C siginfo")
				}
			} else if !coAbsent(f[16:21]) {
				return zero, errors.New("failed C waitid invents siginfo")
			}
		}
		var row cOwnerStep
		copy(row.Fields[:], f[:])
		row.Seq, row.Op, row.Event, row.Attempted = int(n), op, ev, f[4] == "1"
		h.Steps = append(h.Steps, row)
	}
	if e := checkEventCount(); e != nil {
		return zero, e
	}
	var f [12]string
	if !splitCOwnerFields(end, f[:]) || f[0] != "NV_C_OWNER_END" || f[1] != "1" || f[2] != strconv.Itoa(b.Outer) || f[3] != strconv.Itoa(b.Ordinal) || f[4] != strconv.Itoa(seq) || f[5] != strconv.Itoa(calls) || f[6] != strconv.Itoa(len(h.Steps)) {
		return zero, errors.New("C END binding/inventory")
	}
	if f[7] != "-" {
		n, e := coUint(f[7], 31)
		if e != nil || n < 2 || int(n) == b.Outer {
			return zero, errors.New("C child identity")
		}
		h.Child = int(n)
	}
	for i := 8; i < 12; i++ {
		if f[i] != "0" && f[i] != "1" {
			return zero, errors.New("C END Boolean")
		}
	}
	h.Calls = calls
	h.Summary = f[8] == "1"
	h.Failed = f[9] == "1"
	h.VM = f[10] == "1"
	h.Clean = f[11] == "1"
	if h.Child == 0 && (h.Summary || h.Clean) {
		return zero, errors.New("absent C child claims cleanup/summary")
	}
	return h, nil
}

// Independently qualified native facts, not host constants or learned row values.
type cOwnerABI struct {
	Command                     commandOwnerABI
	Stop, EINTR, EAGAIN, Filter int
	// COMMAND/v2 binding row also exports these native constants. The wire
	// checker requires independent qualified values; zero never learns a value
	// from emitted bytes. Historical v1 callers do not use this extension.
	Killed, Dumped, ECHILD                                             int
	StopRaw                                                            uint32
	ReceiptFlags, EventFlags, ExecFlags, ExitFlags, ExecNote, ExitNote uint32
}

func (a cOwnerABI) valid() bool {
	return a.Command.valid() && a.Stop > 0 && a.StopRaw > 0 && a.EINTR > 0 && a.EAGAIN > 0 && a.Filter < 0 && a.ReceiptFlags > 0 && a.ExecNote > 0 && a.ExitNote > 0 && a.ExecNote&a.ExitNote == 0
}
func checkCOwnerHistory(h cOwnerHistory, summary []byte, b cOwnerBinding, a cOwnerABI) error {
	return checkCOwnerEvidence(h, summary, b, a, cOwnerEvidenceExpectation{code: a.Command.CLDExited, raw: a.Command.ExitZeroStatus})
}

func checkCOwnerEvidence(h cOwnerHistory, summary []byte, b cOwnerBinding, a cOwnerABI, expected cOwnerEvidenceExpectation) error {
	if !a.valid() || len(h.original) == 0 || len(h.original) > cOwnerHistoryMax || len(h.Steps) > cOwnerRowsMax || !cOwnerRowsMatchOriginal(h) {
		return errors.New("C history mutated or missing original")
	}
	fresh, e := parseCOwnerHistory(h.original, b)
	if e != nil {
		return e
	}
	if h.Start != fresh.Start || h.Deadline != fresh.Deadline || h.Binding != b || h.Child != fresh.Child || h.Calls != fresh.Calls || h.Summary != fresh.Summary || h.Failed != fresh.Failed || h.VM != fresh.VM || h.Clean != fresh.Clean {
		return errors.New("C parsed END mutated")
	}
	if len(h.Steps) != len(fresh.Steps) {
		return errors.New("C parsed operation count mutated")
	}
	for i := range h.Steps {
		if h.Steps[i] != fresh.Steps[i] {
			return errors.New("C parsed operation mutated")
		}
	}
	if h.Failed != expected.failed || h.VM || !h.Clean || h.Summary == expected.pending || h.Child < 2 {
		return errors.New("C owner failed/incomplete; retain original evidence")
	}
	stage, execSeen, exitSeen, eof, polls := 0, false, false, false, 0
	terminalSeen := false
	deadlineSeen := false
	var raw uint32
	var lastObserve, lastKill, lastReap, lastPID, lastGroup *cOwnerStep
	var last uint64
	executionStart := h.Start
	var cleanupStart, absenceStart uint64
	reaps, probes := 0, 0
	for i := range h.Steps {
		s := &h.Steps[i]
		f := s.Fields
		if f[5] == "-" || s.Op < 10 && deadlineSeen {
			return errors.New("C guard/clock not successful")
		}
		before, _ := coUint(f[5], 64)
		after, _ := coUint(f[10], 64)
		deadlineRow := expected.pending && s.Op >= 7 && s.Op <= 9 && stage == 6 && !exitSeen && !terminalSeen && execSeen && eof &&
			(!s.Attempted && before >= h.Deadline && f[6] == "-" && f[7] == "-" && f[10] == "-" && f[11] == "-" && f[12] == "-" ||
				s.Attempted && before < h.Deadline && f[6] == "0" && after >= h.Deadline && f[11] == "-" && f[12] == "-")
		if !deadlineRow && (!s.Attempted || f[6] != "0" || f[11] != "0" || f[10] == "-") {
			return errors.New("C guard/clock not successful")
		}
		if deadlineRow {
			deadlineSeen = true
			if !s.Attempted {
				after = before
			}
		}
		if before == 0 || after < before || s.Event != 1 && before < last {
			return errors.New("C clock order")
		}
		if s.Event != 1 {
			last = after
		}
		if before < h.Start {
			return errors.New("C time predates actual job start")
		}
		whole := uint64(10 * 1000000000)
		if b.Kind == completionCompile {
			whole = 40 * 1000000000
		}
		if h.Start > math.MaxUint64-whole || after >= h.Start+whole {
			return errors.New("C evidence exceeds original outer completion envelope")
		}
		origin, seconds := executionStart, uint64(1)
		if b.Kind == completionCompile {
			seconds = 30
		}
		if s.Op >= 10 {
			if cleanupStart == 0 {
				cleanupStart = before
			}
			origin, seconds = cleanupStart, 5
		}
		if s.Op >= 12 {
			if absenceStart == 0 {
				absenceStart = before
			}
			origin, seconds = absenceStart, 2
		}
		span := seconds * 1000000000
		if origin > math.MaxUint64-span || !deadlineRow && (after >= origin+span || s.Op < 10 && after >= h.Deadline) {
			return errors.New("C recorded phase time ceiling")
		}
		if s.Op == 11 {
			reaps++
		}
		if s.Op == 12 || s.Op == 13 {
			probes++
		}
		if reaps > 500 || probes > 200 {
			return errors.New("C cleanup poll ceiling")
		}
		if s.Op == 3 || s.Op == 5 || s.Op == 7 || s.Op == 8 || s.Op == 9 {
			if s.Event != 1 {
				polls++
			}
		}
		target := strconv.Itoa(h.Child)
		if s.Op == 10 || s.Op == 13 {
			target = "-" + target
		}
		if s.Op > 2 && f[13] != target || s.Op <= 2 && f[13] != "-" {
			return errors.New("C target changed")
		}
		if deadlineRow && !s.Attempted {
			continue
		}
		ret := coValue(f[8])
		switch s.Op {
		case 1:
			if stage != 0 || ret != 0 {
				return errors.New("C preflight order")
			}
			stage = 1
		case 2:
			if stage != 1 || ret != int64(h.Child) {
				return errors.New("C fork lineage")
			}
			stage = 2
		case 3:
			if stage != 2 {
				return errors.New("C stop order")
			}
			if ret == int64(h.Child) && f[15] == "0" && f[14] == strconv.FormatUint(uint64(a.StopRaw), 10) {
				stage = 3
			} else if ret != 0 && !(ret == -1 && coValue(f[9]) == int64(a.EINTR)) {
				return errors.New("C stop witness")
			}
		case 4:
			if stage != 3 || ret != 0 {
				return errors.New("C identity order")
			}
			stage = 4
		case 5:
			if stage != 4 || ret != 1 || s.Event != 0 || coValue(f[22]) != int64(h.Child) || coValue(f[23]) != int64(a.Filter) || coValue(f[24]) != int64(a.ReceiptFlags) || coValue(f[25]) != 0 || coValue(f[26]) != 0 || f[27] != "1" {
				return errors.New("C registration witness")
			}
			stage = 5
		case 6:
			if stage != 5 || ret != 0 {
				return errors.New("C resume order")
			}
			stage = 6
		case 7:
			if stage != 6 {
				return errors.New("C event outside execution")
			}
			if ret == -1 && coValue(f[9]) == int64(a.EINTR) {
				continue
			}
			if ret < 0 || ret > 2 || ret > 0 && s.Event < 0 {
				return errors.New("C queue result")
			}
			if s.Event >= 0 {
				flags := uint32(coValue(f[24]))
				notes := uint32(coValue(f[25]))
				if coValue(f[22]) != int64(h.Child) || coValue(f[23]) != int64(a.Filter) || f[27] != "1" || flags & ^a.EventFlags != 0 || flags != cOwnerEventFlags(notes, a) || notes == 0 || notes & ^(a.ExecNote|a.ExitNote) != 0 {
					return errors.New("C queue identity/flags")
				}
				if notes&a.ExecNote != 0 {
					if execSeen {
						return errors.New("duplicate C exec")
					}
					execSeen = true
				}
				if notes&a.ExitNote != 0 {
					if !execSeen || exitSeen || coValue(f[26]) < math.MinInt32 || coValue(f[26]) > math.MaxUint32 {
						return errors.New("C exit raw")
					}
					exitSeen = true
					raw = uint32(coValue(f[26]))
				}
			}
		case 8:
			if stage != 6 || eof {
				return errors.New("C exec-channel order")
			}
			if ret == 0 {
				eof = true
			} else if ret != -1 || (coValue(f[9]) != int64(a.EINTR) && coValue(f[9]) != int64(a.EAGAIN)) {
				return errors.New("C exec-channel error")
			}
		case 9:
			if stage != 6 || terminalSeen {
				return errors.New("C waitid order")
			}
			if ret == 0 {
				if f[16] != "0" || f[17] != "0" {
					if expected.pending || f[16] != strconv.Itoa(h.Child) || f[17] != strconv.Itoa(a.Command.SIGCHLD) || f[18] != strconv.FormatUint(uint64(b.UID), 10) || f[19] != strconv.Itoa(expected.code) || f[20] != strconv.Itoa(expected.status) {
						return errors.New("C original terminal witness failed")
					}
					terminalSeen = true
				}
			} else if ret != -1 || coValue(f[9]) != int64(a.EINTR) {
				return errors.New("C original waitid failed")
			}
			lastObserve = s
		case 10:
			complete := execSeen && exitSeen && eof && terminalSeen
			if expected.pending {
				complete = deadlineSeen && execSeen && !exitSeen && eof && !terminalSeen
			}
			if stage != 6 || !complete || lastObserve == nil || ret != 0 {
				return errors.New("C kill-before-terminal evidence")
			}
			stage = 7
			lastKill = s
		case 11:
			if stage != 7 {
				return errors.New("C sole reap order")
			}
			lastReap = s
			if ret == int64(h.Child) && f[15] == "1" && f[14] == strconv.FormatUint(uint64(expected.raw), 10) && (expected.pending || raw == expected.raw) {
				stage = 8
			} else if ret != 0 && !(ret == -1 && coValue(f[9]) == int64(a.EINTR)) {
				return errors.New("C terminal reap")
			}
		case 12:
			if stage != 8 {
				return errors.New("C PID absence order")
			}
			lastPID = s
			if ret == -1 && coValue(f[9]) == int64(a.Command.ESRCH) {
				stage = 9
			} else if ret != 0 && !(ret == -1 && coValue(f[9]) == int64(a.EINTR)) {
				return errors.New("C PID absence")
			}
		case 13:
			if stage != 9 {
				return errors.New("C group absence order")
			}
			lastGroup = s
			if ret == -1 && coValue(f[9]) == int64(a.Command.ESRCH) {
				stage = 10
			} else if ret != 0 && !(ret == -1 && coValue(f[9]) == int64(a.EINTR)) {
				return errors.New("C group absence")
			}
		}
	}
	cap := 100
	if b.Kind == completionCompile {
		cap = 3000
	}
	if stage != 10 || polls > cap || lastObserve == nil || lastKill == nil || lastReap == nil || lastPID == nil || lastGroup == nil {
		return errors.New("C history lifecycle/cap incomplete")
	}
	if expected.pending {
		if len(summary) != 0 || !deadlineSeen {
			return errors.New("pending qualification invented summary or lacks deadline witness")
		}
		return nil
	}
	r, e := parseCommandOwner(summary, h.Child, a.Command)
	if e != nil {
		return e
	}
	if !expected.failed {
		if e = checkCommandOwner(r, h.Child, b.UID, a.Command); e != nil {
			return e
		}
	}
	want := []string{"NV_STOP_OWNER", "1", strconv.Itoa(h.Child), lastObserve.Fields[8], "0"}
	want = append(want, lastObserve.Fields[16:21]...)
	want = append(want, lastKill.Fields[8], "0", lastReap.Fields[8], "0", lastReap.Fields[14], lastPID.Fields[8], lastPID.Fields[9], lastGroup.Fields[8], lastGroup.Fields[9])
	if !bytes.Equal(summary, []byte(strings.Join(want, "\t")+"\n")) {
		return errors.New("C summary differs from raw history")
	}
	return nil
}

// Split only into caller-owned fixed header/row arrays. Empty fields are retained
// for the unchanged grammar checks; missing or extra delimiters fail closed.
func splitCOwnerFields(line string, fields []string) bool {
	if len(fields) == 0 {
		return false
	}
	for i := 0; i < len(fields)-1; i++ {
		end := strings.IndexByte(line, '\t')
		if end < 0 {
			return false
		}
		fields[i], line = line[:end], line[end+1:]
	}
	if strings.IndexByte(line, '\t') >= 0 {
		return false
	}
	fields[len(fields)-1] = line
	return true
}

func equalCOwnerFields(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Compare parsed row bytes directly to the independent retained original. No
// reconstructed history/row strings or token slices are allocated, including on
// oversized modeled fields. BEGIN/END and derived scalars are still reparsed by
// checkCOwnerEvidence; this helper supplies no semantic authority of its own.
func cOwnerRowsMatchOriginal(h cOwnerHistory) bool {
	original := h.original
	if len(original) == 0 || len(original) > cOwnerHistoryMax || len(h.Steps) > cOwnerRowsMax || original[len(original)-1] != '\n' {
		return false
	}
	end := bytes.IndexByte(original, '\n')
	if end < 0 || end+1 > 4096 {
		return false
	}
	original = original[end+1:]
	for _, step := range h.Steps {
		rowBytes := 0
		for i, field := range step.Fields {
			// Include the following TAB/newline in the unchanged512-byte row cap.
			if len(field) >= 512-rowBytes || len(field) >= len(original) {
				return false
			}
			for j := range len(field) {
				if original[j] != field[j] {
					return false
				}
			}
			separator := byte('\t')
			if i == len(step.Fields)-1 {
				separator = '\n'
			}
			if original[len(field)] != separator {
				return false
			}
			rowBytes += len(field) + 1
			original = original[len(field)+1:]
		}
	}
	// Exactly one bounded END row remains, with its original final newline.
	return len(original) > 0 && len(original) <= 4096 && bytes.IndexByte(original, '\n') == len(original)-1
}

func cOwnerEventFlags(notes uint32, a cOwnerABI) uint32 {
	if notes&a.ExitNote != 0 {
		return a.ExitFlags
	}
	return a.ExecFlags
}

// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
)

const MaxControlStderrBytes = 2 * 1024 * 1024 // Exclusive native control log cap.

// ControlTraceScope describes the no-query control, not a probe-corpus case.
// Expected hashes/PID/thread/mode need independent collector receipts. Hashes
// bind supplied text only; this API cannot authenticate raw trace, kdump, stderr
// capture completeness, descriptor routing, startup, build identity or teardown.
type ControlTraceScope struct {
	PID, TID                    uint32
	Mode                        Mode
	DecodedSHA256, StderrSHA256 [sha256.Size]byte
}

// ControlTraceEvidence is portable consistency admission, not native acceptance.
// WriteCall indexes the single complete summary write in Envelope.Calls. The
// envelope retains ordinary syscalls/I/O, attachment boundary and exit CALL;
// normal exit alone does not prove cleanup, trace clearing or process reaping.
type ControlTraceEvidence struct {
	Summary   Summary
	Envelope  TraceEvidence
	WriteCall int
}

// CheckControlSummary accepts the existing writer's one canonical v1 line and
// the independently expected mode, with all eight counters zero. This narrow
// startup control permits enabled zero activity without weakening CheckRecords.
// Other bounded stderr lines are retained by the caller, not interpreted here.
func CheckControlSummary(stderr []byte, mode Mode) (Summary, error) {
	summary, _, err := controlSummary(stderr, mode)
	return summary, err
}

func controlSummary(stderr []byte, mode Mode) (Summary, []byte, error) {
	if mode != Disabled && mode != Enabled || len(stderr) == 0 || len(stderr) >= MaxControlStderrBytes || stderr[len(stderr)-1] != '\n' {
		return Summary{}, nil, fmt.Errorf("invalid control mode or incomplete/bounded stderr")
	}
	// Count the research prefix too: a second malformed/truncated summary is
	// not an ordinary diagnostic that can be ignored beside one valid line.
	marker := []byte("NV_UDP_SUMMARY")
	if bytes.Count(stderr, []byte("NV_UDP_")) != 1 {
		return Summary{}, nil, fmt.Errorf("missing, duplicate or malformed control summary")
	}
	start := bytes.Index(stderr, marker)
	if start < 0 || start > 0 && stderr[start-1] != '\n' {
		return Summary{}, nil, fmt.Errorf("summary is not a complete standalone line")
	}
	n := bytes.IndexByte(stderr[start:], '\n')
	if n < 0 || n+1 >= 256 {
		return Summary{}, nil, fmt.Errorf("summary writer byte bound")
	}
	line := stderr[start : start+n+1]
	parts := strings.Split(string(line[:len(line)-1]), " ")
	if len(parts) != 11 || parts[0] != string(marker) || parts[1] != "1" || parts[2] != strconv.Itoa(int(mode)) {
		return Summary{}, nil, fmt.Errorf("noncanonical summary schema or mode disagreement")
	}
	for _, counter := range parts[3:] {
		if counter != "0" {
			return Summary{}, nil, fmt.Errorf("noncanonical, active, faulted or live control summary")
		}
	}
	return Summary{Mode: mode}, line, nil
}

// CheckControlTrace joins that same summary to a complete successful native
// write(2,pointer,length) CALL/GIO/RET in the full owned single-thread envelope.
// Any partial/failed/duplicate summary attempt or utrace/USER activity rejects
// the whole result. Supplied text is never promoted to collector authentication.
func CheckControlTrace(data, stderr []byte, scope ControlTraceScope) (ControlTraceEvidence, error) {
	summary, line, err := controlSummary(stderr, scope.Mode)
	if err != nil {
		return ControlTraceEvidence{}, err
	}
	if scope.StderrSHA256 == ([sha256.Size]byte{}) || sha256.Sum256(stderr) != scope.StderrSHA256 {
		return ControlTraceEvidence{}, fmt.Errorf("missing or disagreeing stderr digest")
	}
	// The existing disabled envelope requires zero USER and terminal exit(0).
	// Its internal case is inert without records; the control scope has no case.
	envelope, err := CheckTrace(data, TraceScope{PID: scope.PID, TID: scope.TID, Case: 1, DecodedSHA256: scope.DecodedSHA256}, Summary{Mode: Disabled})
	if err != nil {
		return ControlTraceEvidence{}, err
	}
	write := -1
	for index, call := range envelope.Calls {
		if call.Name == "utrace" {
			return ControlTraceEvidence{}, fmt.Errorf("unexpected no-query utrace activity")
		}
		args := strings.Split(call.Args, ",")
		fd, fdErr := strconv.ParseInt(strings.TrimSpace(args[0]), 10, 64)
		if (call.Name == "write" || call.Name == "writev") && fdErr == nil && fd == 2 {
			if args[0] != "2" || call.Return.Kind != NumericReturn || call.Return.Errno != 0 || call.Return.Value < 0 || call.Return.Value > 0 && len(call.IO) == 0 {
				return ControlTraceEvidence{}, fmt.Errorf("failed or missing stderr I/O coverage")
			}
		}
		for _, io := range call.IO {
			candidate := bytes.Contains(io.Displayed, []byte("NV_UDP_")) || len(io.Displayed) > 0 && bytes.HasPrefix(line, io.Displayed)
			if !candidate {
				continue
			}
			if write != -1 || call.Name != "write" || len(args) != 3 || args[0] != "2" || len(call.IO) != 1 || io.FD != 2 || io.Read || !io.Completed || io.Bytes != uint64(len(line)) || !bytes.Equal(io.Displayed, line) || call.Return != (TraceReturn{Kind: NumericReturn, Value: int64(len(line))}) {
				return ControlTraceEvidence{}, fmt.Errorf("duplicate, partial or unsuccessful stderr summary write")
			}
			pointer, e1 := strconv.ParseUint(args[1], 10, 64)
			length, e2 := strconv.ParseUint(args[2], 10, 64)
			if e1 != nil || e2 != nil || pointer == 0 || !decimal(args[1]) || strconv.FormatUint(pointer, 10) != args[1] || strconv.FormatUint(length, 10) != args[2] || length != io.Bytes {
				return ControlTraceEvidence{}, fmt.Errorf("summary CALL pointer/length disagreement")
			}
			write = index
		}
	}
	if write == -1 {
		return ControlTraceEvidence{}, fmt.Errorf("missing completed summary write")
	}
	return ControlTraceEvidence{Summary: summary, Envelope: envelope, WriteCall: write}, nil
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

var failedHeader = regexp.MustCompile(`^ *([1-9][0-9]*)/([1-9][0-9]*) +unbound +([0-9]+)\.([0-9]{6}) +(CALL|RET|GIO) +(.*)$`)
var failedCall = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z_0-9]*)\(([^\n]*)\)$`)
var failedReturn = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z_0-9]*) (-?[0-9]+(?: errno [1-9][0-9]*)?|RESTART|JUSTRETURN)$`)
var failedIO = regexp.MustCompile(`^fd ([0-9]+) (read|wrote) ([0-9]+) bytes$`)
var failedHex = regexp.MustCompile(`^\t[0-9a-f]{2}(?: [0-9a-f]{2})*$`)

type failureDecodeReplay struct {
	PID, TID int
	Mode     udpprobe.Mode
	Headers  int
	Empty    bool
}

// Bounded partial-decoder syntax/ownership only. No summary, terminal envelope,
// raw authenticity or native acceptance is inferred from these observations.
func checkFailedDecoder(data []byte, pid, tid int) (int, error) {
	if pid <= 0 || pid > 0x7fffffff || tid <= 0 || tid > 0x7fffffff || len(data) >= traceTextCap || len(data) > 0 && data[len(data)-1] != '\n' {
		return 0, errors.New("failed decoder scope/byte/line bound")
	}
	if len(data) == 0 {
		return 0, nil
	} // Explicit complete empty output is checked by the outer receipt.
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 4098), 4098)
	s.Split(func(b []byte, eof bool) (int, []byte, error) {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			return i + 1, b[:i], nil
		}
		if eof && len(b) > 0 {
			return len(b), b, nil
		}
		return 0, nil, nil
	})
	headers, expectedHex, displayed := 0, 0, 0
	var last uint64
	gio := false
	for s.Scan() {
		line := s.Text()
		if len(line) > 4096 {
			return 0, errors.New("failed decoder line bound")
		}
		for i, b := range []byte(line) {
			if (b < ' ' || b > '~') && !(i == 0 && b == '\t') {
				return 0, errors.New("failed decoder character")
			}
		}
		if m := failedHeader.FindStringSubmatch(line); m != nil {
			if gio && displayed != expectedHex {
				return 0, errors.New("failed decoder incomplete GIO display")
			}
			headers++
			if headers > udpprobe.MaxTraceHeaders {
				return 0, errors.New("failed decoder header bound")
			}
			p, e1 := strconv.ParseUint(m[1], 10, 32)
			t, e2 := strconv.ParseUint(m[2], 10, 32)
			sec, e3 := strconv.ParseUint(m[3], 10, 64)
			us, _ := strconv.ParseUint(m[4], 10, 64)
			if e1 != nil || e2 != nil || e3 != nil || p != uint64(pid) || t != uint64(tid) || sec > (^uint64(0)-us)/1000000 {
				return 0, errors.New("failed decoder ownership/time")
			}
			wall := sec*1000000 + us
			if headers > 1 && wall < last {
				return 0, errors.New("failed decoder backward time")
			}
			last = wall
			gio = false
			expectedHex, displayed = 0, 0
			switch m[5] {
			case "CALL":
				c := failedCall.FindStringSubmatch(m[6])
				if c == nil || c[1] == "utrace" || c[1] == "exit" {
					return 0, errors.New("unexpected failure control CALL")
				}
				if e := traceStderrLifetime([]udpprobe.TraceCall{{Name: c[1], Args: c[2]}}); e != nil {
					return 0, e
				}
			case "RET":
				r := failedReturn.FindStringSubmatch(m[6])
				if r == nil || r[1] == "utrace" || r[1] == "exit" {
					return 0, errors.New("unexpected failure control RET")
				}
			case "GIO":
				r := failedIO.FindStringSubmatch(m[6])
				if r == nil {
					return 0, errors.New("failed decoder GIO shape")
				}
				fd, e1 := strconv.ParseUint(r[1], 10, 32)
				n, e2 := strconv.ParseUint(r[3], 10, 64)
				if e1 != nil || e2 != nil || strconv.FormatUint(fd, 10) != r[1] || strconv.FormatUint(n, 10) != r[3] {
					return 0, errors.New("failed decoder GIO numbers")
				}
				expectedHex = int(min(n, 128))
				gio = true
			}
		} else if gio && failedHex.MatchString(line) {
			displayed += (len(line) + 1) / 3
			if displayed > expectedHex {
				return 0, errors.New("failed decoder GIO display bound")
			}
		} else {
			return 0, errors.New("unrecognized or filtered failed decoder output")
		}
	}
	if e := s.Err(); e != nil {
		return 0, e
	}
	if headers == 0 || gio && displayed != expectedHex {
		return 0, errors.New("missing failed decoder headers/display")
	}
	return headers, nil
}

func replayStartupFailure(r startupReceipt) (failureDecodeReplay, error) {
	if len(r.Arms) != 9 || len(r.Traces) != 1 || r.Failure == nil {
		return failureDecodeReplay{}, errors.New("missing failed control observations")
	}
	a, tr, f := r.Arms[8], r.Traces[0], r.Failure
	if r.Error == "" || a.Error == "" || tr.Error == "" || tr.Passed || !tr.Cleared || !f.RawComplete || !f.StderrComplete || !f.DecodeAttempted || !f.DecodedComplete || a.PID != tr.PID || tr.PID != f.Trigger.PID || tr.TID != f.Trigger.TID || len(tr.Raw) == 0 || len(tr.Raw) >= traceRawCap || len(tr.RawAfter) != 0 || tr.Decoded == nil || !bytes.Equal(a.Stderr, f.Stderr) || len(a.Stderr) == 0 || len(a.Stderr) >= udpprobe.MaxControlStderrBytes || bytes.Contains(a.Stderr, []byte("NV_UDP_")) || bytes.Contains(a.Stderr, []byte("service stopped (")) {
		return failureDecodeReplay{}, errors.New("successful, missing or incomplete failed trace")
	}
	if tr.RawSHA256 != traceDigest(tr.Raw) || tr.DecodedSHA256 != traceDigest(tr.Decoded) || tr.StderrSHA256 != traceDigest(a.Stderr) {
		return failureDecodeReplay{}, errors.New("failed trace digests")
	}
	headers, e := checkFailedDecoder(tr.Decoded, tr.PID, tr.TID)
	if e != nil {
		return failureDecodeReplay{}, e
	}
	return failureDecodeReplay{tr.PID, tr.TID, tr.Mode, headers, len(tr.Decoded) == 0}, nil
}

func startupFailureReplayMain() error {
	data, e := io.ReadAll(io.LimitReader(os.Stdin, 120<<20))
	if e != nil || len(data) >= 120<<20 {
		return errors.New("failed receipt transport bound")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var r startupReceipt
	if e := d.Decode(&r); e != nil {
		return e
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return errors.New("trailing failed receipt")
	}
	result, e := replayStartupFailure(r)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

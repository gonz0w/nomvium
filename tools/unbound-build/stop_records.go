// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
)

// Trusted facts for a future authenticated OpenBSD/amd64 constructor, never
// inferred from these records or host constants. No native caller exists yet.
type stopLimitABI struct {
	Bits                         int
	Infinity, SavedCur, SavedMax uint64
}

type stopLimitValue struct {
	Class byte
	Value uint64
}

type stopReadRecords struct {
	PID, TID    int
	Return      int
	Errno       uint32
	Soft, Hard  *stopLimitValue // nil on a failed read; never substituted zero.
	Begin, Read string          // Complete original lines, including LF.
	original    string
	abi         stopLimitABI
	parsed      bool
}

func (a stopLimitABI) valid() bool {
	return a.Bits == 64 && a.Infinity != 0 && a.SavedCur != 0 && a.SavedMax != 0
}

// Aliases have one deterministic encoding. They do not prove which semantic
// sentinel a native caller intended; saved-only values remain unresolved.
func (a stopLimitABI) class(v uint64) byte {
	switch v {
	case a.Infinity:
		return 'I'
	case a.SavedCur:
		return 'C'
	case a.SavedMax:
		return 'M'
	default:
		return 'F'
	}
}

func stopDecimal(s string) (uint64, error) {
	if len(s) == 0 || len(s) > 20 || len(s) > 1 && s[0] == '0' {
		return 0, errors.New("noncanonical stop-record decimal")
	}
	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("invalid stop-record decimal")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func stopAtom(s string, abi stopLimitABI) (*stopLimitValue, error) {
	if len(s) < 3 || s[1] != ':' {
		return nil, errors.New("invalid stop-record value")
	}
	v, e := stopDecimal(s[2:])
	if e != nil || s[0] != abi.class(v) {
		return nil, errors.New("stop-record value/sentinel disagreement")
	}
	return &stopLimitValue{Class: s[0], Value: v}, nil
}

// Syntax only: the expected identities and ABI need independent native
// authentication. No syscall/write/FD/confinement/cleanup evidence is admitted.
func parseStopRecords(data []byte, pid, tid int, abi stopLimitABI) (stopReadRecords, error) {
	var out stopReadRecords
	if pid < 1 || pid > math.MaxInt32 || tid < 1 || tid > math.MaxInt32 || !abi.valid() {
		return out, errors.New("invalid expected stop-record identity/ABI")
	}
	if len(data) == 0 || len(data) > 256 || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != 2 {
		return out, errors.New("incomplete or oversized stop records")
	}
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return out, errors.New("non-ASCII stop records")
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	for _, l := range lines {
		if len(l)+1 > 128 {
			return out, errors.New("stop-record write exceeds decoder display")
		}
	}
	begin, read := strings.Split(lines[0], "\t"), strings.Split(lines[1], "\t")
	ps, ts := strconv.Itoa(pid), strconv.Itoa(tid)
	if len(begin) != 4 || begin[0] != "NV_STOP_BEGIN" || begin[1] != "1" || begin[2] != ps || begin[3] != ts || len(read) != 8 || read[0] != "NV_STOP_READ" || read[1] != "1" || read[2] != ps || read[3] != ts {
		return out, errors.New("stop-record order/version/identity/shape mismatch")
	}
	errno, e := stopDecimal(read[5])
	if e != nil || errno > math.MaxInt32 {
		return out, errors.New("invalid stop-record errno")
	}
	out = stopReadRecords{PID: pid, TID: tid, Errno: uint32(errno), Begin: lines[0] + "\n", Read: lines[1] + "\n", original: string(data), abi: abi}
	switch read[4] {
	case "0":
		if errno != 0 {
			return stopReadRecords{}, errors.New("successful stop read has errno")
		}
		out.Soft, e = stopAtom(read[6], abi)
		if e == nil {
			out.Hard, e = stopAtom(read[7], abi)
		}
		if e != nil {
			return stopReadRecords{}, e
		}
	case "-1":
		if errno == 0 || read[6] != "-" || read[7] != "-" {
			return stopReadRecords{}, errors.New("failed stop read requires errno and absent values")
		}
		out.Return = -1
	default:
		return stopReadRecords{}, errors.New("unexpected stop read return")
	}
	out.parsed = true
	return out, nil
}

// Known values only, still no native acceptance. Reparse the retained originals
// with the supplied facts so changing a parsed field/ABI cannot repair evidence.
func checkStopRead(out stopReadRecords, abi stopLimitABI) error {
	if !out.parsed || out.abi != abi || out.Begin+out.Read != out.original {
		return errors.New("stop read was not parsed with these ABI facts")
	}
	actual, e := parseStopRecords([]byte(out.Begin+out.Read), out.PID, out.TID, abi)
	if e != nil {
		return e
	}
	if out.Return != actual.Return || out.Errno != actual.Errno || !sameStopValue(out.Soft, actual.Soft) || !sameStopValue(out.Hard, actual.Hard) {
		return errors.New("parsed stop read differs from original records")
	}
	if actual.Return != 0 {
		return errors.New("native stop read reported failure")
	}
	soft, hard := *actual.Soft, *actual.Hard
	for _, v := range []stopLimitValue{soft, hard} {
		if v.Class == 'C' || v.Class == 'M' || v.Class == 'I' && (v.Value == abi.SavedCur || v.Value == abi.SavedMax) {
			return errors.New("unresolved native saved limit")
		}
		if v.Class == 'F' && v.Value >= abi.Infinity {
			return errors.New("finite native limit outside known infinity")
		}
	}
	if hard.Class != 'I' && (soft.Class == 'I' || soft.Value > hard.Value) {
		return errors.New("native soft limit exceeds hard limit")
	}
	return nil
}

func sameStopValue(a, b *stopLimitValue) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

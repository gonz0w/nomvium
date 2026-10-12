// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"math"
	"strings"
)

const waitABIFactCount = 84
const waitABILineBytes = 128
const waitABIBatchBytes = 8192

// Research policy ceiling, not an installed struct-size claim.
const waitABIStructBytes = 65536

type waitABIFacts [waitABIFactCount]uint32

func waitABIKeys() [waitABIFactCount]string {
	return [waitABIFactCount]string{
		"CHAR_BITS",
		"INT_BITS",
		"INT_SIGNED",
		"PID_T_BITS",
		"PID_T_SIGNED",
		"UID_T_BITS",
		"UID_T_SIGNED",
		"ID_T_BITS",
		"ID_T_SIGNED",
		"IDTYPE_T_BITS",
		"IDTYPE_T_SIGNED",
		"SIGINFO_BYTES",
		"INFO_PID_OFFSET",
		"INFO_PID_BYTES",
		"INFO_PID_SIGNED",
		"INFO_SIGNO_OFFSET",
		"INFO_SIGNO_BYTES",
		"INFO_SIGNO_SIGNED",
		"INFO_UID_OFFSET",
		"INFO_UID_BYTES",
		"INFO_UID_SIGNED",
		"INFO_CODE_OFFSET",
		"INFO_CODE_BYTES",
		"INFO_CODE_SIGNED",
		"INFO_STATUS_OFFSET",
		"INFO_STATUS_BYTES",
		"INFO_STATUS_SIGNED",
		"P_PID",
		"CLD_EXITED",
		"CLD_KILLED",
		"CLD_DUMPED",
		"CLD_STOPPED",
		"CLD_TRAPPED",
		"CLD_CONTINUED",
		"SIGSTOP",
		"SIGCONT",
		"SIGKILL",
		"SIGCHLD",
		"WNOHANG",
		"WUNTRACED",
		"WCONTINUED",
		"WEXITED",
		"WNOWAIT",
		"WSTOPPED",
		"WTRAPPED",
		"ESRCH",
		"ECHILD",
		"EINTR",
		"STOP_RAW",
		"STOP_STOPPED",
		"STOP_STOPSIG",
		"STOP_EXITED",
		"STOP_EXITSTATUS",
		"STOP_SIGNALED",
		"STOP_TERMSIG",
		"STOP_CONTINUED",
		"STOP_COREDUMP",
		"EXIT_ZERO_RAW",
		"EXIT_ZERO_STOPPED",
		"EXIT_ZERO_STOPSIG",
		"EXIT_ZERO_EXITED",
		"EXIT_ZERO_EXITSTATUS",
		"EXIT_ZERO_SIGNALED",
		"EXIT_ZERO_TERMSIG",
		"EXIT_ZERO_CONTINUED",
		"EXIT_ZERO_COREDUMP",
		"EXIT_SEVENTEEN_RAW",
		"EXIT_SEVENTEEN_STOPPED",
		"EXIT_SEVENTEEN_STOPSIG",
		"EXIT_SEVENTEEN_EXITED",
		"EXIT_SEVENTEEN_EXITSTATUS",
		"EXIT_SEVENTEEN_SIGNALED",
		"EXIT_SEVENTEEN_TERMSIG",
		"EXIT_SEVENTEEN_CONTINUED",
		"EXIT_SEVENTEEN_COREDUMP",
		"KILL_RAW",
		"KILL_STOPPED",
		"KILL_STOPSIG",
		"KILL_EXITED",
		"KILL_EXITSTATUS",
		"KILL_SIGNALED",
		"KILL_TERMSIG",
		"KILL_CONTINUED",
		"KILL_COREDUMP",
	}
}

// Syntax only. Wrong/unusable layouts remain diagnostic facts, never native ABI.
type waitABIRecord struct {
	Facts    waitABIFacts
	Record   string
	original string
	parsed   bool
}

func parseWaitABI(data []byte) (waitABIRecord, error) {
	var zero waitABIRecord
	if len(data) == 0 || len(data) > waitABIBatchBytes || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != waitABIFactCount {
		return zero, errors.New("incomplete or oversized wait ABI batch")
	}
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return zero, errors.New("non-ASCII wait ABI batch")
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	keys := waitABIKeys()
	out := waitABIRecord{Record: string(data), original: string(data)}
	for i, line := range lines {
		if len(line)+1 > waitABILineBytes {
			return zero, errors.New("oversized wait ABI line")
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] != "NV_STOP_WAIT_ABI" || f[1] != "1" || f[2] != keys[i] {
			return zero, errors.New("wait ABI tag/version/key/order mismatch")
		}
		n, e := stopDecimal(f[3])
		if e != nil || n > math.MaxUint32 {
			return zero, errors.New("invalid wait ABI fact")
		}
		out.Facts[i] = uint32(n)
	}
	out.parsed = true
	return out, nil
}

// Supported shape only; field meaning and installed source/header/compiler/
// artifact/kernel authentication remain independent native gates.
func validWaitABIFacts(f waitABIFacts) bool {
	// Representation of id_t/idtype_t is compared, not inferred from an enum.
	types := [11]uint32{8, 32, 1, 32, 1, 32, 0, 32, f[8], 32, f[10]}
	for i, n := range types {
		if f[i] != n {
			return false
		}
	}
	if f[8] > 1 || f[10] > 1 || f[11] == 0 || f[11] > waitABIStructBytes {
		return false
	}
	for i, sign := range [5]uint32{1, 1, 0, 1, 1} {
		j := 12 + 3*i
		offset, size := uint64(f[j]), uint64(f[j+1])
		if size != 4 || f[j+2] != sign || offset+size > uint64(f[11]) {
			return false
		}
		for k := 0; k < i; k++ {
			p := 12 + 3*k
			previous, end := uint64(f[p]), uint64(f[p])+uint64(f[p+1])
			if offset < end && previous < offset+size {
				return false
			}
		}
	}
	if f[27] > math.MaxInt32 {
		return false
	} // P_PID enum selector may be zero.
	// Distinct values are required within each domain; values across domains may equal.
	for _, interval := range [][2]int{{28, 34}, {34, 38}, {45, 48}} {
		for i := interval[0]; i < interval[1]; i++ {
			if f[i] == 0 || f[i] > math.MaxInt32 || (interval[0] == 34 && f[i] > 255) {
				return false
			}
			for j := interval[0]; j < i; j++ {
				if f[i] == f[j] {
					return false
				}
			}
		}
	}
	for i := 38; i < 45; i++ {
		if f[i] == 0 || f[i] > math.MaxInt32 || f[i]&(f[i]-1) != 0 {
			return false
		}
		if i == 43 {
			if f[i] != f[39] {
				return false
			}
			continue
		} // WSTOPPED = WUNTRACED.
		for j := 38; j < i; j++ {
			if j != 43 && f[i] == f[j] {
				return false
			}
		}
	}
	for i := 0; i < 4; i++ {
		j := 48 + 9*i
		for _, offset := range []int{1, 3, 5, 7, 8} {
			if f[j+offset] > 1 {
				return false
			}
		}
		wantStopped, wantExited, wantSignaled := uint32(0), uint32(0), uint32(0)
		switch i {
		case 0:
			wantStopped = 1
			if f[j+2] != f[34] {
				return false
			}
		case 1:
			wantExited = 1
			if f[j+4] != 0 {
				return false
			}
		case 2:
			wantExited = 1
			if f[j+4] != 17 {
				return false
			}
		case 3:
			wantSignaled = 1
			if f[j+6] != f[36] {
				return false
			}
		}
		if f[j+1] != wantStopped || f[j+3] != wantExited || f[j+5] != wantSignaled || f[j+7] != 0 || f[j+8] != 0 {
			return false
		}
	}
	// Raw encodings and irrelevant decoders are checked against all independent
	// expected facts, not a foreign host's constants or guessed bit formulas.
	return true
}

// Every expected fact must come from separately trusted reviewed inputs. Passing
// this check never authenticates those inputs, the emitted batch or native ABI.
func checkWaitABI(out waitABIRecord, expected waitABIFacts) error {
	if !out.parsed || out.Record != out.original || !validWaitABIFacts(expected) {
		return errors.New("wait ABI unparsed/replaced or expected profile unsupported")
	}
	actual, e := parseWaitABI([]byte(out.Record))
	if e != nil {
		return e
	}
	if out.Facts != actual.Facts {
		return errors.New("wait ABI facts differ from retained original")
	}
	if actual.Facts != expected {
		return errors.New("wait ABI differs from independent expected facts")
	}
	return nil
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
)

const commandOwnerMaxBytes = 4096

// Independent trusted inputs, never constants obtained from a receipt or the
// host syscall package. Synthetic tests do not authenticate an installed ABI.
type commandOwnerABI struct {
	PIDBits, WaitStatusBits, CLDExited, SIGCHLD, ESRCH int
	ExitZeroStatus                                     uint32
}

func (a commandOwnerABI) valid() bool {
	return a.PIDBits == 32 && a.WaitStatusBits == 32 && positiveCommandPID(a.CLDExited) && positiveCommandPID(a.SIGCHLD) && positiveCommandPID(a.ESRCH) && a.ExitZeroStatus == 0
}
func positiveCommandPID(n int) bool { return n > 0 && n <= math.MaxInt32 }

type commandOwnerCall struct {
	Return int
	Errno  uint32 // Normalized zero on success; actual immediately captured failure errno.
}
type commandOwnerInfo struct {
	PID, Signo int
	Values     *commandOwnerInfoValues // nil on no-event, never an observed root UID/zero exit.
}
type commandOwnerInfoValues struct {
	Code, Status int // si_status is the full signed int, not waitpid's exit byte.
	UID          uint32
}
type commandOwnerWaitID struct {
	Call commandOwnerCall
	Info *commandOwnerInfo // nil on failure; no-event has only PID=0/Signo=0, not observed UID/code/status.
}
type commandOwnerWaitPID struct {
	Call   commandOwnerCall
	Status *uint32 // Complete raw bit pattern only when a positive PID is returned.
}
type commandOwnerRecord struct {
	PID                        int
	WaitID                     commandOwnerWaitID
	Kill, PIDProbe, GroupProbe *commandOwnerCall
	WaitPID                    *commandOwnerWaitPID
	Record                     string
	original                   string
	abi                        commandOwnerABI
	parsed                     bool
}

func commandSigned32(s string) (int, error) {
	negative := strings.HasPrefix(s, "-")
	digits := s
	if negative {
		digits = s[1:]
	}
	n, err := stopDecimal(digits)
	limit := uint64(math.MaxInt32)
	if negative {
		limit++
	}
	if err != nil || n > limit || negative && n == 0 {
		return 0, errors.New("noncanonical signed32 command value")
	}
	if negative {
		return -int(n), nil
	}
	return int(n), nil
}

// Syscall result/errno agreement, with waitpid additionally permitting positive
// PID returns. It does not infer terminal state or reservation from that PID.
func parseCommandCall(f []string, waitPID bool) (commandOwnerCall, error) {
	var zero commandOwnerCall
	r, err := commandSigned32(f[0])
	e, errnoErr := stopDecimal(f[1])
	if err != nil || errnoErr != nil || e > math.MaxInt32 || r < -1 || !waitPID && r > 0 || r == -1 && e == 0 || r >= 0 && e != 0 {
		return zero, errors.New("invalid command return/errno")
	}
	return commandOwnerCall{r, uint32(e)}, nil
}

func commandAbsent(f []string) bool {
	for _, s := range f {
		if s != "-" {
			return false
		}
	}
	return true
}

// Syntax/diagnostic preservation only. This function executes no native call,
// authenticates no ownership and grants no signal, wait or adoption authority.
func parseCommandOwner(data []byte, pid int, abi commandOwnerABI) (commandOwnerRecord, error) {
	var zero commandOwnerRecord
	if !positiveCommandPID(pid) || !abi.valid() {
		return zero, errors.New("invalid expected command identity/ABI")
	}
	if len(data) == 0 || len(data) > commandOwnerMaxBytes || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != 1 {
		return zero, errors.New("incomplete or oversized command receipt")
	}
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return zero, errors.New("non-ASCII command receipt")
		}
	}
	f := strings.Split(string(data[:len(data)-1]), "\t")
	if len(f) != 19 || f[0] != "NV_STOP_OWNER" || f[1] != "1" || f[2] != strconv.Itoa(pid) {
		return zero, errors.New("command version/identity/shape mismatch")
	}
	w, err := parseCommandCall(f[3:5], false)
	if err != nil {
		return zero, err
	}
	out := commandOwnerRecord{PID: pid, WaitID: commandOwnerWaitID{Call: w}, Record: string(data), original: string(data), abi: abi}
	if w.Return == -1 {
		if !commandAbsent(f[5:10]) {
			return zero, errors.New("failed waitid contains siginfo values")
		}
	} else {
		infoPID, e1 := stopDecimal(f[5])
		signo, e2 := stopDecimal(f[6])
		if e1 != nil || e2 != nil || infoPID > math.MaxInt32 || signo > math.MaxInt32 {
			return zero, errors.New("invalid command siginfo identity")
		}
		i := &commandOwnerInfo{PID: int(infoPID), Signo: int(signo)}
		if infoPID == 0 {
			if signo != 0 || !commandAbsent(f[7:10]) {
				return zero, errors.New("no-event waitid contains unobserved values")
			}
		} else {
			uid, e3 := stopDecimal(f[7])
			code, e4 := commandSigned32(f[8])
			status, e5 := commandSigned32(f[9])
			if signo == 0 || e3 != nil || e4 != nil || e5 != nil || uid > math.MaxUint32 {
				return zero, errors.New("invalid command siginfo values")
			}
			i.Values = &commandOwnerInfoValues{UID: uint32(uid), Code: code, Status: status}
		}
		out.WaitID.Info = i
	}
	// Complete tuples form an attempted prefix. A placeholder cannot be repaired
	// by a later success. Error observations may precede later diagnostic calls;
	// the separate checker never accepts such a report as completed ownership.
	gap := false
	for j, span := range [][2]int{{10, 12}, {12, 15}, {15, 17}, {17, 19}} {
		tuple := f[span[0]:span[1]]
		if commandAbsent(tuple) {
			gap = true
			continue
		}
		if gap {
			return zero, errors.New("command attempted tuple after absent operation")
		}
		c, e := parseCommandCall(tuple[:2], j == 1)
		if e != nil {
			return zero, e
		}
		switch j {
		case 0:
			out.Kill = &c
		case 1:
			v := &commandOwnerWaitPID{Call: c}
			if c.Return <= 0 {
				if tuple[2] != "-" {
					return zero, errors.New("failed/pending waitpid contains status")
				}
			} else {
				n, e := stopDecimal(tuple[2])
				if e != nil || n > math.MaxUint32 {
					return zero, errors.New("invalid raw command wait status")
				}
				raw := uint32(n)
				v.Status = &raw
			}
			out.WaitPID = v
		case 2:
			out.PIDProbe = &c
		case 3:
			out.GroupProbe = &c
		}
	}
	out.parsed = true
	return out, nil
}

func sameCommandPointer[T comparable](a, b *T) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}
func sameCommandInfo(a, b *commandOwnerInfo) bool {
	return a == nil && b == nil || a != nil && b != nil && a.PID == b.PID && a.Signo == b.Signo && sameCommandPointer(a.Values, b.Values)
}
func sameCommandWaitPID(a, b *commandOwnerWaitPID) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Call == b.Call && sameCommandPointer(a.Status, b.Status)
}

// Value agreement for the completed, exit-zero inner-command route only. The
// future native owner must separately authenticate chronology, deadlines,
// sole reservation, held routes and the independent calls behind this receipt.
func checkCommandOwner(out commandOwnerRecord, pid int, uid uint32, abi commandOwnerABI) error {
	if !positiveCommandPID(pid) || !abi.valid() || !out.parsed || out.PID != pid || out.abi != abi || out.Record != out.original {
		return errors.New("command receipt not parsed with these identity/ABI facts")
	}
	a, err := parseCommandOwner([]byte(out.Record), pid, abi)
	if err != nil {
		return err
	}
	if out.WaitID.Call != a.WaitID.Call || !sameCommandInfo(out.WaitID.Info, a.WaitID.Info) || !sameCommandPointer(out.Kill, a.Kill) || !sameCommandWaitPID(out.WaitPID, a.WaitPID) || !sameCommandPointer(out.PIDProbe, a.PIDProbe) || !sameCommandPointer(out.GroupProbe, a.GroupProbe) {
		return errors.New("parsed command observations differ from original receipt")
	}
	if a.WaitID.Call != (commandOwnerCall{0, 0}) || a.WaitID.Info == nil || a.WaitID.Info.PID != pid || a.WaitID.Info.Signo != abi.SIGCHLD || a.WaitID.Info.Values == nil || *a.WaitID.Info.Values != (commandOwnerInfoValues{UID: uid, Code: abi.CLDExited, Status: 0}) {
		return errors.New("command lacks matching exit-zero terminal witness")
	}
	if a.Kill == nil || *a.Kill != (commandOwnerCall{0, 0}) || a.WaitPID == nil || a.WaitPID.Call != (commandOwnerCall{pid, 0}) || a.WaitPID.Status == nil || *a.WaitPID.Status != abi.ExitZeroStatus {
		return errors.New("command group cleanup/sole terminal reap incomplete")
	}
	absent := commandOwnerCall{-1, uint32(abi.ESRCH)}
	if a.PIDProbe == nil || *a.PIDProbe != absent || a.GroupProbe == nil || *a.GroupProbe != absent {
		return errors.New("command PID/group absence not reported separately")
	}
	return nil
}

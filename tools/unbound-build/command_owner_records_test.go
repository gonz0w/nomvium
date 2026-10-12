// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// All kernel constants, identities and syscall observations are synthetic.
var commandTestABI = commandOwnerABI{PIDBits: 32, WaitStatusBits: 32, CLDExited: 1, SIGCHLD: 20, ESRCH: 3}

func commandTestFields() []string {
	return []string{"NV_STOP_OWNER", "1", "123", "0", "0", "123", "20", "0", "1", "0", "0", "0", "123", "0", "0", "-1", "3", "-1", "3"}
}
func commandTestLine(f []string) []byte { return []byte(strings.Join(f, "\t") + "\n") }
func commandTestAbsent(f []string, from int) {
	for i := from; i < len(f); i++ {
		f[i] = "-"
	}
}
func mustCommandRecord(t *testing.T, f []string) commandOwnerRecord {
	t.Helper()
	r, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func TestCommandOwnerSuccessAndDiagnosticPrefixes(t *testing.T) {
	good := commandTestLine(commandTestFields())
	r, e := parseCommandOwner(good, 123, commandTestABI)
	if e != nil || checkCommandOwner(r, 123, 0, commandTestABI) != nil || r.Record != string(good) || *r.WaitPID.Status != 0 || r.WaitID.Info.Values.Status != 0 {
		t.Fatalf("lost synthetic completed command: %+v %v", r, e)
	}
	for name, change := range map[string]func([]string){
		"waitid-ECHILD":            func(f []string) { commandTestAbsent(f, 5); f[3], f[4] = "-1", "10" },
		"waitid-EINTR":             func(f []string) { commandTestAbsent(f, 5); f[3], f[4] = "-1", "4" },
		"pending":                  func(f []string) { commandTestAbsent(f, 7); f[5], f[6] = "0", "0" },
		"foreign":                  func(f []string) { f[5] = "124"; commandTestAbsent(f, 10) },
		"negative-full-exit":       func(f []string) { f[9] = "-2147483648"; commandTestAbsent(f, 10) },
		"full-exit-256":            func(f []string) { f[9] = "256" }, // waitpid's exit byte could be zero; full exit is not.
		"exit17":                   func(f []string) { f[9], f[14] = "17", "4352" },
		"signal-kill":              func(f []string) { f[8], f[9], f[14] = "2", "9", "9" },
		"core-signal":              func(f []string) { f[8], f[9], f[14] = "3", "11", "139" },
		"stopped":                  func(f []string) { f[8], f[9] = "5", "17"; commandTestAbsent(f, 10) },
		"continued":                func(f []string) { f[8], f[9] = "6", "19"; commandTestAbsent(f, 10) },
		"negative-code":            func(f []string) { f[8] = "-1"; commandTestAbsent(f, 10) },
		"zero-code":                func(f []string) { f[8] = "0"; commandTestAbsent(f, 10) },
		"terminal-without-cleanup": func(f []string) { commandTestAbsent(f, 10) },
		"kill-EPERM":               func(f []string) { f[10], f[11] = "-1", "1"; commandTestAbsent(f, 12) },
		"kill-ESRCH-not-success":   func(f []string) { f[10], f[11] = "-1", "3" },
		"kill-without-reap":        func(f []string) { commandTestAbsent(f, 12) },
		"waitpid-ECHILD":           func(f []string) { f[12], f[13], f[14] = "-1", "10", "-"; commandTestAbsent(f, 15) },
		"waitpid-EINTR":            func(f []string) { f[12], f[13], f[14] = "-1", "4", "-" },
		"waitpid-pending":          func(f []string) { f[12], f[14] = "0", "-" },
		"waitpid-foreign":          func(f []string) { f[12] = "124" },
		"waitpid-without-probes":   func(f []string) { commandTestAbsent(f, 15) },
		"pid-exists":               func(f []string) { f[15], f[16] = "0", "0" },
		"pid-EPERM":                func(f []string) { f[16] = "1" },
		"pid-without-group":        func(f []string) { commandTestAbsent(f, 17) },
		"group-exists":             func(f []string) { f[17], f[18] = "0", "0" },
		"group-EPERM":              func(f []string) { f[18] = "1" },
		// Report illegal attempts diagnostically; parsing never authorizes them.
		"kill-after-ECHILD": func(f []string) {
			f[3], f[4] = "-1", "10"
			for i := 5; i < 10; i++ {
				f[i] = "-"
			}
		},
		"kill-after-no-event": func(f []string) {
			f[5], f[6] = "0", "0"
			for i := 7; i < 10; i++ {
				f[i] = "-"
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := commandTestFields()
			change(f)
			r := mustCommandRecord(t, f)
			if r.Record != string(commandTestLine(f)) || checkCommandOwner(r, 123, 0, commandTestABI) == nil {
				t.Fatal("incomplete/failed/uncertain original promoted to completion")
			}
			if r.WaitID.Call.Return == -1 && r.WaitID.Info != nil || r.WaitID.Info != nil && r.WaitID.Info.PID == 0 && r.WaitID.Info.Values != nil || r.WaitPID != nil && r.WaitPID.Call.Return <= 0 && r.WaitPID.Status != nil {
				t.Fatal("unobserved fields filled with zero values")
			}
		})
	}
}

func TestCommandOwnerLosslessWidths(t *testing.T) {
	f := commandTestFields()
	f[2], f[5], f[6], f[7], f[8], f[9], f[12], f[14] = "2147483647", "2147483647", "2147483647", "4294967295", "-2147483648", "2147483647", "2147483647", "4294967295"
	r, e := parseCommandOwner(commandTestLine(f), math.MaxInt32, commandTestABI)
	if e != nil || r.WaitID.Info.Values.Code != math.MinInt32 || r.WaitID.Info.Values.Status != math.MaxInt32 || r.WaitID.Info.Values.UID != math.MaxUint32 || *r.WaitPID.Status != math.MaxUint32 || r.WaitPID.Call.Return != math.MaxInt32 || checkCommandOwner(r, math.MaxInt32, math.MaxUint32, commandTestABI) == nil {
		t.Fatalf("full signed status/raw bits lost or admitted: %+v %v", r, e)
	}
	f = commandTestFields()
	f[7] = "4294967295"
	r = mustCommandRecord(t, f)
	if checkCommandOwner(r, 123, math.MaxUint32, commandTestABI) != nil || checkCommandOwner(r, 123, 0, commandTestABI) == nil {
		t.Fatal("independent command UID not checked")
	}
	for _, at := range []int{4, 11, 13, 16, 18} {
		f := commandTestFields()
		f[at-1], f[at] = "-1", "2147483647"
		if at == 4 {
			for i := 5; i < 10; i++ {
				f[i] = "-"
			}
		}
		if at == 13 {
			f[14] = "-"
		}
		r := mustCommandRecord(t, f)
		if r.Record != string(commandTestLine(f)) || checkCommandOwner(r, 123, 0, commandTestABI) == nil {
			t.Fatal("failure errno width lost/accepted")
		}
	}
}

func TestCommandOwnerRejectFramingAndShape(t *testing.T) {
	good := string(commandTestLine(commandTestFields()))
	for name, s := range map[string]string{
		"empty": "", "partial": strings.TrimSuffix(good, "\n"), "duplicate": good + good, "blank": "\n" + good,
		"crlf": strings.ReplaceAll(good, "\n", "\r\n"), "nul": good + "\x00", "control": strings.Replace(good, "123", "12\x013", 1),
		"nonascii": strings.Replace(good, "123", "１２３", 1), "oversize": strings.Repeat("a", 4096) + "\n",
		"extra-field": strings.TrimSuffix(good, "\n") + "\t0\n", "missing-field": strings.Join(commandTestFields()[:18], "\t") + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			d := []byte(s)
			before := bytes.Clone(d)
			r, e := parseCommandOwner(d, 123, commandTestABI)
			if e == nil || !reflect.DeepEqual(r, commandOwnerRecord{}) || !bytes.Equal(d, before) {
				t.Fatal("bad framing returned result/changed input")
			}
		})
	}
	for _, c := range []struct {
		name  string
		index int
		value string
	}{
		{"tag", 0, "OTHER"}, {"version", 1, "2"}, {"identity", 2, "124"}, {"waitid-positive", 3, "1"},
		{"errno-success", 4, "1"}, {"pid-negative", 5, "-1"}, {"signo-zero", 6, "0"}, {"uid-overflow", 7, "4294967296"},
		{"code-overflow", 8, "2147483648"}, {"code-underflow", 8, "-2147483649"}, {"status-overflow", 9, "2147483648"}, {"status-underflow", 9, "-2147483649"},
		{"kill-positive", 10, "1"}, {"waitpid-underflow", 12, "-2"}, {"waitpid-overflow", 12, "2147483648"},
		{"raw-negative", 14, "-1"}, {"raw-overflow", 14, "4294967296"}, {"pid-probe-positive", 15, "123"}, {"group-probe-positive", 17, "1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := commandTestFields()
			f[c.index] = c.value
			if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
				t.Fatal("bad field accepted")
			}
		})
	}
	for i := 2; i < 19; i++ {
		for _, v := range []string{"", "00", "+1", "-0", "-01", " 1", "1 ", "0x1", "1e2", "1.0"} {
			f := commandTestFields()
			f[i] = v
			if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
				t.Fatalf("field %d accepted %q", i, v)
			}
		}
	}
	for _, i := range []int{4, 11, 13, 16, 18} {
		for _, e := range []string{"0", "-1", "2147483648"} {
			f := commandTestFields()
			f[i-1], f[i] = "-1", e
			if _, err := parseCommandOwner(commandTestLine(f), 123, commandTestABI); err == nil {
				t.Fatal("invalid failure errno")
			}
		}
	}
}

func TestCommandOwnerRejectAbsentAndPendingShapes(t *testing.T) {
	// Every field of every optional tuple is required when the tuple is attempted.
	for i := 10; i < 19; i++ {
		f := commandTestFields()
		f[i] = "-"
		if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
			t.Fatalf("partial tuple field %d accepted", i)
		}
	}
	for _, span := range [][2]int{{10, 12}, {12, 15}, {15, 17}} {
		f := commandTestFields()
		for i := span[0]; i < span[1]; i++ {
			f[i] = "-"
		}
		if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
			t.Fatal("operation after absent tuple accepted")
		}
	}
	for i := 5; i < 10; i++ {
		f := commandTestFields()
		f[3], f[4] = "-1", "10"
		commandTestAbsent(f, 5)
		f[i] = "0"
		if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
			t.Fatal("failed waitid values fabricated")
		}
	}
	for i := 6; i < 10; i++ {
		f := commandTestFields()
		f[5], f[6] = "0", "0"
		commandTestAbsent(f, 7)
		f[i] = "1"
		if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
			t.Fatal("no-event values fabricated")
		}
	}
	for _, ret := range []string{"0", "-1"} {
		f := commandTestFields()
		f[12] = ret
		if ret == "-1" {
			f[13] = "10"
		}
		if _, e := parseCommandOwner(commandTestLine(f), 123, commandTestABI); e == nil {
			t.Fatal("failed/pending waitpid has status")
		}
	}
}

func TestCommandOwnerIndependentFactsAndSubstitution(t *testing.T) {
	good := commandTestLine(commandTestFields())
	for _, pid := range []int{-1, 0, math.MaxInt32 + 1} {
		if _, e := parseCommandOwner(good, pid, commandTestABI); e == nil {
			t.Fatal("invalid expected PID")
		}
	}
	for name, edit := range map[string]func(*commandOwnerABI){
		"pid-width": func(a *commandOwnerABI) { a.PIDBits = 64 }, "status-width": func(a *commandOwnerABI) { a.WaitStatusBits = 64 },
		"unknown-code": func(a *commandOwnerABI) { a.CLDExited = 0 }, "negative-code": func(a *commandOwnerABI) { a.CLDExited = -1 },
		"unknown-signo": func(a *commandOwnerABI) { a.SIGCHLD = 0 }, "unknown-errno": func(a *commandOwnerABI) { a.ESRCH = 0 },
		"code-overflow": func(a *commandOwnerABI) { a.CLDExited = math.MaxInt32 + 1 }, "signo-overflow": func(a *commandOwnerABI) { a.SIGCHLD = math.MaxInt32 + 1 },
		"errno-overflow": func(a *commandOwnerABI) { a.ESRCH = math.MaxInt32 + 1 }, "unsupported-exit-zero": func(a *commandOwnerABI) { a.ExitZeroStatus = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			a := commandTestABI
			edit(&a)
			if _, e := parseCommandOwner(good, 123, a); e == nil {
				t.Fatal("unsupported/unknown ABI accepted")
			}
		})
	}
	r := mustCommandRecord(t, commandTestFields())
	for name, edit := range map[string]func(*commandOwnerRecord){
		"unparsed": func(r *commandOwnerRecord) { r.parsed = false }, "pid": func(r *commandOwnerRecord) { r.PID++ }, "line": func(r *commandOwnerRecord) { r.Record += "\n" },
		"waitid": func(r *commandOwnerRecord) { r.WaitID.Call.Errno++ }, "info-nil": func(r *commandOwnerRecord) { r.WaitID.Info = nil },
		"info-pid":        func(r *commandOwnerRecord) { v := *r.WaitID.Info; v.PID++; r.WaitID.Info = &v },
		"info-values-nil": func(r *commandOwnerRecord) { v := *r.WaitID.Info; v.Values = nil; r.WaitID.Info = &v },
		"info-values": func(r *commandOwnerRecord) {
			v := *r.WaitID.Info
			x := *v.Values
			x.Status++
			v.Values = &x
			r.WaitID.Info = &v
		},
		"kill-nil": func(r *commandOwnerRecord) { r.Kill = nil }, "kill-value": func(r *commandOwnerRecord) { r.Kill = &commandOwnerCall{-1, 1} },
		"waitpid-nil": func(r *commandOwnerRecord) { r.WaitPID = nil }, "waitpid-value": func(r *commandOwnerRecord) { v := *r.WaitPID; v.Call.Return++; r.WaitPID = &v },
		"raw-nil": func(r *commandOwnerRecord) { v := *r.WaitPID; v.Status = nil; r.WaitPID = &v }, "raw-value": func(r *commandOwnerRecord) { v := *r.WaitPID; x := uint32(9); v.Status = &x; r.WaitPID = &v },
		"pid-probe": func(r *commandOwnerRecord) { r.PIDProbe = &commandOwnerCall{0, 0} }, "group-probe": func(r *commandOwnerRecord) { r.GroupProbe = &commandOwnerCall{0, 0} },
		"abi-rebind": func(r *commandOwnerRecord) { r.abi.CLDExited++ },
		"coordinated-substitution": func(r *commandOwnerRecord) {
			f := commandTestFields()
			f[7] = "73"
			x := mustCommandRecord(t, f)
			x.original = r.original
			*r = x
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := r
			edit(&x)
			if checkCommandOwner(x, 123, 0, commandTestABI) == nil {
				t.Fatal("modified/unparsed receipt accepted")
			}
		})
	}
	if checkCommandOwner(r, 124, 0, commandTestABI) == nil || checkCommandOwner(r, 123, 73, commandTestABI) == nil {
		t.Fatal("wrong expected identity accepted")
	}
	for _, field := range []string{"code", "signal", "errno"} {
		a := commandTestABI
		switch field {
		case "code":
			a.CLDExited++
		case "signal":
			a.SIGCHLD++
		case "errno":
			a.ESRCH++
		}
		if checkCommandOwner(r, 123, 0, a) == nil {
			t.Fatal("expected ABI rebound after parsing")
		}
		f := commandTestFields()
		switch field {
		case "code":
			f[8] = "2"
		case "signal":
			f[6] = "21"
		case "errno":
			f[16], f[18] = "4", "4"
		}
		x, e := parseCommandOwner(commandTestLine(f), 123, a)
		if e != nil || checkCommandOwner(x, 123, 0, a) != nil {
			t.Fatal("hardcoded host ABI instead of independent facts")
		}
	}
}

func TestCommandOwnerIsolationAndConcurrency(t *testing.T) {
	d := commandTestLine(commandTestFields())
	original := bytes.Clone(d)
	a, e := parseCommandOwner(d, 123, commandTestABI)
	if e != nil {
		t.Fatal(e)
	}
	d[0] = 'X'
	b, e := parseCommandOwner(original, 123, commandTestABI)
	if e != nil {
		t.Fatal(e)
	}
	a.WaitID.Info.Values.UID++
	*a.WaitPID.Status = 9
	a.GroupProbe.Errno++
	if a.Record != string(original) || checkCommandOwner(a, 123, 0, commandTestABI) == nil || checkCommandOwner(b, 123, 0, commandTestABI) != nil {
		t.Fatal("input/parse storage shared or mutation accepted")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				r, e := parseCommandOwner(original, 123, commandTestABI)
				if e != nil || checkCommandOwner(r, 123, 0, commandTestABI) != nil {
					t.Error("concurrent parse/check failed")
					return
				}
			}
		}()
	}
	wg.Wait()
	if !bytes.Equal(original, commandTestLine(commandTestFields())) {
		t.Fatal("immutable shared source changed")
	}
}

func FuzzCommandOwner(f *testing.F) {
	f.Add(commandTestLine(commandTestFields()))
	for _, at := range []int{10, 12, 15, 17} {
		v := commandTestFields()
		commandTestAbsent(v, at)
		f.Add(commandTestLine(v))
	}
	v := commandTestFields()
	commandTestAbsent(v, 5)
	v[3], v[4] = "-1", "10"
	f.Add(commandTestLine(v))
	v = commandTestFields()
	v[5], v[6] = "0", "0"
	commandTestAbsent(v, 7)
	f.Add(commandTestLine(v))
	v = commandTestFields()
	v[9] = "-2147483648"
	f.Add(commandTestLine(v))
	f.Add([]byte("NV_STOP_OWNER\t1\t123\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		} // Fixture fuzz bound, parser's own ceiling is 4096.
		original := bytes.Clone(data)
		r, e := parseCommandOwner(data, 123, commandTestABI)
		if !bytes.Equal(data, original) {
			t.Fatal("input mutated")
		}
		if e != nil {
			if !reflect.DeepEqual(r, commandOwnerRecord{}) {
				t.Fatal("invalid input returned result")
			}
			return
		}
		if r.Record != string(data) {
			t.Fatal("original bytes lost")
		}
		a, e := parseCommandOwner([]byte(r.Record), 123, commandTestABI)
		if e != nil || !reflect.DeepEqual(r, a) {
			t.Fatal("reparse changed observations")
		}
		if checkCommandOwner(r, 123, 0, commandTestABI) == nil {
			if r.WaitID.Info.Values.Status != 0 || r.WaitID.Info.Values.Code != commandTestABI.CLDExited || r.WaitPID.Call.Return != 123 || *r.WaitPID.Status != 0 || r.PIDProbe.Errno != 3 || r.GroupProbe.Errno != 3 {
				t.Fatal("incomplete success")
			}
		}
		r.Record = fmt.Sprintf("%sX", r.Record)
		if checkCommandOwner(r, 123, 0, commandTestABI) == nil {
			t.Fatal("modified original accepted")
		}
	})
}

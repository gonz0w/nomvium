// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Synthetic constants; native ABI/input/credentials are not authenticated here.
func coTestBinding() cOwnerBinding {
	var a, b, c [32]byte
	for i := range a {
		a[i] = 0xaa
		b[i] = 0xbb
		c[i] = 0xcc
	}
	return cOwnerBinding{Outer: 456, Ordinal: 1, Job: 1, Kind: completionOrdinary, Artifact: a, Vector: b, Input: c}
}

var coTestABI = cOwnerABI{Command: commandTestABI, Killed: 2, Dumped: 3, ECHILD: 10, Stop: 19, StopRaw: 4991, EINTR: 4, EAGAIN: 35, Filter: -5, ReceiptFlags: 16384, EventFlags: 3, ExecNote: 1, ExitNote: 2}

func coTestSeed() ([]byte, []byte) {
	rows := make([]string, 0, 15)
	rows = append(rows, coTestBinding().header()+"\t1000000\t1001000000")
	times := []int{2, 4, 6, 8, 10, 12, 14, 16, 18, 21, 23, 26, 28}
	for op := 1; op <= 13; op++ {
		f := make([]string, 28)
		for i := range f {
			f[i] = "-"
		}
		f[0], f[1], f[2], f[3], f[4] = "NV_C_OWNER_STEP", "1", fmt.Sprint(op), fmt.Sprint(op), "1"
		f[5], f[6], f[7], f[8], f[9], f[10], f[11], f[12] = fmt.Sprint(times[op-1]*1000000), "0", "99", "0", "99", fmt.Sprint((times[op-1]+1)*1000000), "0", "99"
		if op > 2 {
			f[13] = "123"
		}
		if op == 10 || op == 13 {
			f[13] = "-123"
		}
		switch op {
		case 2:
			f[8] = "123"
		case 3:
			f[8], f[14], f[15] = "123", "4991", "0"
		case 5, 7:
			f[8], f[21], f[22], f[23], f[24], f[25], f[26], f[27] = "1", "0", "123", "-5", "0", "3", "0", "1"
			if op == 5 {
				f[24], f[25] = "16384", "0"
			}
		case 9:
			f[16], f[17], f[18], f[19], f[20] = "123", "20", "0", "1", "0"
		case 11:
			f[8], f[14], f[15] = "123", "0", "1"
		case 12, 13:
			f[8], f[9] = "-1", "3"
		}
		rows = append(rows, strings.Join(f, "\t"))
	}
	rows = append(rows, "NV_C_OWNER_END\t1\t456\t1\t13\t13\t13\t123\t1\t0\t0\t1")
	return []byte(strings.Join(rows, "\n") + "\n"), []byte("NV_STOP_OWNER\t1\t123\t0\t0\t123\t20\t0\t1\t0\t0\t0\t123\t0\t0\t-1\t3\t-1\t3\n")
}
func TestCOwnerModelLifecycle(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "c-supervisor-owner-test.c")
	modes := []string{"normal", "fork-fail", "alias", "echild", "foreign", "exec-error", "pending-cap", "kill-error", "reservation", "compile-normal", "compile-cap", "missing-exec", "foreign-event", "wrong-uid", "early-reap", "eintr", "late-reap", "reap-echild", "pid-pending", "group-eperm", "two-events", "exit-min", "self-pid", "pid-one", "clock-backward", "v2-normal", "v2-late", "negative-event", "signed-min-event", "unsigned-max-event", "too-negative-event", "too-wide-event", "distinct-uid"}
	for op := 1; op <= 9; op++ {
		modes = append(modes, fmt.Sprint("guard-", op), fmt.Sprint("after-", op))
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(binary, mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			r := runTraceHelper(cmd, filepath.Join(t.TempDir(), "stderr"), time.Second)
			want := 1
			if mode == "normal" || mode == "compile-normal" || mode == "eintr" || mode == "late-reap" || mode == "pid-pending" || mode == "two-events" || mode == "v2-normal" || mode == "distinct-uid" {
				want = 0
			}
			if r.Error != "" || r.Exit != want || !r.Reaped || !r.GroupAbsent || !metadataProducerAbsent(r.PID) {
				t.Fatalf("actual host model/cleanup: %+v", r)
			}
			if mode == "pending-cap" || mode == "compile-cap" {
				return
			} // internal C assertion checks fixed 100 inventory; no sampled export.
			binding := coTestBinding()
			if mode == "compile-normal" {
				binding.Job = 4
				binding.Kind = completionCompile
			}
			if strings.HasPrefix(mode, "v2-") || mode == "distinct-uid" {
				binding.Version = 2
				binding.ExecEnd = 900000000
				if mode == "v2-late" {
					binding.ExecEnd = 2000000
				}
				if mode == "distinct-uid" {
					binding.Job = 8
					binding.UID = 77
				}
			}
			h, e := parseCOwnerHistory(r.Stdout, binding)
			if e != nil {
				t.Fatalf("original history: %s %v", r.Stdout, e)
			}
			if (checkCOwnerHistory(h, r.Stderr, binding, coTestABI) == nil) != (want == 0) {
				t.Fatalf("wrong full lifecycle acceptance: %+v", h)
			}
			if mode == "negative-event" && (!h.Failed || !h.Clean || h.VM || !bytes.Contains(r.Stdout, []byte("\t-256\t1\n")) || !bytes.Contains(r.Stderr, []byte("\t-1\t"))) {
				t.Fatal("signed original repaired/discarded")
			}
			if mode == "normal" {
				history, summary := coTestSeed()
				if !bytes.Equal(history, r.Stdout) || !bytes.Equal(summary, r.Stderr) {
					t.Fatal("C emitted fields/chronology differ from independent expected seed")
				}
			}
			if mode == "alias" && (!h.Failed || !h.Clean || h.VM || !bytes.Contains(r.Stderr, []byte("\t256\t"))) {
				t.Fatal("full 256 repaired by raw zero or discarded")
			}
			if (mode == "echild" || mode == "foreign" || mode == "reservation") && !h.VM {
				t.Fatal("lost reservation lacks teardown requirement")
			}
		})
	}
}
func TestCOwnerHistoryRejectsInvalidFrames(t *testing.T) {
	data, summary := coTestSeed()
	b := coTestBinding()
	h, e := parseCOwnerHistory(data, b)
	if e != nil || checkCOwnerHistory(h, summary, b, coTestABI) != nil {
		t.Fatalf("seed: %v", e)
	}
	cases := map[string][]byte{
		"missing-end": data[:bytes.LastIndex(data, []byte("NV_C_OWNER_END"))], "partial": data[:len(data)-1],
		"CRLF": bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n")), "NUL": append([]byte{0}, data...),
		"unknown-op":   bytes.Replace(data, []byte("STEP\t1\t3\t3\t"), []byte("STEP\t1\t3\t99\t"), 1),
		"gap":          bytes.Replace(data, []byte("STEP\t1\t3\t3\t"), []byte("STEP\t1\t4\t3\t"), 1),
		"duplicate":    bytes.Replace(data, []byte("STEP\t1\t3\t3\t"), []byte("STEP\t1\t2\t3\t"), 1),
		"plus":         bytes.Replace(data, []byte("\t2000000\t"), []byte("\t+2000000\t"), 1),
		"leading-zero": bytes.Replace(data, []byte("\t2000000\t"), []byte("\t02000000\t"), 1),
		"overflow":     bytes.Replace(data, []byte("\t2000000\t"), []byte("\t18446744073709551616\t"), 1),
		"wide-line":    bytes.Replace(data, []byte("\t2000000\t"), []byte("\t"+strings.Repeat("1", 513)+"\t"), 1),
		"wrong-outer":  bytes.Replace(data, []byte("BEGIN\t1\t456\t"), []byte("BEGIN\t1\t457\t"), 1),
		"missing-call": bytes.Replace(data, []byte("\t13\t13\t13\t123\t"), []byte("\t13\t12\t13\t123\t"), 1),
		"oversized":    bytes.Repeat([]byte{'x'}, cOwnerHistoryMax+1),
	}
	for n, d := range cases {
		t.Run(n, func(t *testing.T) {
			if _, e := parseCOwnerHistory(d, b); e == nil {
				t.Fatal("accepted malformed original")
			}
		})
	}
	for _, field := range []int{5, 6, 8, 10, 11, 13, 14, 16, 17, 18, 19, 20, 22, 23, 24, 25, 26, 27} {
		t.Run(fmt.Sprint("changed-field-", field), func(t *testing.T) {
			lines := strings.Split(string(data), "\n")
			line := 9
			if field >= 21 {
				line = 7
			}
			f := strings.Split(lines[line], "\t")
			f[field] = "2147483647"
			lines[line] = strings.Join(f, "\t")
			d := []byte(strings.Join(lines, "\n"))
			h, e := parseCOwnerHistory(d, b)
			if e == nil && checkCOwnerHistory(h, summary, b, coTestABI) == nil {
				t.Fatal("accepted changed raw witness")
			}
		})
	}
	h.Steps[0].Fields[8] = "-1"
	if checkCOwnerHistory(h, summary, b, coTestABI) == nil {
		t.Fatal("accepted mutable parsed struct")
	}
}
func TestCOwnerFixedVectors(t *testing.T) {
	for job := 1; job <= 12; job++ {
		v, ok := cOwnerVector(job)
		if !ok || len(v) == 0 {
			t.Fatal("missing registry")
		}
		h, e := cOwnerVectorDigest(job)
		if e != nil || h == ([32]byte{}) {
			t.Fatal("missing fixed digest")
		}
		v[0] = "spoof"
		again, _ := cOwnerVector(job)
		if again[0] == "spoof" {
			t.Fatal("mutable registry")
		}
	}
	if _, ok := cOwnerVector(13); ok {
		t.Fatal("arbitrary registry job")
	}
	source, e := os.ReadFile("../native/c-supervisor-native.c")
	if e != nil {
		t.Fatal(e)
	}
	registry, e := os.ReadFile("../native/bootstrap-registry.h")
	if e != nil {
		t.Fatal(e)
	}
	source = append(source, registry...)
	for _, s := range []string{"#error Authenticated native OpenBSD amd64", "WEXITED|WNOHANG|WNOWAIT", "EV_ADD|EV_ENABLE|EV_CLEAR|EV_RECEIPT", "NOTE_EXEC|NOTE_EXIT", "closefrom(4)", "kill(-pid,SIGKILL)", "/usr/bin/cc", "supervisor-replay"} {
		if !bytes.Contains(source, []byte(s)) {
			t.Fatal("lost native fixed mapping", s)
		}
	}
}
func FuzzCOwnerHistory(f *testing.F) {
	seed, summary := coTestSeed()
	f.Add(seed)
	f.Add([]byte("NV_C_OWNER_BEGIN\n"))
	f.Fuzz(func(t *testing.T, d []byte) {
		if len(d) > cOwnerHistoryMax {
			return
		}
		h, e := parseCOwnerHistory(d, coTestBinding())
		if e == nil {
			if !bytes.Equal(h.original, d) || !cOwnerRowsMatchOriginal(h) || cap(h.Steps) != len(h.Steps) {
				t.Fatal("original/row comparison or exact step capacity changed")
			}
			_ = checkCOwnerHistory(h, summary, coTestBinding(), coTestABI)
		}
	})
}

func TestCOwnerHistoryRejectsPlausibleRepairs(t *testing.T) {
	data, summary := coTestSeed()
	lines := strings.Split(string(data), "\n")
	for _, mode := range []string{"lost-wait-then-zero", "expired-execution", "missing-event-row", "mutated-scalar"} {
		t.Run(mode, func(t *testing.T) {
			d := append([]string(nil), lines...)
			switch mode {
			case "lost-wait-then-zero":
				failed := strings.Split(d[9], "\t")
				failed[8], failed[9] = "-1", "10"
				for i := 16; i <= 20; i++ {
					failed[i] = "-"
				}
				// Replace an earlier otherwise successful call with a lost waiter. Later
				// full zero and a successful END cannot erase that actual original failure.
				failed[2], failed[3] = "8", "9"
				d[8] = strings.Join(failed, "\t")
			case "expired-execution":
				for i := 7; i <= 13; i++ {
					f := strings.Split(d[i], "\t")
					before, _ := strconv.ParseUint(f[5], 10, 64)
					after, _ := strconv.ParseUint(f[10], 10, 64)
					f[5], f[10] = fmt.Sprint(before+2000000000), fmt.Sprint(after+2000000000)
					d[i] = strings.Join(f, "\t")
				}
			case "missing-event-row":
				f := strings.Split(d[7], "\t")
				f[8] = "2"
				d[7] = strings.Join(f, "\t")
			case "mutated-scalar":
				h, e := parseCOwnerHistory(data, coTestBinding())
				if e != nil {
					t.Fatal(e)
				}
				h.Steps[0].Op = 9
				if checkCOwnerHistory(h, summary, coTestBinding(), coTestABI) == nil {
					t.Fatal("scalar metadata bypassed original")
				}
				return
			}
			h, e := parseCOwnerHistory([]byte(strings.Join(d, "\n")), coTestBinding())
			if e == nil && checkCOwnerHistory(h, summary, coTestBinding(), coTestABI) == nil {
				t.Fatal("accepted plausible repair", mode)
			}
		})
	}
}

func TestCOwnerV2DeadlineBinding(t *testing.T) {
	data, summary := coTestSeed()
	b := coTestBinding()
	b.Version = 2
	b.ExecEnd = 900000000
	data = bytes.Replace(data, []byte("NV_C_OWNER_BEGIN\t1\t"), []byte("NV_C_OWNER_BEGIN\t2\t"), 1)
	data = bytes.Replace(data, []byte("\t1001000000\n"), []byte("\t900000000\n"), 1)
	h, e := parseCOwnerHistory(data, b)
	if e != nil || checkCOwnerHistory(h, summary, b, coTestABI) != nil {
		t.Fatal("v2 original end", e)
	}
	for _, deadline := range []uint64{1, 1000000, 2000000, 899999999, 900000001, 1001000001, 18446744073709551615} {
		changed := bytes.Replace(data, []byte("\t900000000\n"), []byte(fmt.Sprintf("\t%d\n", deadline)), 1)
		if h, e := parseCOwnerHistory(changed, b); e == nil && checkCOwnerHistory(h, summary, b, coTestABI) == nil {
			t.Fatal("changed/unusable original deadline")
		}
	}
	legacy := b
	legacy.Version = 0
	legacy.ExecEnd = 0
	if _, e := parseCOwnerHistory(data, legacy); e == nil {
		t.Fatal("v2 accepted as legacy")
	}
	// A late step inside the old one-second model limit must still fail the
	// independently sealed shorter absolute end.
	late := bytes.Replace(data, []byte("\t3000000\t0\t99\t"), []byte("\t900000000\t0\t99\t"), 1)
	if h, e := parseCOwnerHistory(late, b); e == nil && checkCOwnerHistory(h, summary, b, coTestABI) == nil {
		t.Fatal("v2 step borrowed legacy time")
	}
}

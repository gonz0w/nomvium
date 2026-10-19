// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Compile only the shared engine/host fixture, never fake OpenBSD native headers.
// The compiler has its own bounded direct-child/group owner and private logs.
func stopProducerFixture(t *testing.T) string {
	t.Helper()
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal("base C compiler required for producer behavior checks:", e)
	}
	root := t.TempDir()
	source, e := filepath.Abs("../native/stop-capability-test.c")
	if e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(root, "producer")
	args := append([]string{"-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-Wall", "-Wextra", "-Werror"}, portableCGuardianArgs(t)...)
	args = append(args, source, "-o", binary)
	cmd := exec.Command(cc, args...)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	r := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if r.Error != "" || r.Exit != 0 || !r.Reaped || !r.GroupAbsent {
		t.Fatalf("owned C fixture compile: %+v", r)
	}
	return binary
}

// Keep stdout distinct from FD 2; a wrong output route cannot round-trip.
func stopProducerChild(t *testing.T, binary, mode string) (*stoppedChild, string, string) {
	t.Helper()
	spec, log := stoppedTestLaunch(t, "unused")
	stdout, e := os.OpenFile(filepath.Join(spec.Dir, "stdout"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = stdout.Close() })
	spec.Files[1] = stdout
	spec.Path = binary
	spec.Args = []string{binary, mode}
	c, e := startStoppedChild(spec)
	if c != nil {
		t.Cleanup(func() { _, _ = c.cleanup(stoppedCleanup{}) })
	}
	if e != nil {
		t.Fatal(e)
	}
	return c, log, stdout.Name()
}

func TestStopProducerActualHostSequence(t *testing.T) {
	binary := stopProducerFixture(t)
	for _, tc := range []struct {
		mode                string
		stop, syntax, known bool
		exit                int
	}{
		{"normal", true, true, true, 0}, {"large", true, true, true, 0},
		{"infinity", true, true, true, 0}, {"saved", true, true, false, 0}, {"saved-max", true, true, false, 0}, {"alias", true, true, false, 0},
		{"read-fail", true, true, false, 1}, {"bad-errno", true, false, false, 1}, {"bad-return", true, false, false, 1},
		{"begin-short", true, false, false, 1}, {"read-short", true, false, false, 1},
		{"begin-eintr", true, false, false, 1}, {"read-eintr", true, false, false, 1},
		{"stop-fail", false, false, false, 1}, {"reassert-fail", true, false, false, 1},
		{"invalid-abi", false, false, false, 1}, {"interrupt", true, false, false, 17},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			c, log, stdout := stopProducerChild(t, binary, tc.mode)
			ctx := stoppedTestContext(t)
			e := c.waitStopped(ctx)
			if tc.stop {
				if e != nil || !c.result.Stopped || c.result.StopSignal != int(syscall.SIGSTOP) {
					t.Fatalf("actual host stop: %+v %v", c.result, e)
				}
				if b, e := os.ReadFile(log); e != nil || len(b) != 0 {
					t.Fatalf("output before stop/auth: %q %v", b, e)
				}
				resumedAt := time.Now()
				if e := c.resume(ctx, stoppedTestAuthorize(t, c)); e != nil {
					t.Fatal(e)
				}
				// Interruption's fixed five-second pause is longer than other children.
				until := time.Now().Add(7 * time.Second)
				for {
					state, e := startupState(c.result.PID)
					if e == nil && strings.Contains(state, "Z") {
						break
					}
					if !time.Now().Before(until) {
						t.Fatalf("not terminal: %q %v", state, e)
					}
					time.Sleep(20 * time.Millisecond)
				}
				if tc.mode == "interrupt" && time.Since(resumedAt) < 5*time.Second {
					t.Fatal("fixed pause returned early")
				}
			} else if e == nil || !c.result.Reaped || c.result.Resumed {
				t.Fatalf("early failure accepted: %+v %v", c.result, e)
			}
			r, cleanupError := c.cleanup(stoppedCleanup{Terminal: func(pid int) (bool, error) { state, e := startupState(pid); return strings.Contains(state, "Z"), e }})
			if tc.stop && cleanupError != nil {
				t.Fatalf("cleanup: %+v %v", r, cleanupError)
			}
			stoppedTestAbsent(t, r)
			if b, e := os.ReadFile(stdout); e != nil || len(b) != 0 {
				t.Fatalf("capability output escaped FD 2: %q %v", b, e)
			}
			if r.Exit != tc.exit || r.Signal != 0 {
				t.Fatalf("actual terminal result/callback invariant: %+v", r)
			}
			data, e := os.ReadFile(log)
			if e != nil {
				t.Fatal(e)
			}
			abi := stopLimitABI{64, math.MaxUint64, math.MaxUint64 - 1, math.MaxUint64 - 2}
			if tc.mode == "alias" {
				abi.SavedCur, abi.SavedMax = abi.Infinity, abi.Infinity
			}
			records, e := parseStopRecords(data, r.PID, 456, abi)
			if (e == nil) != tc.syntax {
				t.Fatalf("syntax: %q %+v %v", data, records, e)
			}
			if tc.syntax {
				if (checkStopRead(records, abi) == nil) != tc.known {
					t.Fatalf("known-value admission: %+v", records)
				}
				if tc.mode == "read-fail" && (records.Return != -1 || records.Errno != uint32(syscall.EIO) || records.Soft != nil || records.Hard != nil) {
					t.Fatalf("failed actual callback read substituted: %+v", records)
				}
				if tc.exit == 0 && (records.Return != 0 || records.Errno != 0) {
					t.Fatalf("ambient errno exported as failed read: %+v", records)
				}
				if tc.mode == "normal" && (records.Soft.Value != 0 || records.Hard.Value != 6144 || records.Soft.Class != 'F' || records.Hard.Class != 'F') {
					t.Fatalf("callback values substituted: %+v", records)
				}
				if (tc.mode == "infinity" || tc.mode == "alias") && (records.Hard.Value != math.MaxUint64 || records.Hard.Class != 'I') {
					t.Fatalf("infinity precedence lost: %+v", records)
				}
				if tc.mode == "saved" && records.Soft.Class != 'C' {
					t.Fatalf("saved-current classification lost: %+v", records)
				}
				if tc.mode == "saved-max" && records.Hard.Class != 'M' {
					t.Fatalf("saved-max classification lost: %+v", records)
				}
				if tc.mode == "large" && (records.Soft.Value != math.MaxUint64-3 || records.Hard.Value != math.MaxUint64-3) {
					t.Fatalf("unsigned64 truncated: %+v", records)
				}
			}
			if strings.HasPrefix(tc.mode, "begin-") && strings.Contains(string(data), "NV_STOP_READ") {
				t.Fatal("read after failed begin")
			}
			if tc.mode == "interrupt" && (strings.Count(string(data), "\n") != 1 || !strings.HasPrefix(string(data), "NV_STOP_BEGIN\t")) {
				t.Fatalf("late interruption read fabricated: %q", data)
			}
		})
	}
}

func TestStopProducerActualHostInterruption(t *testing.T) {
	binary := stopProducerFixture(t)
	c, log, stdout := stopProducerChild(t, binary, "interrupt")
	ctx := stoppedTestContext(t)
	if e := c.waitStopped(ctx); e != nil {
		t.Fatal(e)
	}
	if e := c.resume(ctx, stoppedTestAuthorize(t, c)); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for {
		b, e := os.ReadFile(log)
		if e != nil {
			t.Fatal(e)
		}
		if strings.HasSuffix(string(b), "\n") {
			break
		}
		if !time.Now().Before(until) {
			t.Fatal("missing begin")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r, e := c.cleanup(stoppedCleanup{})
	if b, e := os.ReadFile(stdout); e != nil || len(b) != 0 {
		t.Fatalf("output escaped FD 2: %q %v", b, e)
	}
	if e != nil || r.Exit != -1 || r.Signal != int(syscall.SIGKILL) || !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) {
		t.Fatalf("actual interrupted ownership: %+v %v", r, e)
	}
	stoppedTestAbsent(t, r)
	b, e := os.ReadFile(log)
	if e != nil || strings.Count(string(b), "\n") != 1 || strings.Contains(string(b), "NV_STOP_READ") {
		t.Fatalf("interrupted partial evidence: %q %v", b, e)
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Darwin-only actual lifecycle fixture. No compiler/native constructor is run.
func TestBootstrapHostFixture(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--bootstrap-fixture" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	if len(os.Environ()) != 2 || os.Getenv("LC_ALL") != "C" {
		os.Exit(88)
	}
	if mode == "early" {
		os.Exit(17)
	}
	if e := syscall.Kill(os.Getpid(), syscall.SIGSTOP); e != nil {
		os.Exit(89)
	}
	if mode == "hang" {
		for {
			time.Sleep(time.Hour)
		}
	}
	fmt.Fprintln(os.Stdout, "crossed registered barrier")
	if mode == "signal" {
		if bootstrapSelfKill() != nil {
			os.Exit(87)
		}
	}
	n, e := strconv.Atoi(mode)
	if e != nil {
		os.Exit(90)
	}
	os.Exit(n)
}
func bootstrapHostStart(t *testing.T, mode string, guard func(string) error) (*bootstrapOwner, *os.File) {
	registerPortableFixtureSuite(t)
	t.Helper()
	root := t.TempDir()
	var files [3]*os.File
	for i, n := range []string{"input", "output", "error"} {
		f, e := os.OpenFile(filepath.Join(root, n), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		files[i] = f
		t.Cleanup(func() { _ = f.Close() })
	}
	// Files are actual held regular routes; independently attest the output inode.
	st, e := files[1].Stat()
	if e != nil {
		t.Fatal(e)
	}
	checked := func(stage string) error {
		if stage == "cleanup-reservation" || stage == "reap-reservation" {
			return nil
		}
		now, e := os.Lstat(files[1].Name())
		if e != nil || !os.SameFile(st, now) || !now.Mode().IsRegular() || now.Mode().Perm() != 0600 || now.Size() > 64<<10 {
			return errors.New("host fixture output drift")
		}
		if guard != nil {
			return guard(stage)
		}
		return nil
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	factory := func() (bootstrapOps, error) {
		return bootstrapQueueBindings(bootstrapQueueProfile{note: syscall.NOTE_EXIT | syscall.NOTE_EXITSTATUS, receiptFflags: syscall.NOTE_EXIT | syscall.NOTE_EXITSTATUS, receiptFlag: syscall.EV_RECEIPT, receiptFlags: syscall.EV_ERROR | syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT, exitFlags: syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT | syscall.EV_EOF | syscall.EV_ONESHOT})
	}
	c, e := startBootstrapOwner(bootstrapLaunch{Path: exe, Dir: root, Args: []string{exe, "-test.run=^TestBootstrapHostFixture$", "--", "--bootstrap-fixture", mode}, Files: files, Guard: checked}, factory)
	if c != nil {
		t.Cleanup(func() {
			r, ce := c.cleanup()
			if !r.Reaped || !r.Absent {
				t.Errorf("host fixture not independently cleaned: %+v %v", r, ce)
			}
		})
	}
	if e != nil {
		t.Fatal(e)
	}
	return c, files[1]
}
func bootstrapHostAbsent(t *testing.T, r bootstrapReceipt) {
	t.Helper()
	if !r.Reaped || !r.Absent || !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.PID, 0), syscall.ESRCH) {
		t.Fatalf("host PID/group absence: %+v", r)
	}
}
func TestBootstrapHostActualOrderingAndRawStatuses(t *testing.T) {
	for _, mode := range []string{"0", "17", "256", "signal"} {
		t.Run(mode, func(t *testing.T) {
			c, out := bootstrapHostStart(t, mode, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if e := c.prepare(ctx); e != nil {
				t.Fatalf("prepare: %+v %v", c.result, e)
			}
			st, _ := out.Stat()
			if st.Size() != 0 || !c.result.Registered || c.result.Resumed {
				t.Fatal("crossed unregistered barrier")
			}
			if e := c.resume(ctx, func(int) error { return nil }); e != nil {
				t.Fatal(e)
			}
			if e := c.observe(ctx); e != nil {
				t.Fatalf("event: %+v %v", c.result, e)
			}
			if c.result.Reaped || !c.result.Observed {
				t.Fatal("event reaped child")
			}
			r, e := c.cleanup()
			bootstrapHostAbsent(t, r)
			// Darwin zombie-only group SIGKILL may return EPERM; retain it as failure.
			// It is never an OpenBSD cleanup exception or admitted bootstrap result.
			if e != nil && !errors.Is(e, syscall.EPERM) {
				t.Fatalf("cleanup: %+v %v", r, e)
			}
			if uint32(r.Event.Data) != r.TerminalRaw || !r.KillAttempted {
				t.Fatalf("raw disagreement: %+v", r)
			}
			s := syscall.WaitStatus(r.TerminalRaw)
			switch mode {
			case "0", "256":
				if !s.Exited() || s.ExitStatus() != 0 {
					t.Fatal("encoded zero diagnostic")
				}
			case "17":
				if !s.Exited() || s.ExitStatus() != 17 {
					t.Fatal("nonzero diagnostic")
				}
			case "signal":
				if !s.Signaled() || s.Signal() != syscall.SIGKILL {
					t.Fatal("signal diagnostic")
				}
			}
			if e != nil && r.EncodedZero {
				t.Fatal("permission failure promoted")
			}
			kill, reap := -1, -1
			for i, h := range r.History {
				if h.Stage == "kill" {
					kill = i
				}
				if h.Stage == "reap" && h.Result == r.PID {
					reap = i
				}
			}
			if kill < 0 || reap <= kill {
				t.Fatal("terminal reap preceded kill")
			}
			original := r
			r.History[0].Stage = "tampered"
			again, _ := c.cleanup()
			original.History = again.History
			if !reflect.DeepEqual(original, again) {
				t.Fatal("immutable host cleanup")
			}
		})
	}
}
func TestBootstrapHostDeniedLateAndTimeout(t *testing.T) {
	for _, mode := range []string{"denied", "late", "timeout", "early", "drift"} {
		t.Run(mode, func(t *testing.T) {
			fixture := "0"
			if mode == "timeout" {
				fixture = "hang"
			}
			if mode == "early" {
				fixture = "early"
			}
			c, out := bootstrapHostStart(t, fixture, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			e := c.prepare(ctx)
			if mode == "early" {
				if e == nil || !c.result.Reaped || c.result.Registered {
					t.Fatal("early exit admitted")
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				auth := func(int) error { return nil }
				switch mode {
				case "denied":
					auth = func(int) error { return syscall.EACCES }
				case "late":
					auth = func(int) error { c.deadline = time.Now().Add(-time.Second); return nil }
				case "drift":
					auth = func(int) error {
						if e := os.Rename(out.Name(), out.Name()+".old"); e != nil {
							return e
						}
						return os.WriteFile(out.Name(), nil, 0600)
					}
				}
				e = c.resume(ctx, auth)
				if mode == "timeout" && e == nil {
					short, stop := context.WithTimeout(ctx, 30*time.Millisecond)
					e = c.observe(short)
					stop()
				}
				if e == nil {
					t.Fatal("missing failure")
				}
			}
			r, e := c.cleanup()
			if e == nil || r.EncodedZero {
				t.Fatal("failed arm admitted")
			}
			bootstrapHostAbsent(t, r)
			if mode != "timeout" && r.Resumed {
				t.Fatal("failed authorization resumed")
			}
			if mode == "early" && r.KillAttempted {
				t.Fatal("post-reap target mutation")
			}
		})
	}
}

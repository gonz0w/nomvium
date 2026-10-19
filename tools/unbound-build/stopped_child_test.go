// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Re-exec a trusted Go fixture, never a supplied shell command or native daemon.
func TestStoppedChildFixture(t *testing.T) {
	mode := ""
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
		}
	}
	if mode == "" {
		return
	}
	if len(os.Environ()) != 2 || os.Getenv("LC_ALL") != "C" || os.Getenv("PATH") != "/bin:/usr/bin:/sbin:/usr/sbin" {
		os.Exit(88)
	}
	if mode == "early" {
		os.Exit(17)
	}
	if mode == "early-zero" {
		os.Exit(0)
	}
	if mode == "early-signal" {
		if bootstrapSelfKill() != nil {
			os.Exit(87)
		}
	}
	if mode != "hang" {
		if syscall.Kill(os.Getpid(), syscall.SIGSTOP) != nil {
			os.Exit(89)
		}
		fmt.Fprintln(os.Stdout, "resumed")
		switch mode {
		case "zero":
			os.Exit(0)
		case "nonzero":
			os.Exit(23)
		case "signal":
			if bootstrapSelfKill() != nil {
				os.Exit(87)
			}
		}
	}
	time.Sleep(5 * time.Second)
	os.Exit(90)
}

func stoppedTestLaunch(t *testing.T, mode string) (stoppedLaunch, string) {
	registerPortableFixtureSuite(t)
	t.Helper()
	root := t.TempDir()
	log, e := os.OpenFile(filepath.Join(root, "fixture.log"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = log.Close() })
	input, e := os.Open(os.DevNull)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = input.Close() })
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	st, e := log.Stat()
	if e != nil {
		t.Fatal(e)
	}
	guard := func() error {
		now, e := os.Lstat(log.Name())
		if e != nil || !os.SameFile(st, now) || !now.Mode().IsRegular() || now.Mode().Perm() != 0600 || now.Size() > 2<<20 {
			return errors.New("fixture output identity/bound")
		}
		return nil
	}
	return stoppedLaunch{Path: exe, Dir: root, Args: []string{exe, "-test.run=^TestStoppedChildFixture$", "--", mode}, Files: [3]*os.File{input, log, log}, Guard: guard}, log.Name()
}

func stoppedTestChild(t *testing.T, mode string) (*stoppedChild, string) {
	t.Helper()
	spec, log := stoppedTestLaunch(t, mode)
	c, e := startStoppedChild(spec)
	if c != nil {
		t.Cleanup(func() { _, _ = c.cleanup(stoppedCleanup{}) })
	}
	if e != nil {
		t.Fatal(e)
	}
	return c, log
}

func stoppedTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func stoppedTestAuthorize(t *testing.T, c *stoppedChild) func(int) error {
	t.Helper()
	return func(pid int) error {
		if pid != c.result.PID || c.result.Reaped || c.result.Resumed {
			return errors.New("wrong authorization ownership/order")
		}
		state, e := startupState(pid)
		if e != nil || !strings.Contains(state, "T") {
			return errors.New("child no longer stopped")
		}
		return nil
	}
}

func stoppedTestTerminal(t *testing.T, pid int) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for {
		state, e := startupState(pid)
		if e == nil && strings.Contains(state, "Z") {
			return // Observe without reaping; preserve reservation for cleanup.
		}
		if !time.Now().Before(until) {
			t.Fatalf("child did not become reserved zombie: %q %v", state, e)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func stoppedTestAbsent(t *testing.T, r stoppedReceipt) {
	t.Helper()
	if !r.Reaped || !r.GroupAbsent || !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.PID, 0), syscall.ESRCH) {
		t.Fatalf("unproven independent child/group absence: %+v", r)
	}
}

func TestStoppedChildActualStopAuthorizationAndTerminalStatus(t *testing.T) {
	for _, mode := range []string{"zero", "nonzero", "signal"} {
		t.Run(mode, func(t *testing.T) {
			c, log := stoppedTestChild(t, mode)
			ctx := stoppedTestContext(t)
			if e := c.waitStopped(ctx); e != nil || !c.result.Stopped || c.result.StopSignal != int(syscall.SIGSTOP) {
				t.Fatalf("actual SIGSTOP not admitted: %+v %v", c.result, e)
			}
			if data, e := os.ReadFile(log); e != nil || len(data) != 0 {
				t.Fatalf("child crossed barrier before authorization: %q %v", data, e)
			}
			if e := c.resume(ctx, stoppedTestAuthorize(t, c)); e != nil {
				t.Fatal(e)
			}
			stoppedTestTerminal(t, c.result.PID)
			cleared := false
			r, e := c.cleanup(stoppedCleanup{BeforeReap: func(pid int) error {
				if pid != c.result.PID || c.result.Reaped {
					t.Fatal("cleanup callback lost reserved identity")
				}
				cleared = true
				return nil
			}, Terminal: func(pid int) (bool, error) { state, e := startupState(pid); return strings.Contains(state, "Z"), e }})
			if e != nil || !cleared || !r.Resumed || r.OwnershipLost || r.StopStatus != uint32(syscall.SIGSTOP)<<8|0x7f {
				t.Fatalf("cleanup: %+v %v", r, e)
			}
			stoppedTestAbsent(t, r)
			wantExit, wantSignal := 0, 0
			if mode == "nonzero" {
				wantExit = 23
			}
			if mode == "signal" {
				wantExit, wantSignal = -1, int(syscall.SIGKILL)
			}
			if r.Exit != wantExit || r.Signal != wantSignal {
				t.Fatalf("actual terminal status lost: %+v", r)
			}
			if data, e := os.ReadFile(log); e != nil || string(data) != "resumed\n" {
				t.Fatalf("resume not independently observed: %q %v", data, e)
			}
			again, e := c.cleanup(stoppedCleanup{BeforeReap: func(int) error { t.Fatal("callback after reap"); return nil }})
			if e != nil || !reflect.DeepEqual(again, r) {
				t.Fatalf("cleanup was not idempotent: %+v %v", again, e)
			}
			if e := c.resume(ctx, func(int) error { t.Fatal("post-reap authorization"); return nil }); e == nil {
				t.Fatal("post-reap resume accepted")
			}
			if e := c.waitStopped(ctx); e == nil {
				t.Fatal("post-reap wait accepted")
			}
			again, e = c.cleanup(stoppedCleanup{})
			if e != nil || !reflect.DeepEqual(again, r) {
				t.Fatal("final receipt changed after rejected late operations")
			}
		})
	}
}

func TestStoppedChildDeniedLateAndReorderedResume(t *testing.T) {
	denied := errors.New("attachment authorization denied")
	for _, mode := range []string{"denied", "cancelled", "late", "nil", "before-stop", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			c, _ := stoppedTestChild(t, "block")
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if mode != "before-stop" {
				if e := c.waitStopped(ctx); e != nil {
					t.Fatal(e)
				}
			}
			auth := stoppedTestAuthorize(t, c)
			switch mode {
			case "denied":
				auth = func(int) error { return denied }
			case "cancelled":
				auth = func(int) error { cancel(); return nil }
			case "late":
				auth = func(int) error { c.deadline = time.Now().Add(-time.Second); return nil }
			case "nil":
				auth = nil
			case "duplicate":
				if e := c.resume(ctx, auth); e != nil {
					t.Fatal(e)
				}
				auth = func(int) error { t.Fatal("duplicate authorization callback"); return nil }
			}
			e := c.resume(ctx, auth)
			if e == nil || c.result.Resumed != (mode == "duplicate") {
				t.Fatalf("unauthorized resume: %+v %v", c.result, e)
			}
			if mode == "denied" && !errors.Is(e, denied) {
				t.Fatal("original failure hidden", e)
			}
			r, ce := c.cleanup(stoppedCleanup{})
			if ce == nil || r.Signal != int(syscall.SIGKILL) || !r.GroupKillSent {
				t.Fatalf("failed original or cleanup signal lost: %+v %v", r, ce)
			}
			stoppedTestAbsent(t, r)
		})
	}
}

func TestStoppedChildEarlyExitIsNotStopAndNeverMutatesReapedPID(t *testing.T) {
	for _, mode := range []string{"early", "early-zero", "early-signal"} {
		t.Run(mode, func(t *testing.T) {
			c, _ := stoppedTestChild(t, mode)
			if e := c.waitStopped(stoppedTestContext(t)); e == nil || !c.result.Reaped || c.result.Stopped {
				t.Fatalf("early exit admitted: %+v %v", c.result, e)
			}
			r, e := c.cleanup(stoppedCleanup{BeforeReap: func(int) error { t.Fatal("cleanup mutation after early reap"); return nil }})
			wantSignal := 0
			if mode == "early-signal" {
				wantSignal = int(syscall.SIGKILL)
			}
			if e == nil || r.GroupKillSent || r.Resumed || r.Signal != wantSignal {
				t.Fatalf("early exit repaired or signalled: %+v %v", r, e)
			}
			stoppedTestAbsent(t, r)
			if e := c.resume(stoppedTestContext(t), func(int) error { t.Fatal("authorization after reap"); return nil }); e == nil {
				t.Fatal("resume after reap accepted")
			}
		})
	}
}

func TestStoppedChildCancellationTimeoutAndGuardRetainFailure(t *testing.T) {
	for _, mode := range []string{"cancel", "timeout", "guard"} {
		t.Run(mode, func(t *testing.T) {
			c, _ := stoppedTestChild(t, "hang")
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			want := errors.New("owned namespace drift")
			if mode == "cancel" {
				cancel()
			}
			if mode == "guard" {
				c.guard = func() error { return want }
			}
			if e := c.waitStopped(ctx); e == nil || mode == "guard" && !errors.Is(e, want) {
				t.Fatal("startup failure not retained", e)
			}
			r, e := c.cleanup(stoppedCleanup{})
			if e == nil || !r.GroupKillSent || r.Signal != int(syscall.SIGKILL) {
				t.Fatalf("cancelled child not cleaned: %+v %v", r, e)
			}
			stoppedTestAbsent(t, r)
		})
	}
}

func TestStoppedChildExclusiveWaitLossForbidsMutation(t *testing.T) {
	c, _ := stoppedTestChild(t, "early-zero")
	var status syscall.WaitStatus
	if pid, e := syscall.Wait4(c.result.PID, &status, 0, nil); e != nil || pid != c.result.PID {
		t.Fatalf("external waiter fixture: %d %v", pid, e)
	}
	if e := c.waitStopped(stoppedTestContext(t)); !errors.Is(e, syscall.ECHILD) {
		t.Fatal("external wait ownership loss hidden", e)
	}
	r, e := c.cleanup(stoppedCleanup{BeforeReap: func(int) error { t.Fatal("callback after ownership loss"); return nil }})
	if e == nil || !r.OwnershipLost || r.Reaped || r.GroupKillSent || r.GroupAbsent {
		t.Fatalf("unknown reap falsely qualified: %+v %v", r, e)
	}
}

func TestStoppedChildConcurrentAndReentrantCallsReject(t *testing.T) {
	c, _ := stoppedTestChild(t, "block")
	ctx := stoppedTestContext(t)
	if e := c.waitStopped(ctx); e != nil {
		t.Fatal(e)
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- c.resume(ctx, func(int) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	if e := c.waitStopped(ctx); !errors.Is(e, errStoppedBusy) {
		t.Error("concurrent wait accepted", e)
	}
	if e := c.resume(ctx, func(int) error { t.Error("concurrent callback"); return nil }); !errors.Is(e, errStoppedBusy) {
		t.Error("concurrent resume accepted", e)
	}
	if _, e := c.cleanup(stoppedCleanup{}); !errors.Is(e, errStoppedBusy) {
		t.Error("concurrent cleanup accepted", e)
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	var callbackError error
	r, e := c.cleanup(stoppedCleanup{BeforeReap: func(int) error {
		_, callbackError = c.cleanup(stoppedCleanup{})
		return nil
	}})
	if e != nil || !errors.Is(callbackError, errStoppedBusy) {
		t.Fatalf("reentrant operation not rejected: %+v %v %v", r, e, callbackError)
	}
	stoppedTestAbsent(t, r)
}

func TestStoppedChildCleanupFailureRemainsSticky(t *testing.T) {
	c, _ := stoppedTestChild(t, "block")
	if e := c.waitStopped(stoppedTestContext(t)); e != nil {
		t.Fatal(e)
	}
	original := errors.New("owned trace clear unproven")
	r, e := c.cleanup(stoppedCleanup{BeforeReap: func(int) error { return original }})
	if !errors.Is(e, original) || !strings.Contains(r.Error, original.Error()) {
		t.Fatalf("cleanup error erased: %+v %v", r, e)
	}
	stoppedTestAbsent(t, r)
	again, e := c.cleanup(stoppedCleanup{BeforeReap: func(int) error { t.Fatal("repeated mutation"); return nil }})
	if !errors.Is(e, original) || !reflect.DeepEqual(r, again) {
		t.Fatal("failed cleanup was repaired")
	}
}

func TestStoppedChildLaunchRejectsMissingAuthorityAndRetainsLateGuard(t *testing.T) {
	for _, mode := range []string{"path", "args", "files", "guard"} {
		spec, _ := stoppedTestLaunch(t, "block")
		switch mode {
		case "path":
			spec.Path = "relative"
		case "args":
			spec.Args[0] = "/different"
		case "files":
			spec.Files[2] = nil
		case "guard":
			spec.Guard = nil
		}
		if c, e := startStoppedChild(spec); c != nil || e == nil {
			t.Fatalf("invalid launch %s: %v %v", mode, c, e)
		}
	}
	spec, _ := stoppedTestLaunch(t, "block")
	calls := 0
	original := errors.New("late executable drift")
	spec.Guard = func() error {
		calls++
		if calls > 1 {
			return original
		}
		return nil
	}
	c, e := startStoppedChild(spec)
	if c == nil || !errors.Is(e, original) {
		t.Fatal("started child ownership/error lost", c, e)
	}
	t.Cleanup(func() { _, _ = c.cleanup(stoppedCleanup{}) })
	r, e := c.cleanup(stoppedCleanup{})
	if !errors.Is(e, original) {
		t.Fatal("late guard hidden", e)
	}
	stoppedTestAbsent(t, r)
}

func TestStoppedChildHeldDescriptorDriftAndDuplicateWaitReject(t *testing.T) {
	for _, mode := range []string{"drift", "duplicate-wait", "external-resume"} {
		t.Run(mode, func(t *testing.T) {
			c, log := stoppedTestChild(t, "block")
			ctx := stoppedTestContext(t)
			if e := c.waitStopped(ctx); e != nil {
				t.Fatal(e)
			}
			var original error
			switch mode {
			case "drift":
				if e := os.Rename(log, log+".original"); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(log, nil, 0600); e != nil {
					t.Fatal(e)
				}
				original = c.resume(ctx, func(int) error { t.Fatal("authorization after inode drift"); return nil })
			case "duplicate-wait":
				original = c.waitStopped(ctx)
			case "external-resume":
				if e := syscall.Kill(c.result.PID, syscall.SIGCONT); e != nil {
					t.Fatal(e)
				}
				until := time.Now().Add(time.Second)
				for {
					b, e := os.ReadFile(log)
					if e != nil {
						t.Fatal(e)
					}
					if string(b) == "resumed\n" {
						break
					}
					if !time.Now().Before(until) {
						t.Fatal("external resume not observed")
					}
					time.Sleep(20 * time.Millisecond)
				}
				original = c.resume(ctx, stoppedTestAuthorize(t, c))
			}
			if original == nil || c.result.Resumed {
				t.Fatalf("invalid admission %s: %+v %v", mode, c.result, original)
			}
			r, e := c.cleanup(stoppedCleanup{})
			if e == nil || r.Signal != int(syscall.SIGKILL) {
				t.Fatalf("invalid admission repaired: %+v %v", r, e)
			}
			stoppedTestAbsent(t, r)
		})
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Actual Darwin processes exercise shared sequencing. Native descriptor/profile
// checks in bootstrap_child_openbsd.go are not executed by this test adapter.
func TestBootstrapQualificationChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--qualification-fixture" {
		return
	}
	m := bootstrapMode(os.Args[len(os.Args)-1])
	if len(os.Environ()) != 2 || os.Getenv("LC_ALL") != "C" {
		os.Exit(91)
	}
	pid := os.Getpid()
	e := runBootstrapSelfChild(m, bootstrapChildActions{stop: func() error { return syscall.Kill(pid, syscall.SIGSTOP) }, exit: func(n int) { fmt.Fprintln(os.Stdout, "authorized fixed child"); os.Exit(n) }, signal: bootstrapSelfKill, pending: func() {
		for {
			time.Sleep(time.Hour)
		}
	}})
	if e != nil {
		os.Exit(92)
	}
}
func bootstrapQualificationHost(t *testing.T) *bootstrapQualification {
	registerPortableFixtureSuite(t)
	t.Helper()
	q, files := bootstrapRouteFixture(t)
	_ = q.executable.file.Close()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	exe, e = filepath.EvalSymlinks(exe)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(exe)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	d, e := bootstrapDigest(f, 64<<20, installedNoDeadline)
	if e != nil {
		t.Fatal(e)
	}
	v, e := openBootstrapQualification(exe, q.rootPath, d, files, q.preparation, q.proof, q.authorize, q.reservation)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = v.close() })
	return v
}
func bootstrapQualificationHostQueue() (bootstrapOps, error) {
	return bootstrapQueueBindings(bootstrapQueueProfile{note: syscall.NOTE_EXIT | syscall.NOTE_EXITSTATUS, receiptFflags: syscall.NOTE_EXIT | syscall.NOTE_EXITSTATUS, receiptFlag: syscall.EV_RECEIPT, receiptFlags: syscall.EV_ERROR | syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT, exitFlags: syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT | syscall.EV_EOF | syscall.EV_ONESHOT})
}
func bootstrapQualificationHostArgs(exe string, m bootstrapMode) []string {
	return []string{exe, "-test.run=^TestBootstrapQualificationChild$", "--", "--qualification-fixture", string(m)}
}
func TestBootstrapQualificationHostLifecycle(t *testing.T) {
	for _, m := range []bootstrapMode{"zero", "seventeen", "alias256", "negative", "large", "signal"} {
		t.Run(string(m), func(t *testing.T) {
			q := bootstrapQualificationHost(t)
			authorized := false
			q.authorize = func(pid int, mode bootstrapMode) error {
				if mode != m || pid <= 1 || pid == os.Getpid() {
					t.Fatal("wrong authorization")
				}
				out, e := os.ReadFile(q.files[1].path)
				if e != nil || len(out) != 0 {
					t.Fatal("child crossed stop before authorization")
				}
				if e := q.close(); e == nil {
					t.Fatal("reentrant close accepted")
				}
				if _, e := q.run(context.Background(), m, bootstrapQualificationHostQueue, bootstrapQualificationHostArgs); e == nil {
					t.Fatal("reentrant run accepted")
				}
				authorized = true
				return nil
			}
			r, e := q.run(context.Background(), m, bootstrapQualificationHostQueue, bootstrapQualificationHostArgs)
			if !authorized || !r.Stopped || !r.Registered || !r.Resumed || !r.Observed || !r.Reaped || !r.Absent || r.OwnershipLost {
				t.Fatalf("incomplete actual lifecycle %+v %v", r, e)
			}
			if uint32(r.Event.Data) != r.TerminalRaw {
				t.Fatal("raw status disagreement")
			}
			if !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.PID, 0), syscall.ESRCH) {
				t.Fatal("independent absence failed")
			}
			if e != nil {
				// Darwin zombie-only group permission failure is failed evidence, never an
				// accepted native exception or a caller success after cleanup failure.
				found := false
				for _, h := range r.History {
					if h.Stage == "kill" && h.Errno == int(syscall.EPERM) {
						found = true
					}
				}
				if !found || r.EncodedZero {
					t.Fatalf("unexpected failed result %v %+v", e, r)
				}
			}
			if (m == "alias256") && syscall.WaitStatus(r.TerminalRaw).ExitStatus() != 0 {
				t.Fatal("ordinary decoder alias missing")
			}
			if m == "seventeen" && syscall.WaitStatus(r.TerminalRaw).ExitStatus() != 17 {
				t.Fatal("nonzero lost")
			}
			if m == "signal" && !syscall.WaitStatus(r.TerminalRaw).Signaled() {
				t.Fatalf("signal lost: raw=%d receipt=%+v error=%v", r.TerminalRaw, r, e)
			}
		})
	}
}

func TestBootstrapInventoryHostDenialStopsLaterJobs(t *testing.T) {
	q := bootstrapQualificationHost(t)
	authorizations := 0
	q.authorize = func(int, bootstrapMode) error {
		authorizations++
		return syscall.EACCES
	}
	r, e := q.inventory(context.Background(), bootstrapQualificationHostQueue, bootstrapQualificationHostArgs)
	if !errors.Is(e, syscall.EACCES) || r.Attempts != 1 || authorizations != 1 || r.Error == "" {
		t.Fatalf("denied job advanced inventory: %+v %v", r, e)
	}
	first := r.Items[0]
	if !first.Attempted || first.Error == "" || !first.Receipt.Stopped || !first.Receipt.Registered || first.Receipt.Resumed || !first.Receipt.Reaped || !first.Receipt.Absent || first.Receipt.OwnershipLost {
		t.Fatalf("denied job lost cleanup facts: %+v", first)
	}
	for _, later := range r.Items[1:] {
		if later.Attempted || later.Receipt.PID != 0 {
			t.Fatal("later job attempted", later.Mode)
		}
	}
	if !errors.Is(syscall.Kill(first.Receipt.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-first.Receipt.PID, 0), syscall.ESRCH) {
		t.Fatal("denied inventory child/group still present")
	}
}
func TestBootstrapQualificationHostGuards(t *testing.T) {
	for _, mode := range []string{"proof-launch", "proof-register", "deny-authorize", "replace-after-stop", "expire-after-stop", "cancelled", "pending", "invalid-selector"} {
		t.Run(mode, func(t *testing.T) {
			q := bootstrapQualificationHost(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := bootstrapMode("zero")
			authorized := false
			q.authorize = func(int, bootstrapMode) error {
				authorized = true
				if mode == "deny-authorize" {
					return syscall.EACCES
				}
				return nil
			}
			q.proof = func(stage string) error {
				if mode == "proof-launch" && stage == "launch" {
					return syscall.EACCES
				}
				if mode == "proof-register" && stage == "register-before" {
					return syscall.EACCES
				}
				if mode == "replace-after-stop" && stage == "identity-before" {
					_ = os.Rename(q.files[1].path, q.files[1].path+".old")
					return os.WriteFile(q.files[1].path, nil, 0600)
				}
				if mode == "expire-after-stop" && stage == "identity-before" {
					q.preparation.mu.Lock()
					q.preparation.end = time.Now().Add(-time.Second)
					q.preparation.mu.Unlock()
				}
				if mode == "pending" && stage == "event-before" {
					return errors.New("fixed pending-arm interruption")
				}
				return nil
			}
			if mode == "pending" {
				m = "pending"
			}
			if mode == "invalid-selector" {
				m = "/bin/sh"
			}
			if mode == "cancelled" {
				cancel()
			}
			r, e := q.run(ctx, m, bootstrapQualificationHostQueue, bootstrapQualificationHostArgs)
			if e == nil {
				t.Fatal("failed arm accepted")
			}
			if r.PID == 0 {
				if authorized || r.Resumed {
					t.Fatal("prebirth failure admitted")
				}
				return
			}
			if !r.Reaped || !r.Absent || !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.PID, 0), syscall.ESRCH) {
				t.Fatalf("failed fixture leaked %+v %v", r, e)
			}
			if mode != "pending" && r.Resumed {
				t.Fatal("denied/late/drift arm resumed")
			}
			if mode == "proof-register" || mode == "replace-after-stop" || mode == "expire-after-stop" {
				if authorized {
					t.Fatal("failed prerequisite authorized")
				}
			}
		})
	}
}

// Compiled Darwin queue expectations and independently fixed host exit encodings.
// These values do not authenticate OpenBSD installed inputs or native behavior.
func bootstrapGoHostFacts() bootstrapGoQualificationFacts {
	f := bootstrapGoTestFacts()
	f.Filter = syscall.EVFILT_PROC
	f.ReceiptFlags = syscall.EV_ERROR | syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT
	f.ReceiptFflags = syscall.NOTE_EXIT | syscall.NOTE_EXITSTATUS
	f.ExitFlags = syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT | syscall.EV_EOF | syscall.EV_ONESHOT
	f.ExitFflags = syscall.NOTE_EXIT | syscall.NOTE_EXITSTATUS
	return f
}
func TestBootstrapGoQualificationHostPending(t *testing.T) {
	q := bootstrapQualificationHost(t)
	q.mu.Lock()
	r, comparison, e := q.runQualifiedLocked(context.Background(), "pending", bootstrapGoHostFacts(), bootstrapQualificationHostQueue, bootstrapQualificationHostArgs)
	q.mu.Unlock()
	if e != nil || !comparison.Matched || !comparison.Pending || comparison.Cause != bootstrapExecutionDeadline || comparison.Elapsed < 30*time.Second || comparison.Elapsed > 37*time.Second || r.Error == "" || r.Observed || r.EncodedZero || !r.Execution.CleanRejection {
		t.Fatalf("actual pending was not a clean rejection: %+v %+v %v", r, comparison, e)
	}
	if !r.Reaped || !r.Absent || !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.PID, 0), syscall.ESRCH) {
		t.Fatal("actual pending child/group survived")
	}
	if bootstrapQualificationStatus("pending", r) == nil {
		t.Fatal("expected failure became ordinary success")
	}
	t.Logf("actual Darwin pending: elapsed=%s polls=%d original_error=%q; OpenBSD remains unqualified", comparison.Elapsed, comparison.Polls, r.Error)
}
func TestBootstrapGoQualificationHostInventory(t *testing.T) {
	q := bootstrapQualificationHost(t)
	facts := bootstrapGoHostFacts()
	proof := q.proof
	q.proof = func(stage string) error {
		if stage == "preflight" {
			// The inventory freezes value-only facts before any callback can mutate ours.
			facts.Raw[0].Known = false
			if _, e := q.qualifyInventory(context.Background(), bootstrapGoHostFacts(), bootstrapQualificationHostQueue, bootstrapQualificationHostArgs); e == nil {
				t.Fatal("interleaved host qualifier")
			}
		}
		return proof(stage)
	}
	out, e := q.qualifyInventory(context.Background(), facts, bootstrapQualificationHostQueue, bootstrapQualificationHostArgs)
	for i, item := range out.Items {
		if i >= out.Attempts {
			if item.Attempted || item.Receipt.PID != 0 {
				t.Fatal("attempt after failure")
			}
			continue
		}
		r := item.Receipt
		if !r.Reaped || !r.Absent || !errors.Is(syscall.Kill(r.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.PID, 0), syscall.ESRCH) {
			t.Fatal("host inventory child/group survived", item.Mode)
		}
	}
	if e != nil {
		// Darwin can deny SIGKILL to the already-exited group. It remains FAILED,
		// with no comparison/sequence promotion and no accepted native exception.
		last := out.Items[out.Attempts-1]
		denied := false
		for _, row := range last.Receipt.History {
			if row.Stage == "kill" && row.Errno == int(syscall.EPERM) {
				denied = true
			}
		}
		if !denied || out.Complete || last.Comparison.Matched || last.Error == "" {
			t.Fatalf("unexpected host failure: %+v %v", out, e)
		}
		t.Logf("actual Darwin inventory failed at %s: %v; later jobs unattempted, no native acceptance", last.Mode, e)
	} else if !out.Complete || out.Attempts != 7 || !out.Items[6].Comparison.Matched || out.Items[6].Receipt.Error == "" || out.Items[6].Error == "" {
		t.Fatal("complete comparison erased failed pending", out.Attempts, e)
	}
}

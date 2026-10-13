// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

type bootstrapModel struct {
	t                         *testing.T
	c                         *bootstrapOwner
	now                       time.Time
	calls                     []string
	stopPID, reapPID          int
	stopRaw, reapRaw          uint32
	stopErr, reapErr, killErr error
	regN, eventN              int
	regErr, eventErr          error
	event                     bootstrapEvent
	group, session            int
	identityErr               error
	observed, killed, reaped  bool
	absenceErr                error
	deny                      string
}

func bootstrapTestModel(t *testing.T) *bootstrapModel {
	m := &bootstrapModel{t: t, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), stopPID: 123, reapPID: 123, stopRaw: uint32(syscall.SIGSTOP)<<8 | 0x7f, regN: 1, eventN: 1, group: 123, session: 123, event: bootstrapEvent{Ident: 123, TokenMatches: true}, absenceErr: syscall.ESRCH}
	ops := bootstrapOps{
		identity: func(pid int) (int, int, error) {
			if pid != 123 {
				t.Fatal("retargeted identity")
			}
			m.calls = append(m.calls, "identity")
			return m.group, m.session, m.identityErr
		},
		wait: func(pid, options int) (int, uint32, error) {
			if pid != 123 {
				t.Fatal("retargeted wait")
			}
			if options == syscall.WNOHANG|syscall.WUNTRACED {
				m.calls = append(m.calls, "stop")
				return m.stopPID, m.stopRaw, m.stopErr
			}
			if options != syscall.WNOHANG || !m.killed {
				t.Fatal("terminal wait before group kill")
			}
			m.calls = append(m.calls, "reap")
			m.reaped = m.reapErr == nil && m.reapPID == 123
			return m.reapPID, m.reapRaw, m.reapErr
		},
		register: func(pid int) (int, [2]bootstrapEvent, error) {
			if pid != 123 || !m.c.result.Stopped || m.c.result.Resumed {
				t.Fatal("registration outside stopped barrier")
			}
			m.calls = append(m.calls, "register")
			return m.regN, [2]bootstrapEvent{{Ident: 123, TokenMatches: true}}, m.regErr
		},
		observe: func() (int, [2]bootstrapEvent, error) {
			if !m.c.result.Resumed || m.reaped {
				t.Fatal("event ordering")
			}
			m.calls = append(m.calls, "event")
			m.observed = m.eventN == 1 && m.eventErr == nil
			return m.eventN, [2]bootstrapEvent{m.event, {Ident: 456, Data: 17}}, m.eventErr
		},
		signal: func(pid int, sig syscall.Signal) error {
			switch sig {
			case syscall.SIGCONT:
				if pid != 123 || !m.c.result.Registered || m.reaped {
					t.Fatal("unregistered/retargeted resume")
				}
				m.calls = append(m.calls, "resume")
				return nil
			case syscall.SIGKILL:
				if pid != -123 || m.reaped {
					t.Fatal("post-reap/retargeted kill")
				}
				m.calls = append(m.calls, "kill")
				m.killed = true
				return m.killErr
			case 0:
				if pid != 123 && pid != -123 {
					t.Fatal("retargeted probe")
				}
				m.calls = append(m.calls, "absence")
				return m.absenceErr
			default:
				t.Fatal("unexpected signal")
			}
			return nil
		},
		close: func() error { m.calls = append(m.calls, "close"); return nil }, now: func() time.Time { return m.now }, pause: func(d time.Duration) { m.now = m.now.Add(d) },
	}
	m.c = &bootstrapOwner{ops: ops, guard: func(stage string) error {
		if stage == m.deny {
			return syscall.EACCES
		}
		return nil
	}, pid: 123, last: m.now, deadline: m.now.Add(30 * time.Second), result: bootstrapReceipt{PID: 123}}
	return m
}
func bootstrapModelRun(m *bootstrapModel) error {
	if e := m.c.prepare(context.Background()); e != nil {
		return e
	}
	if e := m.c.resume(context.Background(), func(pid int) error {
		if pid != 123 {
			m.t.Fatal("wrong authorize PID")
		}
		return nil
	}); e != nil {
		return e
	}
	return m.c.observe(context.Background())
}
func TestBootstrapModelOrderingAndSealedCleanup(t *testing.T) {
	m := bootstrapTestModel(t)
	if e := bootstrapModelRun(m); e != nil {
		t.Fatal(e)
	}
	if m.reaped || m.killed {
		t.Fatal("event consumed reservation")
	}
	r, e := m.c.cleanup()
	if e != nil || !r.EncodedZero || !r.Reaped || !r.Absent {
		t.Fatalf("%+v %v", r, e)
	}
	want := []string{"stop", "identity", "register", "identity", "resume", "event", "kill", "reap", "absence", "absence", "close"}
	if !reflect.DeepEqual(m.calls, want) {
		t.Fatalf("%v", m.calls)
	}
	original := append([]bootstrapStep(nil), r.History...)
	r.History[0].Stage = "tampered"
	r.PID = 456
	calls := len(m.calls)
	again, e := m.c.cleanup()
	if e != nil || again.PID != 123 || !reflect.DeepEqual(again.History, original) || len(m.calls) != calls {
		t.Fatal("mutable/reexecuted cleanup")
	}
	if m.c.resume(context.Background(), func(int) error { return nil }) == nil || m.c.prepare(context.Background()) == nil || m.c.observe(context.Background()) == nil {
		t.Fatal("operation after final cleanup")
	}
	final, _ := m.c.cleanup()
	if !reflect.DeepEqual(again, final) {
		t.Fatal("post-finish rejection changed evidence")
	}
}
func TestBootstrapModelFailures(t *testing.T) {
	cases := []struct {
		name        string
		change      func(*bootstrapModel)
		lost, early bool
	}{
		{"early-zero", func(m *bootstrapModel) { m.stopRaw = 0 }, false, true},
		{"early-nonzero", func(m *bootstrapModel) { m.stopRaw = 17 << 8 }, false, true},
		{"wrong-stop", func(m *bootstrapModel) { m.stopRaw = uint32(syscall.SIGTSTP)<<8 | 0x7f }, false, false},
		{"wide-stop", func(m *bootstrapModel) { m.stopRaw |= 1 << 24 }, false, false},
		{"foreign-stop", func(m *bootstrapModel) { m.stopPID = 456 }, true, false},
		{"stop-echild", func(m *bootstrapModel) { m.stopErr = syscall.ECHILD }, true, false},
		{"stop-error", func(m *bootstrapModel) { m.stopErr = syscall.EIO }, false, false},
		{"wrong-group", func(m *bootstrapModel) { m.group = 456 }, true, false},
		{"wrong-session", func(m *bootstrapModel) { m.session = 456 }, true, false},
		{"identity-error", func(m *bootstrapModel) { m.identityErr = syscall.ESRCH }, true, false},
		{"registration-missing", func(m *bootstrapModel) { m.regN = 0 }, false, false},
		{"registration-extra", func(m *bootstrapModel) { m.regN = 2 }, false, false},
		{"registration-error", func(m *bootstrapModel) { m.regErr = syscall.EACCES }, false, false},
		{"foreign-event", func(m *bootstrapModel) { m.event.Ident = 456 }, false, false},
		{"wrong-token", func(m *bootstrapModel) { m.event.TokenMatches = false }, false, false},
		{"event-overflow", func(m *bootstrapModel) { m.event.Data = math.MaxUint32 + 1 }, false, false},
		{"event-underflow", func(m *bootstrapModel) { m.event.Data = math.MinInt32 - 1 }, false, false},
		{"event-stop", func(m *bootstrapModel) { m.event.Data = int64(m.stopRaw) }, false, false},
		{"event-extra", func(m *bootstrapModel) { m.eventN = 2 }, false, false},
		{"event-error", func(m *bootstrapModel) { m.eventErr = syscall.EIO }, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bootstrapTestModel(t)
			tc.change(m)
			if e := bootstrapModelRun(m); e == nil {
				t.Fatal("accepted failure")
			}
			r, e := m.c.cleanup()
			if e == nil || r.EncodedZero || r.OwnershipLost != tc.lost || tc.early && !r.Reaped {
				t.Fatalf("%+v %v", r, e)
			}
			if (tc.lost || tc.early) && m.killed {
				t.Fatal("mutation after lost/reaped ownership")
			}
			if tc.early {
				for _, s := range m.calls {
					if s == "register" || s == "identity" || s == "resume" || s == "event" || s == "kill" {
						t.Fatal("callback after early reap")
					}
				}
			}
			if tc.name == "event-extra" {
				found := false
				for _, h := range r.History {
					if h.Stage == "event" && h.Result == 2 && h.Other.Ident == 456 {
						found = true
					}
				}
				if !found {
					t.Fatal("extra event diagnostic lost")
				}
			}
		})
	}
}
func TestBootstrapModelCleanupFailuresAndRawStatus(t *testing.T) {
	for _, name := range []string{"kill-eperm", "reap-echild", "foreign-reap", "nonterminal-reap", "raw-mismatch", "absence-leak", "close-error", "encoded-nonzero", "encoded-signal", "encoded-signed"} {
		t.Run(name, func(t *testing.T) {
			m := bootstrapTestModel(t)
			switch name {
			case "kill-eperm":
				m.killErr = syscall.EPERM
			case "reap-echild":
				m.reapErr = syscall.ECHILD
			case "foreign-reap":
				m.reapPID = 456
			case "nonterminal-reap":
				m.reapRaw = m.stopRaw
			case "raw-mismatch":
				m.reapRaw = 17 << 8
			case "absence-leak":
				m.absenceErr = nil
			case "close-error":
				m.c.ops.close = func() error { return syscall.EIO }
			case "encoded-nonzero":
				m.event.Data = 256 << 8
				m.reapRaw = 256 << 8
			case "encoded-signal":
				m.event.Data = int64(syscall.SIGKILL)
				m.reapRaw = uint32(syscall.SIGKILL)
			case "encoded-signed":
				m.event.Data = math.MinInt32
				m.reapRaw = 1 << 31
			}
			if e := bootstrapModelRun(m); e != nil {
				t.Fatal(e)
			}
			r, e := m.c.cleanup()
			diagnostic := strings.HasPrefix(name, "encoded-")
			if diagnostic && e != nil || !diagnostic && e == nil || r.EncodedZero {
				t.Fatalf("%+v %v", r, e)
			}
			if name == "kill-eperm" {
				if r.KillSent || !r.KillAttempted || !r.Reaped || !r.Absent {
					t.Fatal("failed signal lost/promoted")
				}
			}
			if name == "nonterminal-reap" && (r.Reaped || !r.OwnershipLost) {
				t.Fatal("stop promoted to reap")
			}
			for i, h := range r.History {
				if h.Stage == "reap" {
					for _, later := range r.History[i+1:] {
						if later.Stage == "kill" {
							t.Fatal("post-reap kill")
						}
					}
				}
			}
		})
	}
}
func TestBootstrapModelGuardBoundaries(t *testing.T) {
	for _, point := range []string{"stop-before", "stop-after", "identity-before", "identity-after", "register-before", "register-after", "authorize-before", "resume-before", "resume-identity-after", "resume-after", "event-before", "event-after", "cleanup-reservation", "reap-reservation"} {
		t.Run(point, func(t *testing.T) {
			m := bootstrapTestModel(t)
			m.deny = point
			runErr := bootstrapModelRun(m)
			r, e := m.c.cleanup()
			if e == nil || r.EncodedZero {
				t.Fatalf("%+v %v", r, e)
			}
			if point != "cleanup-reservation" && point != "reap-reservation" && runErr == nil {
				t.Fatal("missing guard")
			}
			if point == "cleanup-reservation" && m.killed {
				t.Fatal("denied cleanup mutated target")
			}
			if point == "reap-reservation" && r.Reaped {
				t.Fatal("denied wait consumed reservation")
			}
		})
	}
}
func TestBootstrapModelBoundsCancellationAndReentrancy(t *testing.T) {
	for _, name := range []string{"poll-cap", "eintr-cap", "cancelled", "clock-rollback", "late-authorize", "late-identity", "reentrant", "nil-authorize", "duplicate-resume", "reordered-event"} {
		t.Run(name, func(t *testing.T) {
			m := bootstrapTestModel(t)
			ctx := context.Background()
			switch name {
			case "poll-cap":
				m.eventN = 0
				m.c.ops.pause = func(time.Duration) {}
			case "eintr-cap":
				m.eventErr = syscall.EINTR
				m.c.ops.pause = func(time.Duration) {}
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "clock-rollback":
				m.now = m.now.Add(-time.Second)
			case "reentrant":
				m.c.guard = func(string) error {
					if _, e := m.c.cleanup(); !errors.Is(e, errBootstrapBusy) {
						t.Fatal("reentrant owner")
					}
					return nil
				}
			}
			e := m.c.prepare(ctx)
			if e == nil {
				auth := func(int) error { return nil }
				switch name {
				case "late-authorize":
					auth = func(int) error { m.now = m.now.Add(31 * time.Second); return nil }
				case "nil-authorize":
					auth = nil
				case "late-identity":
					m.c.ops.identity = func(int) (int, int, error) { m.now = m.now.Add(31 * time.Second); return 123, 123, nil }
				case "reordered-event":
					e = m.c.observe(ctx)
				}
				if e == nil {
					e = m.c.resume(ctx, auth)
				}
				if e == nil && name == "duplicate-resume" {
					e = m.c.resume(ctx, auth)
				}
				if e == nil {
					e = m.c.observe(ctx)
				}
			}
			if name == "reentrant" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("missing bound/order failure")
			}
			r, ce := m.c.cleanup()
			if name == "reentrant" {
				if ce != nil || !r.EncodedZero {
					t.Fatalf("%+v %v", r, ce)
				}
			} else if ce == nil || r.EncodedZero {
				t.Fatalf("%+v %v", r, ce)
			}
			if name == "poll-cap" || name == "eintr-cap" {
				if m.c.polls != 3001 || len(r.History) > 4096 {
					t.Fatal("unbounded execution/history")
				}
			}
			if (name == "late-authorize" || name == "late-identity" || name == "nil-authorize") && r.Resumed {
				t.Fatal("late/nil resume")
			}
		})
	}
}

func TestBootstrapModelConcurrentOwner(t *testing.T) {
	m := bootstrapTestModel(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	m.c.guard = func(stage string) error {
		if stage == "stop-before" {
			close(entered)
			select {
			case <-release:
			case <-time.After(time.Second):
				return errors.New("test barrier timeout")
			}
		}
		return nil
	}
	go func() { done <- m.c.prepare(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("test did not enter")
	}
	if _, e := m.c.cleanup(); !errors.Is(e, errBootstrapBusy) {
		t.Fatal("concurrent cleanup owner")
	}
	if e := m.c.resume(context.Background(), func(int) error { return nil }); !errors.Is(e, errBootstrapBusy) {
		t.Fatal("concurrent resume owner")
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if e := m.c.resume(context.Background(), func(int) error { return nil }); e != nil {
		t.Fatal(e)
	}
	if e := m.c.observe(context.Background()); e != nil {
		t.Fatal(e)
	}
	r, e := m.c.cleanup()
	if e != nil || !r.EncodedZero {
		t.Fatalf("%+v %v", r, e)
	}
}
func TestBootstrapModelLateReapAndFiniteCleanup(t *testing.T) {
	for _, name := range []string{"late-reap", "late-absence", "late-close", "reap-pending", "cleanup-denial-late", "stop-poll-cap", "late-register"} {
		t.Run(name, func(t *testing.T) {
			m := bootstrapTestModel(t)
			switch name {
			case "late-reap":
				old := m.c.ops.wait
				m.c.ops.wait = func(pid, options int) (int, uint32, error) {
					p, r, e := old(pid, options)
					if options == syscall.WNOHANG {
						m.now = m.now.Add(6 * time.Second)
					}
					return p, r, e
				}
			case "late-absence":
				old := m.c.ops.signal
				m.c.ops.signal = func(pid int, sig syscall.Signal) error {
					e := old(pid, sig)
					if sig == 0 {
						m.now = m.now.Add(1500 * time.Millisecond)
					}
					return e
				}
			case "late-close":
				m.c.ops.close = func() error { m.now = m.now.Add(8 * time.Second); return nil }
			case "reap-pending":
				m.reapPID = 0
				m.c.ops.pause = func(time.Duration) {}
			case "cleanup-denial-late":
				m.c.guard = func(stage string) error {
					if stage == "cleanup-reservation" {
						m.now = m.now.Add(8 * time.Second)
					}
					return nil
				}
			case "stop-poll-cap":
				m.stopPID = 0
				m.c.ops.pause = func(time.Duration) {}
			case "late-register":
				old := m.c.ops.register
				m.c.ops.register = func(pid int) (int, [2]bootstrapEvent, error) {
					n, v, e := old(pid)
					m.now = m.now.Add(31 * time.Second)
					return n, v, e
				}
			}
			runErr := bootstrapModelRun(m)
			r, e := m.c.cleanup()
			if e == nil || r.EncodedZero {
				t.Fatalf("%+v %v", r, e)
			}
			if name == "late-reap" || name == "late-absence" || name == "late-close" {
				if runErr != nil || !r.Reaped || !r.Absent {
					t.Fatal("late actual reap lost")
				}
			}
			if name == "reap-pending" {
				count := 0
				for _, h := range r.History {
					if h.Stage == "reap" {
						count++
					}
				}
				if count != 500 || r.Reaped {
					t.Fatal("unbounded/fabricated reap")
				}
			}
			if name == "cleanup-denial-late" && r.KillAttempted {
				t.Fatal("late guard cleanup")
			}
			if name == "stop-poll-cap" && (m.c.polls != 3001 || r.Stopped) {
				t.Fatal("stop poll cap")
			}
			if name == "late-register" && (runErr == nil || r.Registered || r.Resumed) {
				t.Fatal("late registration authorization")
			}
		})
	}
}

func TestBootstrapLaunchBeforeBirth(t *testing.T) {
	for _, mode := range []string{"denied", "late", "bad-factory", "zero-clock"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			f, e := os.OpenFile(filepath.Join(root, "held"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			exe, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			m := bootstrapTestModel(t)
			closed := 0
			ops := m.c.ops
			ops.close = func() error { closed++; return nil }
			if mode == "bad-factory" {
				ops.observe = nil
			}
			if mode == "zero-clock" {
				ops.now = func() time.Time { return time.Time{} }
			}
			guard := func(string) error {
				if mode == "late" {
					m.now = m.now.Add(31 * time.Second)
				}
				if mode == "denied" {
					return syscall.EACCES
				}
				return nil
			}
			c, e := startBootstrapOwner(bootstrapLaunch{Path: exe, Dir: root, Args: []string{exe}, Files: [3]*os.File{f, f, f}, Guard: guard}, func() (bootstrapOps, error) { return ops, nil })
			if c != nil || e == nil || closed != 1 || len(m.calls) != 0 {
				t.Fatalf("failed launch created child/leaked queue: %v %v %d %v", c, e, closed, m.calls)
			}
		})
	}
}

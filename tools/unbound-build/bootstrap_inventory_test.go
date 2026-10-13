// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func bootstrapInventoryModelReceipt(m bootstrapMode) bootstrapReceipt {
	n, _ := bootstrapModeStatus(m)
	raw := uint32(n&255) << 8
	if m == "signal" {
		raw = uint32(syscall.SIGKILL)
	}
	pid := os.Getpid() + 10000 // Synthetic facts; no real process is adopted.
	return bootstrapReceipt{PID: pid, Group: pid, Session: pid, Stopped: true, Registered: true, Resumed: true, Observed: true, KillAttempted: true, KillSent: true, Reaped: true, Absent: true, StopRaw: uint32(syscall.SIGSTOP)<<8 | 0x7f, TerminalRaw: raw, Event: bootstrapEvent{Ident: uint64(pid), TokenMatches: true, Data: int64(raw)}, EncodedZero: raw == 0, History: []bootstrapStep{{Stage: string(m)}}}
}

func TestBootstrapInventoryRejectsIncompleteOwnership(t *testing.T) {
	for name, change := range map[string]func(*bootstrapReceipt){
		"missing-pid": func(r *bootstrapReceipt) { r.PID = 0 },
		"own-pid":     func(r *bootstrapReceipt) { r.PID, r.Group, r.Session = os.Getpid(), os.Getpid(), os.Getpid() },
		"own-group": func(r *bootstrapReceipt) {
			r.PID, r.Group, r.Session = syscall.Getpgrp(), syscall.Getpgrp(), syscall.Getpgrp()
		},
		"foreign-group":        func(r *bootstrapReceipt) { r.Group++ },
		"foreign-session":      func(r *bootstrapReceipt) { r.Session++ },
		"missing-stop":         func(r *bootstrapReceipt) { r.Stopped = false },
		"wrong-stop":           func(r *bootstrapReceipt) { r.StopRaw = uint32(syscall.SIGTERM)<<8 | 0x7f },
		"wide-stop":            func(r *bootstrapReceipt) { r.StopRaw |= 1 << 24 },
		"missing-registration": func(r *bootstrapReceipt) { r.Registered = false },
		"missing-resume":       func(r *bootstrapReceipt) { r.Resumed = false },
		"missing-observation":  func(r *bootstrapReceipt) { r.Observed = false },
		"missing-kill-attempt": func(r *bootstrapReceipt) { r.KillAttempted = false },
		"denied-kill":          func(r *bootstrapReceipt) { r.KillSent = false },
		"missing-reap":         func(r *bootstrapReceipt) { r.Reaped = false },
		"missing-absence":      func(r *bootstrapReceipt) { r.Absent = false },
		"lost-ownership":       func(r *bootstrapReceipt) { r.OwnershipLost = true },
		"retained-failure":     func(r *bootstrapReceipt) { r.Error = "original cleanup failure" },
		"foreign-event":        func(r *bootstrapReceipt) { r.Event.Ident++ },
		"foreign-token":        func(r *bootstrapReceipt) { r.Event.TokenMatches = false },
		"overflow-event":       func(r *bootstrapReceipt) { r.Event.Data = 1 << 32 },
		"underflow-event":      func(r *bootstrapReceipt) { r.Event.Data = -(1 << 32) },
		"contradictory-zero":   func(r *bootstrapReceipt) { r.EncodedZero = false },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bootstrapInventoryModelReceipt("zero")
			change(&bad)
			calls := 0
			r, e := collectBootstrapInventory(context.Background(), func(context.Context, bootstrapMode) (bootstrapReceipt, error) {
				calls++
				if calls > 1 {
					return bootstrapReceipt{}, errors.New("unexpected later job")
				}
				return bad, nil // Missing error must not erase inconsistent owner facts.
			})
			if e == nil || calls != 1 || r.Attempts != 1 || r.Error == "" || r.Items[0].Error == "" {
				t.Fatal("inconsistent receipt advanced inventory", calls, r.Attempts, e)
			}
			if !reflect.DeepEqual(r.Items[0].Receipt, bad) {
				t.Fatal("rejection altered original receipt")
			}
			if bad.Error != "" && (r.Items[0].Error != bad.Error || e.Error() != bad.Error) {
				t.Fatal("retained owner failure text replaced", e)
			}
			for _, next := range r.Items[1:] {
				if next.Attempted {
					t.Fatal("later mode attempted", next.Mode)
				}
			}
		})
	}
}
func TestBootstrapInventoryFixedOrderAndPartialFailure(t *testing.T) {
	want := []bootstrapMode{"zero", "seventeen", "alias256", "negative", "large", "signal", "pending"}
	for failAt := 0; failAt < 7; failAt++ {
		t.Run(string(want[failAt]), func(t *testing.T) {
			sentinel := errors.New("original owned job failure")
			var called []bootstrapMode
			backing := make([]bootstrapStep, 1)
			r, e := collectBootstrapInventory(context.Background(), func(ctx context.Context, m bootstrapMode) (bootstrapReceipt, error) {
				called = append(called, m)
				v := bootstrapInventoryModelReceipt(m)
				backing[0].Stage = string(m)
				v.History = backing
				if len(called) == failAt+1 {
					return v, sentinel
				}
				return v, nil
			})
			if !errors.Is(e, sentinel) || r.Attempts != failAt+1 || !reflect.DeepEqual(called, want[:failAt+1]) {
				t.Fatal("retry/order/failure lost", called, r.Attempts, e)
			}
			for i, item := range r.Items {
				if item.Mode != want[i] || item.Attempted != (i <= failAt) {
					t.Fatal("mode/skipped facts")
				}
				if i <= failAt && item.Receipt.History[0].Stage != string(want[i]) {
					t.Fatal("history backing reused")
				}
			}
			if r.Items[failAt].Error != sentinel.Error() || r.Error != sentinel.Error() {
				t.Fatal("failure changed")
			}
			c := r.snapshot()
			c.Items[0].Receipt.History[0].Stage = "changed"
			if r.Items[0].Receipt.History[0].Stage == "changed" {
				t.Fatal("snapshot alias")
			}
		})
	}
}
func TestBootstrapInventoryRejectsSyntheticSuccessAndLateResults(t *testing.T) {
	for _, mode := range []string{"pending-ended", "wrong-encoded", "missing-reap", "late-cancel", "cancelled", "nil-context", "nil-runner"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			run := func(ctx context.Context, m bootstrapMode) (bootstrapReceipt, error) {
				calls++
				r := bootstrapInventoryModelReceipt(m)
				if mode == "wrong-encoded" {
					r.TerminalRaw = 19 << 8
					r.Event.Data = int64(r.TerminalRaw)
				}
				if mode == "missing-reap" {
					r.Reaped = false
				}
				if mode == "late-cancel" {
					cancel()
				}
				return r, nil
			}
			if mode == "cancelled" {
				cancel()
			}
			if mode == "nil-context" {
				ctx = nil
			}
			if mode == "nil-runner" {
				run = nil
			}
			r, e := collectBootstrapInventory(ctx, run)
			if e == nil || r.Error == "" {
				t.Fatal("failed inventory accepted")
			}
			expected := 1
			if mode == "pending-ended" {
				expected = 7
			}
			if mode == "cancelled" || mode == "nil-context" || mode == "nil-runner" {
				expected = 0
			}
			if calls != expected || r.Attempts != expected {
				t.Fatal("post-failure work", calls, r.Attempts)
			}
			if mode == "late-cancel" && (!errors.Is(e, context.Canceled) || !r.Items[0].Receipt.Reaped) {
				t.Fatal("late fact/cancellation lost")
			}
		})
	}
}
func TestBootstrapInventoryFreshPreparationAndPreflight(t *testing.T) {
	for _, mode := range []string{"used", "active", "expired", "denied-proof", "cancelled-proof", "route-drift", "busy"} {
		t.Run(mode, func(t *testing.T) {
			q, _ := bootstrapRouteFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "used":
				_ = q.preparation.reserve()
				_ = q.preparation.finish()
			case "active":
				_ = q.preparation.reserve()
				defer q.preparation.finish()
			case "expired":
				q.preparation.end = time.Now().Add(-time.Second)
			case "denied-proof":
				q.proof = func(string) error { return syscall.EACCES }
			case "cancelled-proof":
				q.proof = func(string) error { cancel(); return nil }
			case "route-drift":
				q.files[1].cap = -1
			case "busy":
				q.mu.Lock()
				defer q.mu.Unlock()
			}
			called := false
			factory := func() (bootstrapOps, error) {
				called = true
				return bootstrapOps{}, errors.New("unexpected allocation")
			}
			r, e := q.inventory(ctx, factory, nil)
			if e == nil || called {
				t.Fatal("unqualified queue allocated", e, called)
			}
			expected := 0
			if mode == "denied-proof" || mode == "cancelled-proof" || mode == "route-drift" {
				expected = 1
			}
			if r.Attempts != expected {
				t.Fatal("attempt inventory", r.Attempts)
			}
		})
	}
}

func TestBootstrapInventoryExcludesInterleavedCallers(t *testing.T) {
	q, _ := bootstrapRouteFixture(t)
	checked := false
	factory := func() (bootstrapOps, error) { return bootstrapOps{}, syscall.EACCES }
	q.proof = func(stage string) error {
		if stage != "preflight" {
			t.Fatal("unexpected transition", stage)
		}
		if _, e := q.run(context.Background(), "zero", factory, nil); e == nil {
			t.Fatal("interleaved run accepted")
		}
		if _, e := q.inventory(context.Background(), factory, nil); e == nil {
			t.Fatal("interleaved inventory accepted")
		}
		if e := q.close(); e == nil {
			t.Fatal("interleaved close accepted")
		}
		checked = true
		return nil
	}
	r, e := q.inventory(context.Background(), factory, nil)
	if !checked || !errors.Is(e, syscall.EACCES) || r.Attempts != 1 || q.active || q.preparation.active {
		t.Fatal("interleaved caller/failure reservation", r.Attempts, e)
	}
	if e := q.close(); e != nil {
		t.Fatal("inventory retained caller lock", e)
	}
}

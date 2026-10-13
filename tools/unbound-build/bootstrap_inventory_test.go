// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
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
	return bootstrapReceipt{PID: 123, Group: 123, Session: 123, Stopped: true, Registered: true, Resumed: true, Observed: true, KillAttempted: true, KillSent: true, Reaped: true, Absent: true, TerminalRaw: raw, Event: bootstrapEvent{Data: int64(raw)}, History: []bootstrapStep{{Stage: string(m)}}}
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

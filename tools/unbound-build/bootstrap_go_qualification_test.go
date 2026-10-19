// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Independent synthetic queue/raw facts, not native constants or observations.
func bootstrapGoTestFacts() (f bootstrapGoQualificationFacts) {
	f.Filter, f.ReceiptFlags, f.ExitFlags, f.ExitFflags = -5, 16384, 99, 1
	for i := range f.Raw {
		f.Raw[i].Known = true
	}
	f.Raw[1].Value = 17 << 8
	f.Raw[3].Value = 255 << 8
	f.Raw[4].Value = 255 << 8
	f.Raw[5].Value = uint32(syscall.SIGKILL)
	f.Raw[6].Value = uint32(syscall.SIGKILL)
	return f
}
func bootstrapGoTestModel(t *testing.T, mode bootstrapMode, pendingCause string) *bootstrapModel {
	t.Helper()
	m := bootstrapTestModel(t)
	f := bootstrapGoTestFacts()
	m.c.result.Execution.Start, m.c.result.Execution.Deadline = m.now, m.c.deadline
	var index int
	for i, item := range emptyBootstrapInventory().Items {
		if item.Mode == mode {
			index = i
		}
	}
	m.reapRaw = f.Raw[index].Value
	m.event.Filter, m.event.Flags, m.event.Fflags, m.event.Data = f.Filter, f.ExitFlags, f.ExitFflags, int64(m.reapRaw)
	register, observe := m.c.ops.register, m.c.ops.observe
	m.c.ops.register = func(pid int) (int, [2]bootstrapEvent, error) {
		n, _, e := register(pid)
		return n, [2]bootstrapEvent{{Ident: uint64(pid), Filter: f.Filter, Flags: f.ReceiptFlags, Fflags: f.ReceiptFflags, TokenMatches: true}}, e
	}
	m.c.ops.observe = func() (int, [2]bootstrapEvent, error) {
		n, v, e := observe()
		v[1] = bootstrapEvent{}
		if n == 0 {
			v[0] = bootstrapEvent{}
		}
		return n, v, e
	}
	if mode == "pending" {
		m.eventN = 0
		switch pendingCause {
		case "cap":
			m.c.ops.pause = func(time.Duration) {}
		case "after":
			read := m.c.ops.observe
			m.c.ops.observe = func() (int, [2]bootstrapEvent, error) { n, v, e := read(); m.now = m.c.deadline; return n, v, e }
		default:
			m.c.ops.pause = func(time.Duration) { m.now = m.c.deadline }
		}
	}
	return m
}
func bootstrapGoModelReceipt(t *testing.T, mode bootstrapMode, cause string) bootstrapReceipt {
	t.Helper()
	m := bootstrapGoTestModel(t, mode, cause)
	e := bootstrapModelRun(m)
	if (e != nil) != (mode == "pending") {
		t.Fatal("unexpected model run", mode, e)
	}
	r, e := m.c.cleanup()
	if (e != nil) != (mode == "pending") {
		t.Fatal("unexpected model cleanup", mode, e)
	}
	return r
}
func TestBootstrapGoQualificationModesAndOriginalFailures(t *testing.T) {
	for _, item := range emptyBootstrapInventory().Items {
		t.Run(string(item.Mode), func(t *testing.T) {
			for _, cause := range []string{"before", "after", "cap"} {
				r := bootstrapGoModelReceipt(t, item.Mode, cause)
				original := r
				original.History = append([]bootstrapStep(nil), r.History...)
				q, e := checkBootstrapGoQualification(item.Mode, r, bootstrapGoTestFacts())
				if e != nil || !q.Matched || q.Pending != (item.Mode == "pending") || !reflect.DeepEqual(original, r) {
					t.Fatal("comparison changed original", q, e)
				}
				if item.Mode == "pending" {
					if r.Error == "" || !r.Execution.CleanRejection || r.Observed || r.EncodedZero || bootstrapQualificationStatus(item.Mode, r) == nil {
						t.Fatal("failed pending promoted")
					}
					if cause == "cap" && (q.Elapsed != 0 || q.Cause != bootstrapExecutionPollCap) {
						t.Fatal("poll cap invented duration", q)
					}
					if cause != "cap" && (q.Elapsed != 30*time.Second || q.Cause != bootstrapExecutionDeadline) {
						t.Fatal("deadline span changed", q)
					}
				}
			}
		})
	}
}
func TestBootstrapGoQualificationRejectsRepairedEvidence(t *testing.T) {
	for _, mode := range []bootstrapMode{"zero", "pending"} {
		for _, change := range []string{"queue", "raw-fact", "unknown-raw", "missing-row", "extra-row", "guard-row", "register-token", "register-other", "identity", "resume", "kill", "reap", "absence", "close", "foreign-pid", "status", "encoded-zero", "lost", "cause", "time", "polls", "cleanup", "error"} {
			t.Run(string(mode)+"/"+change, func(t *testing.T) {
				r := bootstrapGoModelReceipt(t, mode, "before")
				facts := bootstrapGoTestFacts()
				mutate := func(stage string, fn func(*bootstrapStep)) {
					for i := range r.History {
						if r.History[i].Stage == stage {
							fn(&r.History[i])
							return
						}
					}
					t.Fatal("missing test stage", stage)
				}
				switch change {
				case "queue":
					facts.ReceiptFlags++
				case "raw-fact":
					facts.Raw[0].Value++
				case "unknown-raw":
					facts.Raw[6].Known = false
				case "missing-row":
					r.History = r.History[1:]
				case "extra-row":
					r.History = append(r.History, bootstrapStep{Stage: "kill"})
				case "guard-row":
					r.History = append([]bootstrapStep{{Stage: "guard:event-before", Result: -1, Error: "original guard failure"}}, r.History...)
				case "register-token":
					mutate("register", func(s *bootstrapStep) { s.Event.TokenMatches = false })
				case "register-other":
					mutate("register", func(s *bootstrapStep) { s.Other.Ident = 456 })
				case "identity":
					mutate("identity", func(s *bootstrapStep) { s.Session++ })
				case "resume":
					mutate("resume", func(s *bootstrapStep) { s.Result = -1; s.Errno = int(syscall.EPERM) })
				case "kill":
					mutate("kill", func(s *bootstrapStep) { s.Result = -1; s.Errno = int(syscall.EPERM) })
				case "reap":
					mutate("reap", func(s *bootstrapStep) { s.Result++ })
				case "absence":
					mutate("group-absence", func(s *bootstrapStep) { s.Errno = int(syscall.EPERM) })
				case "close":
					mutate("queue-close", func(s *bootstrapStep) { s.Result = -1; s.Errno = int(syscall.EIO) })
				case "foreign-pid":
					r.PID++
				case "status":
					r.TerminalRaw++
				case "encoded-zero":
					r.EncodedZero = !r.EncodedZero
				case "lost":
					r.OwnershipLost = true
				case "cause":
					r.Execution.Cause = 99
				case "time":
					r.Execution.Finished = r.Execution.Start.Add(38 * time.Second)
				case "polls":
					r.Execution.Polls++
				case "cleanup":
					r.Execution.CleanRejection = !r.Execution.CleanRejection
				case "error":
					r.Error += "\noriginal unexpected failure"
				}
				if q, e := checkBootstrapGoQualification(mode, r, facts); e == nil || q.Matched {
					t.Fatal("repaired evidence accepted", change)
				}
			})
		}
	}
}
func TestBootstrapGoQualificationWrongFailuresNeverExpected(t *testing.T) {
	for _, mode := range []string{"guard-spoof", "clock-rollback", "zero-clock", "cancelled", "early-exit", "kill-denied", "reap-echild", "absence", "queue-close", "cleanup-clock-rollback", "stop-cap"} {
		t.Run(mode, func(t *testing.T) {
			m := bootstrapGoTestModel(t, "pending", "before")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "guard-spoof":
				m.c.guard = func(stage string) error {
					if stage == "event-before" {
						return errors.New("bootstrap monotonic deadline")
					}
					return nil
				}
			case "clock-rollback":
				m.c.ops.pause = func(time.Duration) { m.now = m.now.Add(-time.Second) }
			case "zero-clock":
				m.c.ops.pause = func(time.Duration) { m.now = time.Time{} }
			case "cancelled":
				m.c.ops.pause = func(time.Duration) { cancel() }
			case "early-exit":
				m.eventN = 1
				m.event.Data = int64(syscall.SIGKILL)
			case "kill-denied":
				m.killErr = syscall.EPERM
			case "reap-echild":
				m.reapErr = syscall.ECHILD
			case "absence":
				m.absenceErr = nil
			case "queue-close":
				m.c.ops.close = func() error { return syscall.EIO }
			case "cleanup-clock-rollback":
				guard := m.c.guard
				m.c.guard = func(stage string) error {
					if stage == "cleanup-reservation" {
						m.now = m.c.deadline.Add(-time.Second)
					}
					return guard(stage)
				}
			case "stop-cap":
				m.stopPID = 0
				m.stopRaw = 0
				m.c.ops.pause = func(time.Duration) {}
			}
			e := m.c.prepare(ctx)
			if e == nil {
				e = m.c.resume(ctx, func(int) error { return nil })
			}
			if e == nil {
				e = m.c.observe(ctx)
			}
			r, cleanup := m.c.cleanup()
			if q, e := checkBootstrapGoQualification("pending", r, bootstrapGoTestFacts()); e == nil || q.Matched {
				t.Fatal("wrong failure promoted", mode, cleanup)
			}
			if mode != "early-exit" && r.Execution.CleanRejection {
				t.Fatal("unexpected owner failure marked clean", mode)
			}
			if mode == "cleanup-clock-rollback" && r.KillAttempted {
				t.Fatal("rollback behind failed clock allowed kill")
			}
		})
	}
}
func TestBootstrapGoQualificationPrebirthAndFreshPreparation(t *testing.T) {
	for _, mode := range []string{"unknown-facts", "nil-context", "cancelled", "used", "active", "expired", "busy", "proof-denied"} {
		t.Run(mode, func(t *testing.T) {
			q, _ := bootstrapRouteFixture(t)
			facts := bootstrapGoTestFacts()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "unknown-facts":
				facts.Raw[6].Known = false
			case "nil-context":
				ctx = nil
			case "cancelled":
				cancel()
			case "used":
				_ = q.preparation.reserve()
				_ = q.preparation.finish()
			case "active":
				_ = q.preparation.reserve()
				defer q.preparation.finish()
			case "expired":
				q.preparation.end = time.Now().Add(-time.Second)
			case "busy":
				q.mu.Lock()
				defer q.mu.Unlock()
			case "proof-denied":
				q.proof = func(string) error { return syscall.EACCES }
			}
			calls := 0
			r, e := q.qualifyInventory(ctx, facts, func() (bootstrapOps, error) { calls++; return bootstrapOps{}, errors.New("unexpected queue") }, nil)
			if e == nil || calls != 0 || r.Complete || r.Error == "" {
				t.Fatal("unqualified allocation", r.Attempts, calls, e)
			}
			want := 0
			if mode == "proof-denied" {
				want = 1
			}
			if r.Attempts != want {
				t.Fatal("attempt count", r.Attempts)
			}
		})
	}
}
func TestBootstrapGoQualificationInventoryExcludesInterleaving(t *testing.T) {
	q, _ := bootstrapRouteFixture(t)
	facts := bootstrapGoTestFacts()
	sentinel := errors.New("original allocation failure")
	checked := false
	q.proof = func(stage string) error {
		if stage == "preflight" {
			checked = true
			if _, e := q.qualifyInventory(context.Background(), facts, func() (bootstrapOps, error) { return bootstrapOps{}, sentinel }, nil); e == nil {
				t.Fatal("interleaved inventory")
			}
			if _, e := q.run(context.Background(), "zero", func() (bootstrapOps, error) { return bootstrapOps{}, sentinel }, nil); e == nil {
				t.Fatal("interleaved run")
			}
			if q.close() == nil {
				t.Fatal("interleaved close")
			}
		}
		return nil
	}
	r, e := q.qualifyInventory(context.Background(), facts, func() (bootstrapOps, error) { return bootstrapOps{}, sentinel }, nil)
	if !checked || !errors.Is(e, sentinel) || r.Attempts != 1 || r.Complete || r.Items[0].Comparison.Matched || q.active || q.preparation.active {
		t.Fatal("failed inventory advanced", r.Attempts, e)
	}
	for _, item := range r.Items[1:] {
		if item.Attempted {
			t.Fatal("later mode attempted")
		}
	}
	if q.close() != nil {
		t.Fatal("caller lock retained")
	}
}
func FuzzBootstrapGoQualification(f *testing.F) {
	f.Add(uint8(0), uint8(0), int64(0), uint32(0), uint16(99))
	f.Add(uint8(6), uint8(0), int64(0), uint32(9), uint16(99))
	f.Fuzz(func(t *testing.T, selector, field uint8, data int64, raw uint32, flags uint16) {
		mode := emptyBootstrapInventory().Items[int(selector)%7].Mode
		r := bootstrapGoModelReceipt(t, mode, "before")
		facts := bootstrapGoTestFacts()
		switch field % 7 {
		case 0:
			r.Event.Data = data
		case 1:
			r.TerminalRaw = raw
		case 2:
			facts.ReceiptFlags = flags
		case 3:
			r.Execution.Polls = int(flags)
		case 4:
			r.Execution.Cause = bootstrapRejectionCause(flags)
		case 5:
			r.Error = strings.Repeat("x", int(flags)%128)
		case 6:
			r.History[0].Raw = raw
		}
		original := r
		original.History = append([]bootstrapStep(nil), r.History...)
		_, _ = checkBootstrapGoQualification(mode, r, facts)
		if !reflect.DeepEqual(original, r) {
			t.Fatal("comparison rewrote evidence")
		}
	})
}

func TestBootstrapGoQualificationCollectedOrderFailuresAndCopies(t *testing.T) {
	for failAt := -1; failAt < 7; failAt++ {
		sentinel := errors.New("original later guard failure")
		calls := 0
		var previous bootstrapReceipt
		ctx := context.Background()
		out, err := collectBootstrapGoQualifications(ctx, bootstrapGoTestFacts(), func(_ context.Context, mode bootstrapMode) (bootstrapReceipt, bootstrapGoQualificationResult, error) {
			if len(previous.History) > 0 {
				previous.History[0].Stage = "changed callback storage"
			}
			r := bootstrapGoModelReceipt(t, mode, "before")
			q, e := checkBootstrapGoQualification(mode, r, bootstrapGoTestFacts())
			if e != nil {
				t.Fatal(e)
			}
			previous = r
			calls++
			if calls-1 == failAt {
				return r, q, sentinel
			}
			return r, q, nil
		})
		count := 7
		if failAt >= 0 {
			count = failAt + 1
		}
		if out.Attempts != count || calls != count || out.Complete != (failAt < 0) || errors.Is(err, sentinel) != (failAt >= 0) {
			t.Fatal("failed inventory advanced", failAt, out.Attempts, err)
		}
		for i, item := range out.Items {
			if item.Attempted != (i < count) || i < count && item.Receipt.History[0].Stage != "stop" {
				t.Fatal("attempt/copy facts", i)
			}
		}
		if failAt < 0 && (out.Error != "" || out.Items[6].Error == "" || out.Items[6].Receipt.Error == "" || !out.Items[6].Comparison.Pending) {
			t.Fatal("complete comparison erased failed pending")
		}
	}
}
func TestBootstrapGoQualificationCollectorRejectsNilRepairAndLateCancel(t *testing.T) {
	for _, mode := range []string{"nil-context", "nil-runner", "unknown-facts", "cancelled", "late-cancel", "match", "truncated", "owner-error"} {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		facts := bootstrapGoTestFacts()
		calls := 0
		run := func(_ context.Context, m bootstrapMode) (bootstrapReceipt, bootstrapGoQualificationResult, error) {
			calls++
			r := bootstrapGoModelReceipt(t, m, "before")
			q, _ := checkBootstrapGoQualification(m, r, facts)
			switch mode {
			case "late-cancel":
				cancel()
			case "match":
				q.Polls++
			case "truncated":
				r.Error = strings.Repeat("x", 4098)
			case "owner-error":
				r.Error = "unexpected original guard error"
			}
			return r, q, nil
		}
		switch mode {
		case "nil-context":
			ctx = nil
		case "nil-runner":
			run = nil
		case "unknown-facts":
			facts.Raw[6].Known = false
		case "cancelled":
			cancel()
		}
		out, e := collectBootstrapGoQualifications(ctx, facts, run)
		if e == nil || out.Complete || out.Error == "" {
			t.Fatal("bad collector result accepted", mode)
		}
		want := 1
		if mode == "nil-context" || mode == "nil-runner" || mode == "unknown-facts" || mode == "cancelled" {
			want = 0
		}
		if calls != want || out.Attempts != want {
			t.Fatal("unexpected later attempt", mode, calls)
		}
		if mode == "truncated" && (!out.Items[0].Truncated || len(out.Items[0].Receipt.Error) != 4097) {
			t.Fatal("truncation prefix lost")
		}
	}
}
func TestBootstrapGoQualificationPayloadBounds(t *testing.T) {
	r := bootstrapGoModelReceipt(t, "pending", "before")
	r.Error = strings.Repeat("e", 4098)
	r.Execution.Point = strings.Repeat("p", 130)
	r.History[0].Stage = strings.Repeat("s", 130)
	r.History[0].Error = strings.Repeat("d", 4098)
	copy, truncated := boundedBootstrapQualificationReceipt(r)
	if !truncated || len(copy.Error) != 4097 || len(copy.Execution.Point) != 129 || len(copy.History[0].Stage) != 129 || len(copy.History[0].Error) != 4097 {
		t.Fatal("prefix limits")
	}
	var out bootstrapGoQualificationInventory
	out.Error = "failed comparison"
	out.Items[0].Error = "failed item"
	out.Items[0].Receipt = copy
	want := int64(len(out.Error) + len(out.Items[0].Error) + len(copy.Error) + len(copy.Execution.Point))
	for _, step := range copy.History {
		want += int64(len(step.Stage) + len(step.Error))
	}
	if out.retainedPayloadBytes() != want {
		t.Fatal("failed payload undercount")
	}
	stage := bootstrapStageResult{Bootstrap: r, Outer: completionReceipt{Outer: r}}
	bounded := stage.snapshot()
	if !bounded.Truncated || len(bounded.Bootstrap.Execution.Point) != 129 || len(bounded.Outer.Outer.Execution.Point) != 129 {
		t.Fatal("shared stage omitted new evidence bounds")
	}
	base := bootstrapStageResult{}
	with := bootstrapStageResult{Bootstrap: bootstrapReceipt{Execution: bootstrapExecutionEvidence{Point: "event-before"}}, Outer: completionReceipt{Outer: bootstrapReceipt{Execution: bootstrapExecutionEvidence{Point: "event-after"}}}}
	if with.retainedPayloadBytes()-base.retainedPayloadBytes() != 23 {
		t.Fatal("shared stage omitted execution-point payload")
	}
}

func TestBootstrapGoQualificationSharedOuterPointAccounting(t *testing.T) {
	receipt := cOwnerCompletionReceipt{Outer: completionReceipt{Outer: bootstrapReceipt{Execution: bootstrapExecutionEvidence{Point: strings.Repeat("p", 130)}}}}
	bounded, truncated := receipt.inventorySnapshot()
	if !truncated || len(bounded.Outer.Outer.Execution.Point) != 129 {
		t.Fatal("C inventory omitted outer execution-point bound")
	}
	var inventory cOwnerInventory
	base := inventory.retainedPayloadBytes()
	inventory.Items[0].Receipt = bounded
	if inventory.retainedPayloadBytes()-base != 129 {
		t.Fatal("C inventory omitted retained point bytes")
	}
}

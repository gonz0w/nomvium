// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"math"
	"os"
	"strings"
	"syscall"
	"time"
)

type bootstrapRejectionCause uint8

const (
	bootstrapNoRejection bootstrapRejectionCause = iota
	bootstrapExecutionDeadline
	bootstrapExecutionPollCap
)

// Original owner-local evidence; not a wire format or native admission token.
// Only observe's own bound may mark a rejection clean. All later failures revoke
// that mark without rewriting the original cause/error/history.
type bootstrapExecutionEvidence struct {
	Start, Deadline, FailureAt, Finished time.Time
	Cause                                bootstrapRejectionCause
	Point                                string
	Polls                                int
	CleanRejection                       bool
}

// Values must be independently authenticated against installed source/ABI and
// native observations by the still-missing producer, never learned from this
// inventory's history. Models/compiled host constants supply no native authority.
type bootstrapGoQualificationFacts struct {
	Filter                    int16
	ReceiptFlags, ExitFlags   uint16
	ReceiptFflags, ExitFflags uint32
	Raw                       [7]struct {
		Known bool
		Value uint32
	}
}

func (f bootstrapGoQualificationFacts) valid() bool {
	if f.Filter >= 0 || f.ReceiptFlags == 0 || f.ExitFlags == 0 || f.ExitFflags == 0 {
		return false
	}
	for _, r := range f.Raw {
		if !r.Known {
			return false
		}
	}
	return f.Raw[5].Value == uint32(syscall.SIGKILL) && f.Raw[6].Value == f.Raw[5].Value && f.Raw[0].Value == 0
}

type bootstrapGoQualificationResult struct {
	Matched, Pending bool
	Cause            bootstrapRejectionCause
	Polls            int
	Elapsed          time.Duration // Actual owner clock span, not inferred from a poll count.
}

// Full fixed ordering/raw/queue comparison. This cannot authenticate the source,
// caller, clock domain, live ownership or input authority of a copied receipt.
func checkBootstrapGoQualification(mode bootstrapMode, r bootstrapReceipt, facts bootstrapGoQualificationFacts) (out bootstrapGoQualificationResult, err error) {
	index := -1
	for i, item := range emptyBootstrapInventory().Items {
		if item.Mode == mode {
			index = i
		}
	}
	fail := func() (bootstrapGoQualificationResult, error) {
		return bootstrapGoQualificationResult{}, errors.New("incomplete fixed Go qualification evidence")
	}
	if index < 0 || !facts.valid() || !bootstrapGoReceiptWithinBounds(r) || len(r.History) == 0 || len(r.History) > 4096 || r.PID <= 1 || r.PID > math.MaxInt32 || r.PID == os.Getpid() || r.Group == syscall.Getpgrp() || r.Group != r.PID || r.Session != r.PID || r.OwnershipLost ||
		!r.Stopped || !r.Registered || !r.Resumed || !r.KillAttempted || !r.KillSent || !r.Reaped || !r.Absent || r.StopRaw != uint32(syscall.SIGSTOP)<<8|0x7f || r.TerminalRaw != facts.Raw[index].Value {
		return fail()
	}
	x := r.Execution
	if x.Start.IsZero() || x.Deadline.Sub(x.Start) != 30*time.Second || x.Finished.Before(x.Start) || x.Finished.Sub(x.Start) > 37*time.Second || x.Polls < 2 || x.Polls > 3001 {
		return fail()
	}
	pending := mode == "pending"
	if pending {
		if r.Error == "" || r.Observed || r.Event != (bootstrapEvent{}) || r.EncodedZero || !x.CleanRejection || x.FailureAt.Before(x.Start) || x.Finished.Before(x.FailureAt) {
			return fail()
		}
		switch x.Cause {
		case bootstrapExecutionDeadline:
			if x.FailureAt.Before(x.Deadline) || x.Point != "event-before" && x.Point != "event-after" || x.Polls > 3000 || r.Error != "bootstrap monotonic deadline" {
				return fail()
			}
		case bootstrapExecutionPollCap:
			if !x.FailureAt.Before(x.Deadline) || x.Point != "event-poll" || x.Polls != 3001 || r.Error != "bootstrap execution poll cap" {
				return fail()
			}
		default:
			return fail()
		}
	} else {
		if x.Cause != bootstrapNoRejection || x.Point != "" || !x.FailureAt.IsZero() || x.CleanRejection || bootstrapQualificationStatus(mode, r) != nil {
			return fail()
		}
	}
	zero := bootstrapEvent{}
	plain := func(s bootstrapStep) bool {
		return s.Event == zero && s.Other == zero && s.Session == 0 && s.Error == ""
	}
	pos, polls := 0, 0
	take := func(stage string) (bootstrapStep, bool) {
		if pos >= len(r.History) || r.History[pos].Stage != stage {
			return bootstrapStep{}, false
		}
		s := r.History[pos]
		pos++
		return s, true
	}
	// Stop and event observations share the original 3000-poll allowance.
	stopped := false
	for pos < len(r.History) && r.History[pos].Stage == "stop" {
		s, _ := take("stop")
		polls++
		if !plain(s) {
			return fail()
		}
		if s.Errno == int(syscall.EINTR) {
			if s.Result != -1 || s.Raw != 0 {
				return fail()
			}
			continue
		}
		if s.Errno != 0 {
			return fail()
		}
		if s.Result == 0 && s.Raw == 0 {
			continue
		}
		if s.Result != r.PID || s.Raw != r.StopRaw {
			return fail()
		}
		stopped = true
		break
	}
	if !stopped {
		return fail()
	}
	identity := func() bool {
		s, ok := take("identity")
		return ok && s.Result == r.PID && s.Session == r.PID && s.Errno == 0 && s.Raw == 0 && s.Event == zero && s.Other == zero && s.Error == ""
	}
	if !identity() {
		return fail()
	}
	s, ok := take("register")
	if !ok || s.Result != 1 || s.Errno != 0 || s.Raw != 0 || s.Session != 0 || s.Error != "" || s.Other != zero || s.Event != (bootstrapEvent{Ident: uint64(r.PID), Filter: facts.Filter, Flags: facts.ReceiptFlags, Fflags: facts.ReceiptFflags, TokenMatches: true}) {
		return fail()
	}
	if !identity() {
		return fail()
	}
	s, ok = take("resume")
	if !ok || !plain(s) || s.Result != 0 || s.Errno != 0 || s.Raw != 0 {
		return fail()
	}
	observed := false
	for pos < len(r.History) && r.History[pos].Stage == "event" {
		s, _ = take("event")
		polls++
		if s.Other != zero || s.Raw != 0 || s.Session != 0 || s.Error != "" {
			return fail()
		}
		if s.Errno == int(syscall.EINTR) {
			if s.Result != -1 || s.Event != zero {
				return fail()
			}
			continue
		}
		if s.Errno != 0 {
			return fail()
		}
		if s.Result == 0 && s.Event == zero {
			continue
		}
		if s.Result != 1 || pending || s.Event != r.Event || s.Event.Ident != uint64(r.PID) || !s.Event.TokenMatches || s.Event.Filter != facts.Filter || s.Event.Flags != facts.ExitFlags || s.Event.Fflags != facts.ExitFflags || s.Event.Data < math.MinInt32 || s.Event.Data > math.MaxUint32 || uint32(s.Event.Data) != r.TerminalRaw {
			return fail()
		}
		observed = true
		break
	}
	if pending {
		s, ok = take("execution-bound")
		if !ok || s.Result != int(x.Cause) || s.Error != r.Error || s.Errno != 0 || s.Raw != 0 || s.Session != 0 || s.Event != zero || s.Other != zero {
			return fail()
		}
		if x.Cause == bootstrapExecutionPollCap {
			polls++
		}
	} else if !observed {
		return fail()
	}
	if polls != x.Polls || polls > 3000 && !pending {
		return fail()
	}
	s, ok = take("kill")
	if !ok || !plain(s) || s.Result != 0 || s.Errno != 0 || s.Raw != 0 {
		return fail()
	}
	reaped := false
	for i := 0; i < 500 && pos < len(r.History) && r.History[pos].Stage == "reap"; i++ {
		s, _ = take("reap")
		if !plain(s) {
			return fail()
		}
		if s.Errno == int(syscall.EINTR) {
			if s.Result != -1 || s.Raw != 0 {
				return fail()
			}
			continue
		}
		if s.Errno != 0 {
			return fail()
		}
		if s.Result == 0 && s.Raw == 0 {
			continue
		}
		if s.Result != r.PID || s.Raw != r.TerminalRaw {
			return fail()
		}
		reaped = true
		break
	}
	if !reaped {
		return fail()
	}
	absent := false
	for i := 0; i < 200 && pos < len(r.History) && r.History[pos].Stage == "pid-absence"; i++ {
		pid, pok := take("pid-absence")
		group, gok := take("group-absence")
		valid := func(s bootstrapStep) bool {
			return plain(s) && s.Raw == 0 && (s.Result == 0 && s.Errno == 0 || s.Result == -1 && s.Errno == int(syscall.ESRCH))
		}
		if !pok || !gok || !valid(pid) || !valid(group) {
			return fail()
		}
		if pid.Errno == int(syscall.ESRCH) && group.Errno == int(syscall.ESRCH) {
			absent = true
			break
		}
	}
	if !absent {
		return fail()
	}
	s, ok = take("queue-close")
	if !ok || !plain(s) || s.Result != 0 || s.Errno != 0 || s.Raw != 0 {
		return fail()
	}
	if pos < len(r.History) && r.History[pos].Stage == "release" {
		s, _ = take("release")
		if !plain(s) || s.Result != 0 || s.Errno != 0 || s.Raw != 0 {
			return fail()
		}
	}
	if pos != len(r.History) {
		return fail()
	}
	return bootstrapGoQualificationResult{Matched: true, Pending: pending, Cause: x.Cause, Polls: x.Polls, Elapsed: x.Finished.Sub(x.Start)}, nil
}

// The callback/argv adapters are internal test seams. Native use supplies only
// nativeBootstrapBindings and sealed self-child arguments, with no operator API.
func (q *bootstrapQualification) runQualifiedLocked(ctx context.Context, mode bootstrapMode, facts bootstrapGoQualificationFacts, factory func() (bootstrapOps, error), args func(string, bootstrapMode) []string) (bootstrapReceipt, bootstrapGoQualificationResult, error) {
	if !facts.valid() {
		return bootstrapReceipt{}, bootstrapGoQualificationResult{}, errors.New("missing independent Go qualification facts")
	}
	r, err := q.runEvidenceLocked(ctx, mode, factory, args, true)
	var truncated bool
	r, truncated = boundedBootstrapQualificationReceipt(r)
	if truncated {
		err = errors.Join(err, errors.New("Go qualification evidence truncated"))
	}
	if err != nil {
		return r, bootstrapGoQualificationResult{}, err
	}
	match, err := checkBootstrapGoQualification(mode, r, facts)
	return r, match, err
}

type bootstrapGoQualificationItem struct {
	Mode       bootstrapMode
	Attempted  bool
	Receipt    bootstrapReceipt
	Comparison bootstrapGoQualificationResult
	Error      string // Includes the original expected pending failure.
	Truncated  bool
}
type bootstrapGoQualificationInventory struct {
	Items    [7]bootstrapGoQualificationItem
	Attempts int
	Complete bool   // Diagnostic comparison only; installed/native authority is separate.
	Error    string // Comparison failure; expected pending remains in the item/receipt.
}

func (q *bootstrapQualification) qualifyInventory(ctx context.Context, facts bootstrapGoQualificationFacts, factory func() (bootstrapOps, error), args func(string, bootstrapMode) []string) (out bootstrapGoQualificationInventory, err error) {
	for i, item := range emptyBootstrapInventory().Items {
		out.Items[i].Mode = item.Mode
	}
	fail := func(e error) (bootstrapGoQualificationInventory, error) {
		if e != nil {
			message := e.Error()
			out.Error = strings.Clone(message[:min(len(message), 4097)])
		}
		return out, e
	}
	if !q.mu.TryLock() {
		return fail(errors.New("qualification busy"))
	}
	defer q.mu.Unlock()
	if ctx == nil || factory == nil || !facts.valid() || q.root == nil || q.executable.file == nil {
		return fail(errors.New("unavailable Go qualification inventory inputs"))
	}
	if e := ctx.Err(); e != nil {
		return fail(e)
	}
	q.preparation.mu.Lock()
	e := q.preparation.check()
	used := q.preparation.jobs != 0 || q.preparation.active
	q.preparation.mu.Unlock()
	if e != nil {
		return fail(e)
	}
	if used {
		return fail(errors.New("qualification inventory requires fresh preparation"))
	}
	return collectBootstrapGoQualifications(ctx, facts, func(ctx context.Context, mode bootstrapMode) (bootstrapReceipt, bootstrapGoQualificationResult, error) {
		return q.runQualifiedLocked(ctx, mode, facts, factory, args)
	})
}

// Private model seam; native entry uses only the concrete owner/caller above.
func collectBootstrapGoQualifications(ctx context.Context, facts bootstrapGoQualificationFacts, run func(context.Context, bootstrapMode) (bootstrapReceipt, bootstrapGoQualificationResult, error)) (out bootstrapGoQualificationInventory, err error) {
	for i, item := range emptyBootstrapInventory().Items {
		out.Items[i].Mode = item.Mode
	}
	fail := func(e error) (bootstrapGoQualificationInventory, error) {
		if e != nil {
			message := e.Error()
			out.Error = strings.Clone(message[:min(len(message), 4097)])
		}
		return out, e
	}
	if ctx == nil || run == nil || !facts.valid() {
		return fail(errors.New("missing Go qualification collector inputs"))
	}
	for i := range out.Items {
		item := &out.Items[i]
		if e := ctx.Err(); e != nil {
			return fail(e)
		}
		item.Attempted = true
		out.Attempts++
		r, match, e := run(ctx, item.Mode)
		var truncated bool
		r, truncated = boundedBootstrapQualificationReceipt(r)
		if truncated {
			e = errors.Join(e, errors.New("Go qualification evidence truncated"))
		}
		if e == nil {
			checked, checkError := checkBootstrapGoQualification(item.Mode, r, facts)
			if checkError != nil || checked != match {
				e = errors.Join(checkError, errors.New("Go inventory comparison differs from original evidence"))
			}
		}

		item.Receipt, item.Comparison, item.Error = r, match, r.Error
		item.Truncated = truncated
		e = errors.Join(e, ctx.Err())
		if e != nil {
			item.Comparison.Matched = false
			message := e.Error()
			item.Truncated = item.Truncated || len(message) > 4096
			item.Error = strings.Clone(message[:min(len(message), 4097)])
			return fail(e)
		}
	}
	out.Complete = true
	return out, nil
}
func (q *bootstrapQualification) qualifyNative(ctx context.Context, facts bootstrapGoQualificationFacts) (bootstrapGoQualificationInventory, error) {
	return q.qualifyInventory(ctx, facts, nativeBootstrapBindings, nil)
}

// Bounded retained originals for the typed inventory, including the failed item.
// One overflow byte/row is diagnostic, never accepted comparison evidence.
func boundedBootstrapQualificationReceipt(r bootstrapReceipt) (bootstrapReceipt, bool) {
	truncated := len(r.History) > 4096
	text := func(s string, cap int) string {
		truncated = truncated || len(s) > cap
		return strings.Clone(s[:min(len(s), cap+1)])
	}
	r.Error = text(r.Error, 4096)
	r.Execution.Point = text(r.Execution.Point, 128)
	r.History = append([]bootstrapStep(nil), r.History[:min(len(r.History), 4097)]...)
	for i := range r.History {
		r.History[i].Stage = text(r.History[i].Stage, 128)
		r.History[i].Error = text(r.History[i].Error, 4096)
	}
	return r, truncated
}

// Payload floor only; native export accounting also includes scalars/framing and
// every other stage inside the unchanged whole preparation/export reservation.
func (r bootstrapGoQualificationInventory) retainedPayloadBytes() int64 {
	total := int64(len(r.Error))
	for _, item := range r.Items {
		total += int64(len(item.Error) + len(item.Receipt.Error) + len(item.Receipt.Execution.Point))
		for _, step := range item.Receipt.History {
			total += int64(len(step.Stage) + len(step.Error))
		}
	}
	return total
}

func bootstrapGoReceiptWithinBounds(r bootstrapReceipt) bool {
	if len(r.Error) > 4096 || len(r.Execution.Point) > 128 || len(r.History) > 4096 {
		return false
	}
	for _, s := range r.History {
		if len(s.Stage) > 128 || len(s.Error) > 4096 {
			return false
		}
	}
	return true
}

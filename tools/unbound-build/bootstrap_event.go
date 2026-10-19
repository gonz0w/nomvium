// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Unwired research primitive. A fixed authenticated caller and native binding
// qualification remain prerequisites. This typed evidence is not a wire receipt.
type bootstrapLaunch struct {
	Path, Dir string
	Args      []string
	Files     [3]*os.File
	Guard     func(string) error // Bounded; never waits/reaps. Cleanup authority is separate.
}
type bootstrapEvent struct {
	Ident        uint64
	Filter       int16
	Flags        uint16
	Fflags       uint32
	Data         int64
	TokenMatches bool
}
type bootstrapStep struct {
	Stage         string
	Result, Errno int
	Session       int
	Raw           uint32
	Event         bootstrapEvent
	Other         bootstrapEvent
	Error         string
}
type bootstrapReceipt struct {
	Execution                                              bootstrapExecutionEvidence // Original owner-local bounds/cause, never native authority.
	PID, Group, Session                                    int
	Stopped, Registered, Resumed, Observed                 bool
	StopRaw, TerminalRaw                                   uint32
	Event                                                  bootstrapEvent
	KillAttempted, KillSent, Reaped, Absent, OwnershipLost bool
	EncodedZero                                            bool // Provisional only; never a full signed exit value.
	History                                                []bootstrapStep
	Error                                                  string
}
type bootstrapOps struct {
	identity func(int) (int, int, error)
	wait     func(int, int) (int, uint32, error)
	register func(int) (int, [2]bootstrapEvent, error)
	observe  func() (int, [2]bootstrapEvent, error)
	signal   func(int, syscall.Signal) error
	close    func() error
	now      func() time.Time
	pause    func(time.Duration)
}
type bootstrapOwner struct {
	mu             sync.Mutex
	process        *os.Process
	ops            bootstrapOps
	guard          func(string) error
	deadline, last time.Time
	pid            int // Immutable binding; receipt copies cannot retarget operations.
	result         bootstrapReceipt
	failure        error
	polls          int
	finished       bool
	pendingClean   bool // Only the exact observe bound, with no later owner failure.
}

var errBootstrapBusy = errors.New("concurrent bootstrap owner operation")

func startBootstrapOwner(s bootstrapLaunch, factory func() (bootstrapOps, error)) (*bootstrapOwner, error) {
	if !filepath.IsAbs(s.Path) || !filepath.IsAbs(s.Dir) || len(s.Args) == 0 || s.Args[0] != s.Path || s.Guard == nil || factory == nil {
		return nil, errors.New("invalid internal bootstrap launch")
	}
	for _, f := range s.Files {
		if f == nil {
			return nil, errors.New("bootstrap requires held files")
		}
		if _, e := f.Stat(); e != nil {
			return nil, e
		}
	}
	ops, e := factory()
	if e != nil {
		return nil, e
	}
	if ops.identity == nil || ops.wait == nil || ops.register == nil || ops.observe == nil || ops.signal == nil || ops.close == nil || ops.now == nil || ops.pause == nil {
		if ops.close != nil {
			_ = ops.close()
		}
		return nil, errors.New("incomplete bootstrap bindings")
	}
	now := ops.now()
	if now.IsZero() {
		return nil, errors.Join(errors.New("invalid bootstrap clock"), ops.close())
	}
	c := &bootstrapOwner{ops: ops, guard: s.Guard, deadline: now.Add(30 * time.Second), last: now}
	c.result.Execution.Start, c.result.Execution.Deadline = now, c.deadline
	if e := c.checked(context.Background(), "launch"); e != nil {
		return nil, errors.Join(e, ops.close())
	}
	p, e := os.StartProcess(s.Path, append([]string(nil), s.Args...), &os.ProcAttr{Dir: s.Dir, Env: []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}, Files: s.Files[:], Sys: &syscall.SysProcAttr{Setsid: true}})
	if e != nil {
		return nil, errors.Join(e, ops.close())
	}
	c.process, c.pid, c.result.PID = p, p.Pid, p.Pid
	returned := false
	defer func() {
		if !returned {
			c.fail(errors.New("bootstrap constructor interrupted after birth"))
			_, _ = c.cleanup()
		}
	}()
	// A successful birth always returns its owner even on a late failed guard.
	e = c.fail(c.checked(context.Background(), "launched"))
	returned = true
	return c, e
}
func bootstrapResult(e error) int {
	if e != nil {
		return -1
	}
	return 0
}
func bootstrapErrno(e error) int {
	var n syscall.Errno
	if errors.As(e, &n) {
		return int(n)
	}
	return 0
}
func (c *bootstrapOwner) record(s bootstrapStep) {
	if len(c.result.History) >= 4096 {
		c.fail(errors.New("bootstrap history cap"))
		return
	}
	c.result.History = append(c.result.History, s)
}
func (c *bootstrapOwner) fail(e error) error {
	if e != nil {
		c.pendingClean = false
		c.failure = errors.Join(c.failure, e)
		c.result.Error = c.failure.Error()
	}
	return c.failure
}
func (c *bootstrapOwner) clockCause(until time.Time) (bootstrapRejectionCause, error) {
	now := c.ops.now()
	if now.IsZero() || now.Before(c.last) {
		return bootstrapNoRejection, errors.New("bootstrap monotonic deadline")
	}
	// An expired but normalized observation still advances the last-seen clock.
	// Cleanup must not accept rollback behind that actual failed observation.
	c.last = now
	if !now.Before(until) {
		return bootstrapExecutionDeadline, errors.New("bootstrap monotonic deadline")
	}
	return bootstrapNoRejection, nil
}
func (c *bootstrapOwner) clock(until time.Time) error { _, e := c.clockCause(until); return e }
func (c *bootstrapOwner) checked(ctx context.Context, stage string) error {
	_, e := c.checkedCause(ctx, stage)
	return e
}
func (c *bootstrapOwner) checkedCause(ctx context.Context, stage string) (bootstrapRejectionCause, error) {
	if c.finished || c.result.Reaped || c.result.OwnershipLost {
		return bootstrapNoRejection, errors.New("bootstrap child not reserved")
	}
	if c.failure != nil {
		return bootstrapNoRejection, c.failure
	}
	if ctx == nil {
		return bootstrapNoRejection, errors.New("missing bootstrap context")
	}
	if e := ctx.Err(); e != nil {
		return bootstrapNoRejection, e
	}
	if cause, e := c.clockCause(c.deadline); e != nil {
		return cause, e
	}
	if e := c.guard(stage); e != nil {
		c.record(bootstrapStep{Stage: "guard:" + stage, Result: -1, Errno: bootstrapErrno(e), Error: e.Error()})
		return bootstrapNoRejection, e
	}
	if e := ctx.Err(); e != nil {
		return bootstrapNoRejection, e
	}
	return c.clockCause(c.deadline)
}
func (c *bootstrapOwner) rejectExecution(cause bootstrapRejectionCause, point string, e error) error {
	clean := c.failure == nil && cause != bootstrapNoRejection && !c.result.Observed
	c.fail(e)
	if clean {
		c.result.Execution.Cause, c.result.Execution.Point, c.result.Execution.FailureAt = cause, point, c.last
		failure := c.failure
		c.record(bootstrapStep{Stage: "execution-bound", Result: int(cause), Error: e.Error()})
		c.pendingClean = c.failure == failure // A history-cap failure must not acquire the exception.
	}
	return c.failure
}
func (c *bootstrapOwner) poll() error {
	c.polls++
	if c.polls > 3000 {
		return errors.New("bootstrap execution poll cap")
	}
	return nil
}
func (c *bootstrapOwner) identity() error {
	g, s, e := c.ops.identity(c.pid)
	c.record(bootstrapStep{Stage: "identity", Result: g, Session: s, Errno: bootstrapErrno(e)})
	if e != nil {
		return e
	}
	if c.pid < 2 || g != c.pid || s != c.pid || c.pid == os.Getpid() || g == syscall.Getpgrp() {
		c.result.OwnershipLost = true
		return errors.New("bootstrap private group/session mismatch")
	}
	c.result.Group, c.result.Session = g, s
	return nil
}

// Caller holds c.mu. Completion owners use only this stop/identity portion;
// bootstrap owners additionally register their queue before authorized resume.
func (c *bootstrapOwner) prepareStopLocked(ctx context.Context) error {
	if c.finished {
		return errors.New("bootstrap prepare after cleanup")
	}
	if c.result.Stopped || c.result.Registered || c.result.Resumed {
		return c.fail(errors.New("duplicate bootstrap prepare"))
	}
	for {
		if e := c.checked(ctx, "stop-before"); e != nil {
			return c.fail(e)
		}
		if e := c.poll(); e != nil {
			return c.fail(e)
		}
		p, raw, e := c.ops.wait(c.pid, syscall.WNOHANG|syscall.WUNTRACED)
		c.record(bootstrapStep{Stage: "stop", Result: p, Raw: raw, Errno: bootstrapErrno(e)})
		if errors.Is(e, syscall.ECHILD) || e == nil && p != 0 && p != c.pid {
			c.result.OwnershipLost = true
			return c.fail(errors.New("lost bootstrap stop ownership"))
		}
		if e != nil && !errors.Is(e, syscall.EINTR) {
			return c.fail(e)
		}
		if e == nil && p == c.pid {
			status := syscall.WaitStatus(raw)
			if status.Exited() || status.Signaled() {
				c.result.TerminalRaw = raw
				c.result.Reaped = true
				return c.fail(errors.New("bootstrap terminated before SIGSTOP"))
			}
			c.result.StopRaw = raw
			if raw&0xff != 0x7f || raw&0xffff0000 != 0 || raw>>8 != uint32(syscall.SIGSTOP) {
				return c.fail(errors.New("wrong bootstrap stop"))
			}
			c.result.Stopped = true
			break
		}
		if e := c.checked(ctx, "stop-after"); e != nil {
			return c.fail(e)
		}
		c.ops.pause(10 * time.Millisecond)
	}
	if e := c.checked(ctx, "stop-after"); e != nil {
		return c.fail(e)
	}
	if e := c.checked(ctx, "identity-before"); e != nil {
		return c.fail(e)
	}
	if e := c.identity(); e != nil {
		return c.fail(e)
	}
	if e := c.checked(ctx, "identity-after"); e != nil {
		return c.fail(e)
	}
	return nil
}
func (c *bootstrapOwner) prepare(ctx context.Context) error {
	if !c.mu.TryLock() {
		return errBootstrapBusy
	}
	defer c.mu.Unlock()
	if e := c.prepareStopLocked(ctx); e != nil {
		return e
	}
	if e := c.checked(ctx, "register-before"); e != nil {
		return c.fail(e)
	}
	n, batch, e := c.ops.register(c.pid)
	v := batch[0]
	c.record(bootstrapStep{Stage: "register", Result: n, Event: v, Other: batch[1], Errno: bootstrapErrno(e)})
	if e != nil {
		return c.fail(e)
	}
	if n != 1 {
		return c.fail(errors.New("bootstrap registration count"))
	}
	if e := c.checked(ctx, "register-after"); e != nil {
		return c.fail(e)
	}
	c.result.Registered = true
	return nil
}
func (c *bootstrapOwner) resume(ctx context.Context, authorize func(int) error) error {
	if !c.mu.TryLock() {
		return errBootstrapBusy
	}
	defer c.mu.Unlock()
	if c.finished {
		return errors.New("bootstrap resume after cleanup")
	}
	if !c.result.Registered || !c.result.Stopped || c.result.Resumed || authorize == nil {
		return c.fail(errors.New("unauthorized/reordered bootstrap resume"))
	}
	if e := c.checked(ctx, "authorize-before"); e != nil {
		return c.fail(e)
	}
	if e := authorize(c.pid); e != nil {
		return c.fail(e)
	}
	if e := c.checked(ctx, "resume-before"); e != nil {
		return c.fail(e)
	}
	if e := c.identity(); e != nil {
		return c.fail(e)
	}
	if e := c.checked(ctx, "resume-identity-after"); e != nil {
		return c.fail(e)
	}
	e := c.ops.signal(c.pid, syscall.SIGCONT)
	c.record(bootstrapStep{Stage: "resume", Result: bootstrapResult(e), Errno: bootstrapErrno(e)})
	if e != nil {
		return c.fail(e)
	}
	c.result.Resumed = true
	return c.fail(c.checked(ctx, "resume-after"))
}
func (c *bootstrapOwner) observe(ctx context.Context) error {
	if !c.mu.TryLock() {
		return errBootstrapBusy
	}
	defer c.mu.Unlock()
	if c.finished {
		return errors.New("bootstrap observe after cleanup")
	}
	if !c.result.Resumed || c.result.Observed {
		return c.fail(errors.New("reordered/duplicate bootstrap event"))
	}
	for {
		if cause, e := c.checkedCause(ctx, "event-before"); e != nil {
			return c.rejectExecution(cause, "event-before", e)
		}
		if e := c.poll(); e != nil {
			return c.rejectExecution(bootstrapExecutionPollCap, "event-poll", e)
		}
		n, batch, e := c.ops.observe()
		v := batch[0]
		c.record(bootstrapStep{Stage: "event", Result: n, Event: v, Other: batch[1], Errno: bootstrapErrno(e)})
		if e != nil && !errors.Is(e, syscall.EINTR) {
			return c.fail(e)
		}
		if e == nil && n != 0 {
			if n != 1 || v.Ident != uint64(c.pid) || !v.TokenMatches || v.Data < math.MinInt32 || v.Data > math.MaxUint32 {
				return c.fail(errors.New("invalid bootstrap event binding/data"))
			}
			raw := uint32(v.Data)
			s := syscall.WaitStatus(raw)
			if !s.Exited() && !s.Signaled() {
				return c.fail(errors.New("nonterminal bootstrap event"))
			}
			c.result.Event = v
			c.result.Observed = true
			return c.fail(c.checked(ctx, "event-after"))
		}
		if cause, e := c.checkedCause(ctx, "event-after"); e != nil {
			return c.rejectExecution(cause, "event-after", e)
		}
		c.ops.pause(10 * time.Millisecond)
	}
}
func (c *bootstrapOwner) snapshot() bootstrapReceipt {
	r := c.result
	r.History = append([]bootstrapStep(nil), r.History...)
	return r
}
func (c *bootstrapOwner) cleanup() (bootstrapReceipt, error) {
	if !c.mu.TryLock() {
		return bootstrapReceipt{}, errBootstrapBusy
	}
	defer c.mu.Unlock()
	if c.finished {
		return c.snapshot(), c.failure
	}
	returned := false
	closeAttempted, releaseAttempted := false, false
	defer func() {
		if !returned {
			// An interrupted reservation cannot authorize a signal or another wait.
			// Retain the failure; independent fixture guardians provide the portable
			// hard bound, never permission for native admission after lost authority.
			if !c.result.Reaped {
				c.result.OwnershipLost = true
			}
			c.fail(errors.New("bootstrap cleanup callback interrupted; acceptance unproven"))
			c.finished = true
			if c.process != nil && !releaseAttempted {
				releaseAttempted = true
				defer c.process.Release()
			}
			if !closeAttempted {
				closeAttempted = true
				_ = c.ops.close()
			}
		}
	}()
	cleanupUntil := c.ops.now().Add(7 * time.Second)
	if !c.result.Reaped && !c.result.OwnershipLost {
		// This separate guard must positively retain sole wait/group authority even
		// after a namespace/auth/deadline failure. Failure forbids target mutation.
		if e := c.clock(cleanupUntil); e != nil {
			c.result.OwnershipLost = true
			c.fail(e)
		}
		if !c.result.OwnershipLost {
			if e := c.guard("cleanup-reservation"); e != nil {
				c.record(bootstrapStep{Stage: "guard:cleanup-reservation", Result: -1, Errno: bootstrapErrno(e), Error: e.Error()})
				c.result.OwnershipLost = true
				c.fail(e)
			}
		}
		if !c.result.OwnershipLost && c.result.Group == 0 {
			if e := c.identity(); e != nil {
				c.result.OwnershipLost = true
				c.fail(e)
			}
		}
		if !c.result.OwnershipLost {
			if e := c.clock(cleanupUntil); e != nil {
				c.result.OwnershipLost = true
				c.fail(e)
			}
		}
		if !c.result.OwnershipLost {
			c.result.KillAttempted = true
			e := c.ops.signal(-c.pid, syscall.SIGKILL)
			c.record(bootstrapStep{Stage: "kill", Result: bootstrapResult(e), Errno: bootstrapErrno(e)})
			c.result.KillSent = e == nil
			c.fail(e) // No zombie EPERM exception or failed signal promotion.
			until := c.ops.now().Add(5 * time.Second)
			if cleanupUntil.Before(until) {
				until = cleanupUntil
			}
			for i := 0; i < 500; i++ {
				if e := c.clock(until); e != nil {
					c.fail(e)
					break
				}
				if e := c.guard("reap-reservation"); e != nil {
					c.record(bootstrapStep{Stage: "guard:reap-reservation", Result: -1, Errno: bootstrapErrno(e), Error: e.Error()})
					c.result.OwnershipLost = true
					c.fail(e)
					break
				}
				if e := c.clock(until); e != nil {
					c.fail(e)
					break
				}
				p, raw, e := c.ops.wait(c.pid, syscall.WNOHANG)
				c.record(bootstrapStep{Stage: "reap", Result: p, Raw: raw, Errno: bootstrapErrno(e)})
				if errors.Is(e, syscall.ECHILD) || e == nil && p != 0 && p != c.pid {
					c.result.OwnershipLost = true
					c.fail(errors.New("lost bootstrap terminal ownership"))
					break
				}
				if e != nil && !errors.Is(e, syscall.EINTR) {
					c.fail(e)
					break
				}
				if e == nil && p == c.pid {
					c.result.TerminalRaw = raw
					s := syscall.WaitStatus(raw)
					if !s.Exited() && !s.Signaled() {
						c.result.OwnershipLost = true
						c.fail(errors.New("nonterminal bootstrap reap"))
					} else {
						c.result.Reaped = true
					}
					c.fail(c.clock(until)) // A late actual reap stays reaped, but cannot pass.
					break
				}
				if e := c.clock(until); e != nil {
					c.fail(e)
					break
				}
				c.ops.pause(10 * time.Millisecond)
			}
		}
	}
	if c.result.Reaped {
		until := c.ops.now().Add(2 * time.Second)
		if cleanupUntil.Before(until) {
			until = cleanupUntil
		}
		for i := 0; i < 200; i++ {
			if e := c.clock(until); e != nil {
				c.fail(e)
				break
			}
			pe := c.ops.signal(c.pid, 0)
			ge := c.ops.signal(-c.pid, 0)
			c.record(bootstrapStep{Stage: "pid-absence", Result: bootstrapResult(pe), Errno: bootstrapErrno(pe)})
			c.record(bootstrapStep{Stage: "group-absence", Result: bootstrapResult(ge), Errno: bootstrapErrno(ge)})
			if errors.Is(pe, syscall.ESRCH) && errors.Is(ge, syscall.ESRCH) {
				c.result.Absent = true
				c.fail(c.clock(until)) // Preserve late absence, but reject admission.
				break
			}
			c.ops.pause(10 * time.Millisecond)
		}
	}
	if !c.result.Reaped || !c.result.Absent {
		c.fail(fmt.Errorf("unproven bootstrap cleanup: reaped=%t absent=%t", c.result.Reaped, c.result.Absent))
	}
	if c.result.Observed && c.result.Reaped && uint32(c.result.Event.Data) != c.result.TerminalRaw {
		c.fail(errors.New("bootstrap event/reap raw mismatch"))
	}
	closeAttempted = true
	closeError := c.ops.close()
	c.record(bootstrapStep{Stage: "queue-close", Result: bootstrapResult(closeError), Errno: bootstrapErrno(closeError)})
	c.fail(closeError)
	if c.process != nil {
		releaseAttempted = true
		releaseError := c.process.Release()
		c.record(bootstrapStep{Stage: "release", Result: bootstrapResult(releaseError), Errno: bootstrapErrno(releaseError)})
		c.fail(releaseError)
	}
	c.fail(c.clock(cleanupUntil))
	c.result.EncodedZero = c.failure == nil && c.result.Stopped && c.result.Registered && c.result.Resumed && c.result.Observed && c.result.KillSent && c.result.Reaped && c.result.Absent && c.result.TerminalRaw == 0
	c.result.Execution.Finished, c.result.Execution.Polls, c.result.Execution.CleanRejection = c.last, c.polls, c.pendingClean
	c.finished = true
	returned = true
	return c.snapshot(), c.failure
}

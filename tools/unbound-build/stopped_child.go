// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Internal research primitive only: no caller-supplied PID, no native CLI and no
// exec.Cmd.Wait. A future fixed native constructor must authenticate these inputs
// and provide bounded identity/namespace/descriptor guards before using it.
type stoppedLaunch struct {
	Path, Dir string
	Args      []string
	Files     [3]*os.File
	Guard     func() error
}

type stoppedReceipt struct {
	PID, StopSignal, Exit, Signal int
	StopStatus, TerminalStatus    uint32
	Stopped, Resumed              bool
	GroupKillSent                 bool
	GroupSignalErrno              int
	Reaped, GroupAbsent           bool
	OwnershipLost                 bool
	Error                         string
}

type stoppedCleanup struct {
	BeforeReap func(int) error
	Terminal   func(int) (bool, error) // Independent observation without consuming wait status.
}

type stoppedChild struct {
	mu       sync.Mutex // TryLock rejects concurrent/reentrant use instead of waiting.
	process  *os.Process
	guard    func() error
	deadline time.Time
	result   stoppedReceipt
	failure  error
	finished bool
}

var errStoppedBusy = errors.New("concurrent stopped-child operation")

func startStoppedChild(spec stoppedLaunch) (*stoppedChild, error) {
	if !filepath.IsAbs(spec.Path) || !filepath.IsAbs(spec.Dir) || len(spec.Args) == 0 || spec.Args[0] != spec.Path || spec.Guard == nil {
		return nil, errors.New("invalid internal stopped-child launch")
	}
	for _, f := range spec.Files {
		if f == nil {
			return nil, errors.New("stopped-child requires three held files")
		}
		if _, e := f.Stat(); e != nil {
			return nil, e
		}
	}
	if e := spec.Guard(); e != nil {
		return nil, e
	}
	c := &stoppedChild{guard: spec.Guard, deadline: time.Now().Add(10 * time.Second), result: stoppedReceipt{Exit: -1}}
	p, e := os.StartProcess(spec.Path, append([]string(nil), spec.Args...), &os.ProcAttr{
		Dir: spec.Dir, Env: []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"},
		Files: spec.Files[:], Sys: &syscall.SysProcAttr{Setsid: true},
	})
	if e != nil {
		return nil, e
	}
	c.process, c.result.PID = p, p.Pid
	returned := false
	defer func() {
		if !returned {
			_, _ = c.cleanup(stoppedCleanup{})
		}
	}()
	// Once started, always return the owned object, including a late guard error.
	// The caller must complete Cleanup even when construction reports failure.
	e = c.fail(c.guard())
	returned = true
	return c, e
}

func (c *stoppedChild) fail(e error) error {
	if e != nil {
		c.failure = errors.Join(c.failure, e)
		c.result.Error = c.failure.Error()
	}
	return c.failure
}

func (c *stoppedChild) live() error {
	if c.result.Reaped || c.result.OwnershipLost || c.finished {
		return errors.New("stopped child no longer reserved")
	}
	return nil
}

func (c *stoppedChild) checked(ctx context.Context) error {
	if e := c.live(); e != nil {
		return e
	}
	if c.failure != nil {
		return c.failure
	}
	if ctx == nil {
		return errors.New("missing stopped-child context")
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if !time.Now().Before(c.deadline) {
		return errors.New("stopped-child startup deadline")
	}
	if e := c.guard(); e != nil {
		return e
	}
	// Guards are trusted bounded callbacks, not cancellable goroutines. Recheck
	// deadlines after they return; a late authorization must never send SIGCONT.
	if e := ctx.Err(); e != nil {
		return e
	}
	if !time.Now().Before(c.deadline) {
		return errors.New("stopped-child startup deadline")
	}
	return nil
}

func (c *stoppedChild) terminal(status syscall.WaitStatus) {
	c.result.TerminalStatus = uint32(status)
	c.result.Reaped = true
	if status.Exited() {
		c.result.Exit = status.ExitStatus()
	} else if status.Signaled() {
		c.result.Signal = int(status.Signal())
	}
	c.fail(c.process.Release()) // Release a handle only; never another wait/signal.
}

// Poll only this direct child. WUNTRACED observes a stop without reaping it;
// terminal status is different and irreversibly releases the PID reservation.
func (c *stoppedChild) waitStopped(ctx context.Context) error {
	if !c.mu.TryLock() {
		return errStoppedBusy
	}
	defer c.mu.Unlock()
	if c.finished {
		return errors.Join(c.failure, errors.New("stopped-child wait after cleanup"))
	}
	if c.result.Stopped || c.result.Resumed {
		return c.fail(errors.New("duplicate stopped-child wait"))
	}
	for {
		if e := c.checked(ctx); e != nil {
			return c.fail(e)
		}
		var status syscall.WaitStatus
		pid, e := syscall.Wait4(c.result.PID, &status, syscall.WNOHANG|syscall.WUNTRACED, nil)
		if errors.Is(e, syscall.ECHILD) {
			c.result.OwnershipLost = true
			return c.fail(e)
		}
		if e != nil && !errors.Is(e, syscall.EINTR) {
			return c.fail(e)
		}
		if e == nil && pid != 0 {
			if pid != c.result.PID {
				c.result.OwnershipLost = true
				return c.fail(errors.New("foreign stopped-child wait status"))
			}
			if status.Exited() || status.Signaled() {
				c.terminal(status)
				return c.fail(errors.New("child terminated before owned SIGSTOP"))
			}
			c.result.StopStatus = uint32(status)
			// The pinned Go BSD helper classifies SIGSTOP as Continued. This
			// waiter never requests WCONTINUED: accept only the actual narrow
			// stop encoding returned by WUNTRACED, retaining the raw status.
			if uint32(status)&0xff != 0x7f || uint32(status)&0xffff0000 != 0 {
				return c.fail(errors.New("unexpected stopped-child wait status"))
			}
			c.result.StopSignal = int(uint32(status) >> 8)
			if c.result.StopSignal != int(syscall.SIGSTOP) {
				return c.fail(errors.New("wrong stopped-child signal"))
			}
			c.result.Stopped = true
			return c.fail(c.checked(ctx))
		}
		select {
		case <-ctx.Done():
			return c.fail(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Authorization must verify the currently stopped reduced PID/thread, executable,
// held descriptor route and actual collector attachment; the portable primitive
// does not supply synthetic native admission. Successful kill is a sent signal,
// not proof the child resumed or emitted a complete resource snapshot.
func (c *stoppedChild) resume(ctx context.Context, authorize func(int) error) error {
	if !c.mu.TryLock() {
		return errStoppedBusy
	}
	defer c.mu.Unlock()
	if c.finished {
		return errors.Join(c.failure, errors.New("stopped-child resume after cleanup"))
	}
	if !c.result.Stopped || c.result.Resumed || authorize == nil {
		return c.fail(errors.New("unauthorized/reordered stopped-child resume"))
	}
	if e := c.checked(ctx); e != nil {
		return c.fail(e)
	}
	if e := authorize(c.result.PID); e != nil {
		return c.fail(e)
	}
	if e := c.checked(ctx); e != nil {
		return c.fail(e)
	}
	if e := syscall.Kill(c.result.PID, syscall.SIGCONT); e != nil {
		return c.fail(e)
	}
	c.result.Resumed = true
	return nil
}

// Cleanup has independent fixed 5-second reap / 2-second absence bounds even if
// startup was cancelled. A beforeReap callback clears owned collection while the
// leader is reserved. It is skipped after early terminal status/ownership loss.
// No signals or callbacks follow a terminal Wait4; repeated cleanup is read-only.
func (c *stoppedChild) cleanup(hooks stoppedCleanup) (out stoppedReceipt, err error) {
	if !c.mu.TryLock() {
		return stoppedReceipt{}, errStoppedBusy
	}
	defer c.mu.Unlock()
	if c.finished {
		return c.result, c.failure
	}
	witnessedTerminal := false
	callbacksCompleted := false
	defer func() {
		if !callbacksCompleted {
			c.fail(errors.New("stopped-child cleanup callback interrupted"))
		}
		c.cleanupReserved(witnessedTerminal)
		out, err = c.result, c.failure
	}()
	if c.result.OwnershipLost {
		// No guard or callback may borrow a lost reservation.
	} else if !c.result.Reaped {
		c.fail(c.guard())
		if hooks.Terminal != nil {
			witness, e := hooks.Terminal(c.result.PID)
			witnessedTerminal = witness && e == nil
			c.fail(e)
		}
		if hooks.BeforeReap != nil {
			c.fail(hooks.BeforeReap(c.result.PID))
		}
	}
	callbacksCompleted = true
	return c.result, c.failure
}

// No callbacks here: observer failures, panic and Goexit cannot skip the sole
// terminal wait. The mutex remains held until this independently deferred core
// finishes. No positive signal follows a consumed wait/ownership loss.
func (c *stoppedChild) cleanupReserved(witnessedTerminal bool) {
	var groupSignalError error
	if !c.result.Reaped && (c.process == nil || c.result.PID < 2 || c.process.Pid != c.result.PID) {
		c.result.OwnershipLost = true
		c.fail(errors.New("changed or missing stopped-child binding"))
	}
	if c.result.OwnershipLost {
		c.fail(errors.New("unproven child reservation/reap; cleanup cannot mutate PID"))
		if c.process != nil {
			c.fail(c.process.Release())
		}
	} else if !c.result.Reaped {
		// The positive direct-child PID remains reserved until the one wait below.
		// Setsid at launch established the group; no adopted/group-wide target API.
		e := syscall.Kill(-c.result.PID, syscall.SIGKILL)
		groupSignalError = e
		if e == nil {
			c.result.GroupKillSent = true
		} else {
			var errno syscall.Errno
			if errors.As(e, &errno) {
				c.result.GroupSignalErrno = int(errno)
			}
		}
		// A zombie-only group may reject the signal on Darwin. Preserve errno;
		// admit it only with actual terminal status and independently absent group.
		until := time.Now().Add(5 * time.Second)
		for {
			var status syscall.WaitStatus
			pid, we := syscall.Wait4(c.result.PID, &status, syscall.WNOHANG, nil)
			if we == nil && pid == c.result.PID && (status.Exited() || status.Signaled()) {
				c.terminal(status)
				break
			}
			if errors.Is(we, syscall.ECHILD) || we == nil && pid != 0 && pid != c.result.PID {
				c.result.OwnershipLost = true
				c.fail(errors.New("lost exclusive wait ownership during cleanup"))
				c.fail(c.process.Release())
				break
			}
			if we != nil && !errors.Is(we, syscall.EINTR) {
				c.fail(we)
				break
			}
			if !time.Now().Before(until) {
				c.fail(errors.New("unproven stopped-child reap"))
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if c.result.Reaped {
		until := time.Now().Add(2 * time.Second)
		for {
			if errors.Is(syscall.Kill(c.result.PID, 0), syscall.ESRCH) && errors.Is(syscall.Kill(-c.result.PID, 0), syscall.ESRCH) {
				c.result.GroupAbsent = true
				break
			}
			if !time.Now().Before(until) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if groupSignalError != nil && !errors.Is(groupSignalError, syscall.ESRCH) && !(errors.Is(groupSignalError, syscall.EPERM) && witnessedTerminal && c.result.Reaped && c.result.GroupAbsent) {
		c.fail(groupSignalError)
	}
	if !c.result.Reaped || !c.result.GroupAbsent {
		c.fail(fmt.Errorf("unproven stopped-child cleanup: reaped=%t absent=%t", c.result.Reaped, c.result.GroupAbsent))
	}
	c.finished = true
}

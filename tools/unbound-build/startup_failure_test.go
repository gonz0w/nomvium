// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

func TestStartupFailureOwnedInterruptionLifecycle(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0755); e != nil {
		t.Fatal(e)
	}
	log, e := os.OpenFile(filepath.Join(root, "off.stderr"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd := portableStartupCommand(t, "grace", true)
	cmd.Stderr, cmd.SysProcAttr = log, &syscall.SysProcAttr{Setsid: true}
	f := &traceFixture{cmd: cmd, log: log, tick: time.Now()}
	var capture startupFailureCapture
	var trigger startupFailureTrigger
	var events []string
	ready := func(pid int) (bool, startupObservation, error) {
		b, e := readStartupLog(log.Name())
		return bytes.Contains(b, []byte("started\n")), startupObservation{}, e
	}
	hooks := startupLifecycle{
		Started: func() error {
			arm := startupArm{Name: "traced-off", Binary: "/fixture/unbound", Present: true, Value: "off", Mode: udpprobe.Disabled}
			c, e := newStartupTrace(cmd, arm, root, log, 59, 59, func(pid int) (traceSnapshot, error) { return f.snapshot(pid), nil })
			if e != nil {
				return e
			}
			f.collector = c
			c.now = func() time.Time { return f.tick }
			c.run = func(args []string) traceHelperReceipt {
				if cmd.ProcessState != nil {
					t.Error("helper after reap")
				}
				events = append(events, args[0]+" "+args[1])
				r := f.run(args)
				if args[0] == "/usr/bin/kdump" {
					r.Stdout = []byte(fmt.Sprintf(" %d/456 unbound 1791600000.000001 RET poll -1 errno 4\n", cmd.Process.Pid))
				}
				return r
			}
			if e = c.Attach(); e != nil {
				return e
			}
			trigger, e = c.TriggerFailure(failureInterruption)
			return e
		},
		Terminal: func() error { t.Error("interruption reached normal Finish"); return errors.New("wrong terminal path") },
		Abort: func(cause error) error {
			if cmd.ProcessState != nil {
				t.Error("abort after reap")
			}
			if f.collector == nil {
				return cause
			}
			capture = f.collector.AbortFailure(cause)
			return errors.New(capture.Trace.Error)
		},
	}
	out := startupChild(cmd, log.Name(), false, 2*time.Second, func() error { return nil }, hostState, ready, hooks)
	if !out.Started || !out.Reaped || !out.GroupAbsent || out.Exit != -1 || out.Signal != int(syscall.SIGKILL) || !strings.Contains(out.Error, errFailureInterruption.Error()) {
		t.Fatal(out)
	}
	if bytes.Contains(out.Stderr, []byte("stopped")) {
		t.Fatal("normal SIGTERM reached child")
	}
	if !trigger.AttachmentCompleted || !trigger.SignalSent || !trigger.Triggered || trigger.Signal != int(syscall.SIGKILL) || trigger.PID != out.PID {
		t.Fatal(trigger)
	}
	assertTraceFailure(t, capture.Trace)
	if !capture.Trace.Cleared || !capture.RawComplete || !capture.StderrComplete || !capture.DecodeAttempted || !capture.DecodedComplete || !bytes.Equal(capture.Stderr, out.Stderr) {
		t.Fatal(capture)
	}
	if fmt.Sprint(events) != fmt.Sprint([]string{"/usr/bin/ktrace -a", "/usr/bin/ktrace -c", "/usr/bin/kdump -H"}) {
		t.Fatal(events)
	}
	if _, e := udpprobe.CheckControlSummary(out.Stderr, udpprobe.Disabled); e == nil {
		t.Fatal("incomplete failure accepted as normal summary")
	}
}

func TestStartupFailureActualSignalAndNormalJSON(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		t.Run(sig.String(), func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "stderr")
			f, e := os.OpenFile(log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			cmd := portableStartupCommand(t, "started", true)
			cmd.Stderr = f
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			ready := func(pid int) (bool, startupObservation, error) {
				b, e := readStartupLog(log)
				return bytes.Contains(b, []byte("started")), startupObservation{}, e
			}
			out := startupChild(cmd, log, false, 2*time.Second, func() error { return nil }, hostState, ready, startupLifecycle{Started: func() error {
				original := errors.New("original fixture failure")
				if err := cmd.Process.Signal(sig); err != nil {
					return errors.Join(original, err)
				}
				// Observe terminal state without consuming the sole wait before returning
				// the intended failure. Otherwise cleanup SIGKILL races the signal under test.
				until := time.Now().Add(time.Second)
				for {
					state, err := hostState(cmd.Process.Pid)
					if err != nil {
						return errors.Join(original, err)
					}
					if strings.HasPrefix(state, "Z") {
						return original
					}
					if !time.Now().Before(until) {
						return errors.Join(original, errors.New("signal fixture terminal deadline"))
					}
					time.Sleep(10 * time.Millisecond)
				}
			}})
			if out.Signal != int(sig) || out.Exit != -1 || !out.Reaped || !out.GroupAbsent || !strings.Contains(out.Error, "original fixture failure") {
				t.Fatal(out)
			}
		})
	}
	b, e := json.Marshal(startupResult{Exit: 0})
	if e != nil || bytes.Contains(b, []byte(`"Signal"`)) {
		t.Fatal("normal receipt shape changed", string(b), e)
	}
}

func rawFailureFixture(t *testing.T, size int64) (*traceFixture, startupFailureTrigger, error) {
	t.Helper()
	f := newTraceFixture(t, udpprobe.Enabled)
	c := f.collector
	if e := c.Attach(); e != nil {
		t.Fatal(e)
	}
	if e := os.Truncate(c.raw, size); e != nil {
		t.Fatal(e)
	}
	if e := c.Guard(); e != nil {
		t.Fatal("normal threshold reduced before activation", e)
	}
	r, e := c.TriggerFailure(failureRawGuard)
	return f, r, e
}

func TestStartupFailureRawThresholdObservedAndBounded(t *testing.T) {
	for _, size := range []int64{63, 64, 65, 4096} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			start := time.Now()
			f, r, e := rawFailureFixture(t, size)
			if e == nil || !r.AttachmentCompleted || r.Threshold != 64 || r.SignalSent || f.cmd.ProcessState != nil {
				t.Fatal(r, e)
			}
			if size < 64 {
				if r.Triggered || errors.Is(e, errFailureRawGuard) || !strings.Contains(e.Error(), "not observed within one second") || time.Since(start) > 2*time.Second {
					t.Fatal(r, e)
				}
			} else if !r.Triggered || r.ObservedRawBytes != size || !errors.Is(e, errFailureRawGuard) {
				t.Fatal(r, e)
			}
			if e := f.collector.failureRetentionCheck(); e != nil {
				t.Fatal("tiny rejection replayed by retention guard", e)
			}
			out := f.collector.AbortFailure(e)
			assertTraceFailure(t, out.Trace)
			if !out.Trace.Cleared || !out.RawComplete || out.RawObservedBytes != size || len(out.Trace.Raw) != int(size) || !out.DecodedComplete {
				t.Fatal(out)
			}
			calls := len(f.calls)
			again := f.collector.AbortFailure(errors.New("later cause"))
			if len(f.calls) != calls || again.Trace.Error != out.Trace.Error {
				t.Fatal("cleanup not idempotent")
			}
		})
	}
}

func TestStartupFailureRejectsEarlyWrongAndUnownedTriggers(t *testing.T) {
	for _, name := range []string{"before attach", "failed attach", "wrong mode", "unknown profile", "terminal", "changed PID", "changed namespace", "prior failure", "expired", "repeated"} {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Disabled)
			c := f.collector
			profile := failureInterruption
			if name == "failed attach" {
				base := c.observe
				c.observe = func(pid int) (traceSnapshot, error) {
					s, e := base(pid)
					if f.attached {
						s.Threads = strings.ReplaceAll(s.Threads, "456", "457")
					}
					return s, e
				}
			}
			if name != "before attach" {
				e := c.Attach()
				if name != "failed attach" && e != nil {
					t.Fatal(e)
				}
				if name == "failed attach" && e == nil {
					t.Fatal("wrong TID accepted")
				}
			}
			switch name {
			case "wrong mode":
				profile = failureRawGuard
			case "unknown profile":
				profile = "operator supplied"
			case "terminal":
				base := c.observe
				c.observe = func(pid int) (traceSnapshot, error) {
					s, e := base(pid)
					s.Observation.Identity = strings.TrimSuffix(s.Observation.Identity, " S") + " Z"
					return s, e
				}
			case "changed PID":
				c.receipt.PID++
			case "changed namespace":
				if e := os.Chmod(c.raw, 0644); e != nil {
					t.Fatal(e)
				}
			case "prior failure":
				c.fail(errors.New("prior unrelated failure"))
			case "expired":
				f.tick = f.tick.Add(traceBudget)
			case "repeated":
				r, e := c.TriggerFailure(profile)
				if !r.Triggered || !errors.Is(e, errFailureInterruption) {
					t.Fatal(r, e)
				}
			}
			r, e := c.TriggerFailure(profile)
			if e == nil || r.Triggered || r.SignalSent {
				t.Fatal("bad trigger accepted", r, e)
			}
			if name != "repeated" {
				state, e := hostState(f.cmd.Process.Pid)
				if e != nil || strings.HasPrefix(state, "Z") {
					t.Fatal("rejected trigger signalled child", state, e)
				}
			}
		})
	}
}

func TestStartupFailureRejectsFailedSignal(t *testing.T) {
	f := newTraceFixture(t, udpprobe.Disabled)
	c := f.collector
	if e := c.Attach(); e != nil {
		t.Fatal(e)
	}
	// A completed sole wait invalidates the owned target despite synthetic
	// metadata. Rejection must precede any further positive signal.
	if e := f.cmd.Process.Signal(syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	_ = f.cmd.Wait()
	r, e := c.TriggerFailure(failureInterruption)
	if e == nil || r.SignalSent || r.Triggered || r.Cause == errFailureInterruption.Error() {
		t.Fatal(r, e)
	}
}

func TestStartupFailureCapturePreservesErrorsEmptyAndDrift(t *testing.T) {
	for _, name := range []string{"empty decode", "decoder error", "raw drift", "clear error", "expired decode", "missing runner", "missing decoder runner", "stderr bound", "raw cap", "namespace drift"} {
		t.Run(name, func(t *testing.T) {
			f, _, cause := rawFailureFixture(t, 64)
			c := f.collector
			base := c.run
			c.run = func(args []string) traceHelperReceipt {
				if f.cmd.ProcessState != nil {
					t.Error("failure helper after Wait")
				}
				r := base(args)
				if args[0] == "/usr/bin/kdump" {
					if !c.receipt.Cleared {
						t.Error("decoded before clear")
					}
					r.Stdout = []byte("partial original syscall output")
					if name == "empty decode" {
						r.Stdout = []byte{}
					}
					if name == "decoder error" {
						r.Exit = 1
						r.Error = "original decoder failure"
					}
					if name == "raw drift" {
						if e := os.WriteFile(c.raw, []byte("changed original"), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
				if name == "clear error" && args[0] == "/usr/bin/ktrace" && args[1] == "-c" {
					r.Exit = 1
					r.Error = "original clear failure"
				}
				if name == "missing decoder runner" && args[0] == "/usr/bin/ktrace" && args[1] == "-c" {
					c.run = nil
				}
				return r
			}
			switch name {
			case "expired decode":
				f.tick = f.tick.Add(traceBudget)
			case "missing runner":
				c.run = nil
			case "stderr bound":
				if e := os.Truncate(f.log.Name(), udpprobe.MaxControlStderrBytes); e != nil {
					t.Fatal(e)
				}
			case "raw cap":
				if e := os.Truncate(c.raw, traceRawCap); e != nil {
					t.Fatal(e)
				}
			case "namespace drift":
				if e := os.Chmod(c.raw, 0644); e != nil {
					t.Fatal(e)
				}
			}
			r := c.AbortFailure(cause)
			assertTraceFailure(t, r.Trace)
			if !strings.HasPrefix(r.Trace.Error, errFailureRawGuard.Error()) {
				t.Fatal("original trigger overwritten", r.Trace.Error)
			}
			if r.Trace.Passed || f.cmd.ProcessState != nil {
				t.Fatal("capture accepted or reaped child")
			}
			switch name {
			case "empty decode":
				if !r.DecodeAttempted || !r.DecodedComplete || r.Trace.Decoded == nil || len(r.Trace.Decoded) != 0 || r.Trace.DecodedSHA256 != traceDigest([]byte{}) {
					t.Fatal(r)
				}
			case "decoder error":
				if !r.DecodeAttempted || r.DecodedComplete || string(r.Trace.Decoded) != "partial original syscall output" || !strings.Contains(r.Trace.Error, "original decoder failure") {
					t.Fatal(r)
				}
			case "raw drift":
				if len(r.Trace.Raw) != 64 || string(r.Trace.RawAfter) != "changed original" || !strings.Contains(r.Trace.Error, "changed after clear/decode") {
					t.Fatal(r)
				}
			case "clear error":
				if r.Trace.Cleared || r.DecodeAttempted || !strings.Contains(r.Trace.Error, "original clear failure") {
					t.Fatal(r)
				}
			case "expired decode", "missing runner", "missing decoder runner", "stderr bound", "raw cap", "namespace drift":
				if r.DecodedComplete {
					t.Fatal("missing or bounded evidence promoted", r)
				}
			}
			if name == "raw cap" && (r.RawComplete || len(r.Trace.Raw) != traceRawCap || r.RawObservedBytes != traceRawCap) {
				t.Fatal("partial raw lost", r.RawObservedBytes, len(r.Trace.Raw))
			}
			if name == "stderr bound" && (r.StderrComplete || len(r.Stderr) != udpprobe.MaxControlStderrBytes) {
				t.Fatal("partial stderr lost", len(r.Stderr))
			}
		})
	}
}

func TestStartupFailureRawCauseCannotExcuseOtherGuards(t *testing.T) {
	for _, name := range []string{"stderr", "raw retention", "polls", "clock"} {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Enabled)
			c := f.collector
			if e := c.Attach(); e != nil {
				t.Fatal(e)
			}
			if e := os.Truncate(c.raw, 64); e != nil {
				t.Fatal(e)
			}
			switch name {
			case "stderr":
				if e := os.Truncate(f.log.Name(), udpprobe.MaxControlStderrBytes); e != nil {
					t.Fatal(e)
				}
			case "raw retention":
				if e := os.Truncate(c.raw, traceRawCap); e != nil {
					t.Fatal(e)
				}
			case "polls":
				c.receipt.Polls = tracePollCap
			case "clock":
				f.tick = f.tick.Add(-time.Second)
			}
			r, e := c.TriggerFailure(failureRawGuard)
			if e == nil || r.Triggered || errors.Is(e, errFailureRawGuard) || c.failure != nil {
				t.Fatal("unrelated guard became intended rejection", r, e)
			}
		})
	}
}

func TestStartupFailureInterruptionKeepsGuardsDuringTerminalWait(t *testing.T) {
	f := newTraceFixture(t, udpprobe.Disabled)
	c := f.collector
	if e := c.Attach(); e != nil {
		t.Fatal(e)
	}
	calls := 0
	c.now = func() time.Time {
		calls++
		if calls >= 3 {
			return f.tick.Add(traceBudget)
		}
		return f.tick
	}
	r, e := c.TriggerFailure(failureInterruption)
	if !r.SignalSent || !r.Triggered || !errors.Is(e, errFailureInterruption) || !strings.Contains(e.Error(), "deadline/clock") {
		t.Fatal(r, e)
	}
	out := c.AbortFailure(e)
	if !strings.HasPrefix(out.Trace.Error, errFailureInterruption.Error()) || out.DecodedComplete || out.Trace.Passed {
		t.Fatal(out)
	}
}

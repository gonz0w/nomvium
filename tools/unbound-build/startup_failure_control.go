// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"os/exec"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

// One trace is stored in startupReceipt.Traces; do not duplicate its large
// raw/decoded/helper outputs inside the separate failure observations.
type startupFailureObservation struct {
	Trigger                                                       startupFailureTrigger
	Stderr                                                        []byte
	RawObservedBytes                                              int64
	RawComplete, StderrComplete, DecodeAttempted, DecodedComplete bool
}

type startupTraceControl struct {
	Mode      udpprobe.Mode
	collector *startupTrace
	collected bool
	trace     startupTraceReceipt
	failure   *startupFailureObservation
}

// Serial callbacks own collection before Wait. The sole production factory is
// nativeStartupTrace; host tests inject synthetic metadata/helpers internally.
func (c *startupTraceControl) hooks(cmd *exec.Cmd, profile startupFailureProfile, factory func() (*startupTrace, error)) startupLifecycle {
	return startupLifecycle{
		Started: func() error {
			var e error
			c.collector, e = factory()
			if e != nil {
				return e
			}
			if e = c.collector.Attach(); e != nil {
				return e
			}
			if profile != "" {
				_, e = c.collector.TriggerFailure(profile)
				return e
			}
			return nil
		},
		Terminal: func() error {
			if profile != "" {
				return errors.New("failure fixture reached normal terminal callback")
			}
			c.trace = c.collector.Finish()
			c.collected = true
			if !c.trace.Passed {
				return errors.New(c.trace.Error)
			}
			return nil
		},
		Abort: func(cause error) error {
			c.collected = true
			if c.collector == nil {
				c.trace = startupTraceReceipt{PID: cmd.Process.Pid, Mode: c.Mode, Error: cause.Error()}
			} else if profile != "" {
				r := c.collector.AbortFailure(cause)
				c.trace = r.Trace
				c.failure = &startupFailureObservation{r.Trigger, r.Stderr, r.RawObservedBytes, r.RawComplete, r.StderrComplete, r.DecodeAttempted, r.DecodedComplete}
			} else {
				c.trace = c.collector.Abort(cause)
			}
			return errors.New(c.trace.Error)
		},
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"syscall"
	"time"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

// Internal, fixed development-fixture choices. No CLI, arbitrary PID, signal or
// configurable threshold is exposed by this prerequisite.
type startupFailureProfile string

const (
	failureInterruption startupFailureProfile = "owned-interruption"
	failureRawGuard     startupFailureProfile = "sampled-raw-guard"
	failureRawThreshold int64                 = 64
)

var errFailureInterruption = errors.New("fixed owned child SIGKILL interruption")
var errFailureRawGuard = errors.New("fixed sampled raw byte rejection: size >= 64")

// Separate observations, never normal control acceptance. A later native caller
// and independent analyzer must also authenticate build/export/cleanup lineage.
type startupFailureTrigger struct {
	Profile                     startupFailureProfile
	PID, TID, Signal            int
	AttachmentCompleted         bool
	Checkpoint                  traceSnapshot
	Threshold, ObservedRawBytes int64
	SignalSent, Triggered       bool
	Cause                       string
}

type startupFailureCapture struct {
	Trigger                                                       startupFailureTrigger
	Trace                                                         startupTraceReceipt
	Stderr                                                        []byte
	RawObservedBytes                                              int64
	RawComplete, StderrComplete, DecodeAttempted, DecodedComplete bool
}

// Called from the owning Started callback after Attach. Returning the original
// failure enters Abort before any normal SIGTERM and before Wait. Completion of
// the attach helper alone is insufficient: full post-attach admission must pass.
func (t *startupTrace) TriggerFailure(profile startupFailureProfile) (startupFailureTrigger, error) {
	f := startupFailureTrigger{Profile: profile}
	reject := func(e error) (startupFailureTrigger, error) { return f, t.fail(e) }
	if profile != failureInterruption && profile != failureRawGuard {
		return reject(errors.New("unknown fixed startup failure profile"))
	}
	if t.failure != nil || !t.attachedComplete || t.receipt.Cleared || t.receipt.Passed {
		return reject(errors.New("failure trigger requires sole completed attachment"))
	}
	if profile == failureInterruption && t.arm.Mode != udpprobe.Disabled || profile == failureRawGuard && t.arm.Mode != udpprobe.Enabled {
		return reject(errors.New("failure profile/control mode disagreement"))
	}
	if e := t.Guard(); e != nil {
		return f, e
	}
	s, tid, e := t.snapshot(true) // Recheck live child, single thread, session and FD 2.
	if e != nil || tid != t.receipt.TID {
		return reject(errors.Join(e, errors.New("failure trigger live identity disagreement")))
	}
	if e := t.Guard(); e != nil { // Metadata delay must not escape normal bounds.
		return f, e
	}
	f.PID, f.TID, f.AttachmentCompleted, f.Checkpoint = t.receipt.PID, tid, true, s
	t.failure = &f
	if profile == failureInterruption {
		f.Signal = int(syscall.SIGKILL)
		if e := t.child.Process.Signal(syscall.SIGKILL); e != nil {
			f.Cause = e.Error()
			return f, t.fail(e)
		}
		f.SignalSent, f.Triggered, f.Cause = true, true, errFailureInterruption.Error()
		t.fail(errFailureInterruption)
		// Reserve the actual terminal child for clear/capture/decode. This is not
		// its exit status; only the supervisor's later WaitStatus identifies SIGKILL.
		until := time.Now().Add(10 * time.Second)
		for {
			if e := t.windowCheck(); e != nil {
				return f, errors.Join(errFailureInterruption, e)
			}
			state, e := startupState(f.PID)
			if e != nil || state == "" {
				return f, t.fail(errors.Join(errFailureInterruption, e, errors.New("missing interrupted child state")))
			}
			if strings.HasPrefix(state, "Z") {
				return f, errFailureInterruption
			}
			if time.Now().After(until) {
				return f, t.fail(errors.Join(errFailureInterruption, errors.New("interrupted child terminal deadline")))
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	f.Threshold = failureRawThreshold // Activate only after unchanged normal admission.
	until := time.Now().Add(time.Second)
	for {
		if e := t.Guard(); e != nil {
			if !f.Triggered {
				f.Cause = e.Error()
			}
			return f, e
		}
		if !time.Now().Before(until) {
			f.Cause = "fixed raw rejection not observed within one second"
			return f, t.fail(errors.New(f.Cause))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func traceDigest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Cleanup decoding retains the normal caps and window. Its separate helper
// budget is still one second. Sticky failure and the reduced rejection threshold
// are not decoder admission; no other guard is relaxed.
func (t *startupTrace) failureRetentionCheck() error {
	if e := t.owned(); e != nil {
		return e
	}
	if e := t.windowClockCheck(); e != nil {
		return errors.Join(errors.New("failure decoder deadline/clock/poll bound"), e)
	}
	st, e := os.Lstat(t.raw)
	if e != nil || st.Size() >= traceRawCap {
		return errors.Join(e, errors.New("failure decoder normal raw retention bound"))
	}
	_, e = readStartupLog(t.stderr.Name())
	return e
}

// Original failed bytes are retained, including bounded partial outputs. Empty
// successful decoding has DecodeAttempted/DecodedComplete set and the empty-byte hash;
// a missing or failed decoder has different observations. No envelope is accepted.
func (t *startupTrace) AbortFailure(cause error) startupFailureCapture {
	if t.failureCapture != nil {
		return *t.failureCapture // Serial idempotent cleanup; never repeat helpers.
	}
	out := startupFailureCapture{RawObservedBytes: -1}
	if t.failure == nil {
		out.Trace = t.Abort(errors.Join(cause, errors.New("failure capture without activated profile")))
		return out
	}
	out.Trigger = *t.failure
	if cause == nil {
		cause = errors.New("failure capture without original cause")
	}
	t.fail(cause)
	defer func() { t.failureDecoding = false }()
	if e := t.owned(); e != nil {
		t.fail(e)
	} else {
		t.fail(t.clear())
		if st, e := os.Lstat(t.raw); e == nil {
			out.RawObservedBytes = st.Size()
		}
		raw, e := traceCapture(t.raw, t.rawIdentity, traceRawCap)
		if e == nil && int64(len(raw)) != out.RawObservedBytes {
			e = errors.New("failed raw capture size changed")
		}
		t.receipt.Raw = raw
		t.receipt.RawSHA256 = traceDigest(raw)
		out.RawComplete = e == nil
		t.fail(e)
		if t.receipt.Cleared && out.RawComplete {
			if e := t.failureRetentionCheck(); e != nil {
				t.fail(e)
			} else {
				out.DecodeAttempted, t.failureDecoding = true, true
				before := len(t.receipt.Helpers)
				e := t.invoke([]string{"/usr/bin/kdump", "-H", "-T", "-n", "-d", "-x", "-m", "128", "-t", "cui", "-f", t.raw})
				// Retain complete or partial original output even when invoke fails.
				if len(t.receipt.Helpers) > before {
					r := t.receipt.Helpers[len(t.receipt.Helpers)-1]
					t.receipt.Decoded = append([]byte{}, r.Stdout...)
					out.DecodedComplete = e == nil && len(r.Stdout) < traceTextCap
					if len(r.Stdout) >= traceTextCap {
						e = errors.Join(e, errors.New("failure decoded trace byte bound"))
					}
					t.receipt.DecodedSHA256 = traceDigest(t.receipt.Decoded)
				}
				t.fail(e)
				final, e := traceCapture(t.raw, t.rawIdentity, traceRawCap)
				if e != nil || !bytes.Equal(raw, final) {
					t.receipt.RawAfter = final
					t.fail(errors.Join(e, errors.New("failed raw trace changed after clear/decode")))
				}
				t.fail(t.failureRetentionCheck())
			}
		}
		stderr, e := traceCapture(t.stderr.Name(), t.stderrIdentity, udpprobe.MaxControlStderrBytes)
		out.Stderr, out.StderrComplete = stderr, e == nil
		t.receipt.StderrSHA256 = traceDigest(stderr)
		t.fail(e)
	}
	out.Trace = t.receipt
	t.failureCapture = &out
	return out
}

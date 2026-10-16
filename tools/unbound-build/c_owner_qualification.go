// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"math"
)

// Independent native facts, never learned from the history under comparison.
// Raw encodings must be qualified against installed source/ABI/observations by
// the still-missing trusted producer. Models do not establish that provenance.
// Value-only fields freeze before callbacks; no configurable command/status API.
type cOwnerQualificationFacts struct {
	Owner              cOwnerABI
	Killed, KillSignal int
	Raw                [12]struct {
		Known bool
		Value uint32
	}
}

type cOwnerEvidenceExpectation struct {
	code, status    int
	raw             uint32
	failed, pending bool
}

func (f cOwnerQualificationFacts) expectation(b cOwnerBinding) (cOwnerEvidenceExpectation, error) {
	var e cOwnerEvidenceExpectation
	vector, err := cOwnerVectorDigest(b.Job)
	if err != nil || b.Version != 2 || !b.valid() || b.Vector != vector || !f.Owner.valid() ||
		!positiveCommandPID(f.Killed) || f.Killed == f.Owner.Command.CLDExited || f.KillSignal < 1 || f.KillSignal > math.MaxInt32 {
		return e, errors.New("unqualified fixed C qualification inputs")
	}
	e.code = f.Owner.Command.CLDExited
	switch b.Job {
	case 1, 8:
	case 2:
		e.status = 17
	case 3:
		e.status = 256
	case 5:
		e.status = -1
	case 6:
		e.status = math.MinInt32
	case 7:
		e.status = math.MaxInt32
	case 9:
		e.code, e.status = f.Killed, f.KillSignal
	case 10, 11:
		e.pending = true
	default:
		return e, errors.New("compiler is not a qualification fixture")
	}
	e.failed = e.pending || e.code != f.Owner.Command.CLDExited || e.status != 0
	job := b.Job
	if e.pending {
		job = 9
	} // Expected sole cleanup reap is the independently qualified SIGKILL encoding.
	if !f.Raw[job-1].Known {
		return e, errors.New("missing independent C raw encoding")
	}
	e.raw = f.Raw[job-1].Value
	if !e.failed && e.raw != f.Owner.Command.ExitZeroStatus {
		return e, errors.New("qualification zero encoding mismatch")
	}
	return e, nil
}

// Comparison result only: not native input/profile/clock authentication or a
// successful command. Failed END/full status/history are never rewritten.
type cOwnerQualificationResult struct {
	Matched, CommandFailed, Pending bool
	ExecutionPolls                  int
	WindowNS                        uint64
}

func checkCOwnerQualification(h cOwnerHistory, summary []byte, b cOwnerBinding, facts cOwnerQualificationFacts) (cOwnerQualificationResult, error) {
	var r cOwnerQualificationResult
	e, err := facts.expectation(b)
	if err != nil {
		return r, err
	}
	if err := checkCOwnerEvidence(h, summary, b, facts.Owner, e); err != nil {
		return r, err
	}
	r.Matched, r.CommandFailed, r.Pending, r.WindowNS = true, h.Failed, e.pending, h.Deadline-h.Start
	for _, step := range h.Steps {
		if step.Event != 1 && (step.Op == 3 || step.Op == 5 || step.Op == 7 || step.Op == 8 || step.Op == 9) {
			r.ExecutionPolls++
		}
	}
	return r, nil
}

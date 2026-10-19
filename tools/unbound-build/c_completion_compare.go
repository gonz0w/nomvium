// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
)

func cCompletionBool(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}
func cCompletionSigned(value int) uint64              { return uint64(int64(value)) }
func cCompletionDigest(value [32]byte) (out [65]byte) { hex.Encode(out[:64], value[:]); return out }

// Reconstruct the final five owner values from complete checked operation rows.
// These operations are not event-queue calls: their two event slots and unused
// fields remain zero in the fixed native producer, not caller-selected metadata.
func cCompletionHistoryValue(step cOwnerStep) (out [29]uint64) {
	f := step.Fields
	if !step.Attempted {
		return out
	}
	out[0] = 1
	out[1], out[2] = uint64(coValue(f[8])), uint64(coValue(f[9]))
	if f[14] != "-" {
		out[3] = 1
		out[10], _ = coUint(f[14], 32)
	}
	if f[15] != "-" {
		out[4] = uint64(coValue(f[15]))
	}
	if f[16] != "-" {
		out[5] = 1
		out[6], out[7] = uint64(coValue(f[16])), uint64(coValue(f[17]))
		if f[18] != "-" {
			out[11], _ = coUint(f[18], 32)
			out[8], out[9] = uint64(coValue(f[19])), uint64(coValue(f[20]))
		}
	}
	return out
}

// This requires prior ordinary/diagnostic full-history checking and independently
// authenticated source/ABI/clock/held-file inputs. It never qualifies those inputs.
// The native trusted producer remains unwired; models cannot supply that authority.
func compareCCompletionPacket(p cCompletionPacket, s cOwnerCompletionSpec, b cOwnerBinding,
	h cOwnerHistory, original, last []byte, sourceSize, imageSize int64, qualification *cOwnerQualificationFacts) error {
	bad := func() error { return errors.New("C completion snapshot differs from independent evidence") }
	a := s.ABI
	if s.Bootstrap == nil || b.Version != 2 || !b.valid() || !a.valid() || a.Killed <= 0 || a.Dumped <= 0 || a.ECHILD <= 0 ||
		a.Killed == a.Dumped || a.Killed == a.Command.CLDExited || a.Dumped == a.Command.CLDExited ||
		sourceSize <= 0 || sourceSize > 64<<20 || imageSize <= 0 || imageSize > 64<<20 || len(h.Steps) == 0 || h.Binding != b ||
		len(original) == 0 || len(original) > bootstrapCapsuleMax || !bytes.Equal(original, last) || !p.prefixBounds() ||
		p.SummaryLength < 0 || p.SummaryLength > cCompletionSummaryMax || !h.Clean || h.VM {
		return bad()
	}
	if qualification != nil {
		if qualification.Owner != a || qualification.Killed != a.Killed {
			return bad()
		}
		if _, err := checkCOwnerQualification(h, p.Summary[:p.SummaryLength], b, *qualification); err != nil {
			return err
		}
	} else if err := checkCOwnerHistory(h, p.Summary[:p.SummaryLength], b, a); err != nil {
		return err
	}
	c := s.Bootstrap.Expected
	canonical, err := c.marshal()
	if err != nil || !bytes.Equal(canonical, original) ||
		!bytes.Equal(p.Original[:p.OriginalLength], original) || !bytes.Equal(p.Last[:p.LastLength], last) {
		return bad()
	}
	if p.Numbers[0] != ([29]uint64{cCompletionBool(qualification != nil), cCompletionBool(h.Failed), uint64(len(original)), uint64(len(last)), 0, uint64(p.SummaryLength)}) {
		return bad()
	}
	wantBinding := [29]uint64{uint64(b.Outer), uint64(b.Ordinal), uint64(b.Job), uint64(b.Kind), uint64(b.UID), 2, b.ExecEnd, h.Start,
		uint64(a.Command.SIGCHLD), uint64(a.Command.CLDExited), uint64(a.Killed), uint64(a.Dumped), uint64(a.Stop),
		uint64(a.EINTR), uint64(a.EAGAIN), uint64(a.ECHILD), uint64(a.Command.ESRCH), cCompletionSigned(a.Filter),
		uint64(a.ReceiptFlags), uint64(a.EventFlags), uint64(a.ExecFlags), uint64(a.ExitFlags), uint64(a.ExecNote), uint64(a.ExitNote)}
	if p.Numbers[1] != wantBinding {
		return bad()
	}
	phase := map[string]uint64{"QUALIFICATION": 1, "REPLAY": 2, "ADMITTED": 3}[c.Phase]
	if c.ChildEUID == nil || p.Numbers[2] != ([29]uint64{3, uint64(c.Job), uint64(c.Ordinal), uint64(c.Parent), uint64(c.Target), phase, 1, uint64(*c.ChildEUID), c.ExecEnd, c.StageEnd}) {
		return bad()
	}
	wantDigests := [13][65]byte{cCompletionDigest(b.Artifact), cCompletionDigest(b.Vector), cCompletionDigest(b.Input),
		cCompletionDigest(c.Image), cCompletionDigest(c.Source), cCompletionDigest(c.Vector), cCompletionDigest(c.Inputs),
		cCompletionDigest(c.Namespace), cCompletionDigest(c.ABI), cCompletionDigest(c.VM), cCompletionDigest(s.Bootstrap.SourceFile),
		cCompletionDigest(c.Image), cCompletionDigest(s.Bootstrap.SourceFile)}
	if p.Digests != wantDigests {
		return bad()
	}
	var selected [5]cOwnerStep
	var found [5]bool
	var polls, cycles uint64 = 0, 1 // controls_init performs one complete verification.
	var firstPIDBefore, finalReapAfter uint64
	for _, step := range h.Steps {
		if step.Event == 1 {
			continue
		} // Same call/guards as its first queue row.
		if step.Op == 3 || step.Op == 5 || step.Op == 7 || step.Op == 8 || step.Op == 9 {
			polls++
		}
		if step.Op < 10 {
			if step.Fields[6] != "-" {
				cycles++
			}
			if step.Fields[11] != "-" {
				cycles++
			}
		}
		index := step.Op - 9
		if index >= 0 && index < len(selected) && step.Attempted {
			selected[index], found[index] = step, true
			if step.Op == 11 {
				finalReapAfter, _ = coUint(step.Fields[10], 64)
			}
			if step.Op == 12 && firstPIDBefore == 0 {
				firstPIDBefore, _ = coUint(step.Fields[5], 64)
			}
		}
	}
	for i := range selected {
		if !found[i] || p.Numbers[i+4] != cCompletionHistoryValue(selected[i]) {
			return bad()
		}
	}
	final := h.Steps[len(h.Steps)-1]
	lastClock, err := coUint(final.Fields[10], 64)
	if err != nil || finalReapAfter == 0 || firstPIDBefore < finalReapAfter || firstPIDBefore > math.MaxUint64-2_000_000_000 ||
		finalReapAfter > math.MaxUint64-2_000_000_000 {
		return bad()
	}
	// The fixed producer takes its cleanup phase epoch between the last reap and
	// first PID probe. That sample is not separately emitted in history. Bound it
	// by those independent rows; never use this reported deadline as authority.
	deadline := p.Numbers[3][13]
	if deadline < finalReapAfter+2_000_000_000 || deadline > firstPIDBefore+2_000_000_000 || lastClock >= deadline {
		return bad()
	}
	wantOwner := [29]uint64{uint64(h.Child), cCompletionBool(h.Failed), 0, 1, 1, 0, cCompletionBool(h.Summary), polls,
		uint64(final.Seq), uint64(h.Calls), uint64(len(h.Steps)), uint64(len(h.original)), lastClock, deadline, 1, 1, 1, 1, 1}
	if p.Numbers[3] != wantOwner {
		return bad()
	}
	controls := p.Numbers[9]
	// Success errno is unspecified; retain all four original errno values without
	// treating them as success/failure. Attempt/result/full-byte predicates decide.
	wantControls := [29]uint64{1, 1, 0, 0, 1, 1, controls[6], 1, 0, controls[9], 1, 12, controls[12], 1, 1, 12, 0, controls[17]}
	const chunk = uint64(128 * 1024) // Fixed nv_co_control_digest buffer in admitted source.
	sourceBytes, imageBytes := uint64(sourceSize), uint64(imageSize)
	reads := (sourceBytes+chunk-1)/chunk + (imageBytes+chunk-1)/chunk
	if cycles > math.MaxUint64/reads || cycles > math.MaxUint64/(sourceBytes+imageBytes) {
		return bad()
	}
	wantControls[18] = ((imageBytes - 1) / chunk) * chunk
	wantControls[19] = imageBytes - wantControls[18]
	wantControls[20] = wantControls[19]
	wantControls[21], wantControls[22] = cycles*reads, cycles*(sourceBytes+imageBytes)
	wantControls[23] = uint64(len(last))
	wantControls[24], wantControls[25] = uint64(len(original)), uint64(len(last))
	wantControls[26], wantControls[27] = uint64(len(original)), uint64(len(last))
	if controls != wantControls {
		return bad()
	}
	return nil
}

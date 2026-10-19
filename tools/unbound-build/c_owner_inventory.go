// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

// Includes overflow originals, copied text/steps, receipt and owned packet.
// This existing conservative maximum is charged independently for every job.
const cOwnerInventorySnapshotReserve = cOwnerHistoryMax + 1 + 4*((64<<10)+1) + 2*(bootstrapCapsuleMax+1) +
	5*4097 + 129 + 4097*(129+4097+int(unsafe.Sizeof(bootstrapStep{}))) + int(unsafe.Sizeof(cOwnerCompletionReceipt{})) + int(unsafe.Sizeof(cCompletionPacket{}))

// Fixed command qualifications only; ABI/clock/profile jobs and compiler jobs
// remain separate counted prerequisites. This inventory grants no admission.
func cOwnerQualificationJobs() [10]int { return [10]int{1, 2, 3, 5, 6, 7, 8, 9, 10, 11} }

type cOwnerInventoryItem struct {
	Job       int
	Attempted bool
	Truncated bool
	Receipt   cOwnerCompletionReceipt
	Error     string
}

type cOwnerInventory struct {
	Items    [10]cOwnerInventoryItem
	Attempts int
	Complete bool // Complete diagnostic comparison, never native authority.
	Error    string
}

func emptyCOwnerInventory() (r cOwnerInventory) {
	for i, job := range cOwnerQualificationJobs() {
		r.Items[i].Job = job
	}
	return r
}

// Retained values and payload. Optional owned packet arrays count even when
// invalid; skipped items have no packet allocation. The trusted native producer must also count transient copies,
// other stages and failed exports inside the existing 128 MiB ceiling.
func (r cOwnerInventory) retainedPayloadBytes() int64 {
	total := int64(unsafe.Sizeof(r)) + int64(len(r.Error))
	for _, item := range r.Items {
		v := item.Receipt
		if v.Completion != nil {
			total += int64(unsafe.Sizeof(*v.Completion))
		}
		total += int64(len(item.Error) + len(v.HistoryError) + len(v.Outer.Error) + len(v.Outer.Outer.Error) + len(v.Outer.Outer.Execution.Point))
		for _, b := range [][]byte{v.History, v.CommandOutput, v.CommandStderr, v.Capsule, v.CapsuleLastRead, v.Outer.Output, v.Outer.Stderr} {
			total += int64(len(b))
		}
		total += int64(len(v.Outer.Outer.History)) * int64(unsafe.Sizeof(bootstrapStep{}))
		for _, s := range v.Outer.Outer.History {
			total += int64(len(s.Stage) + len(s.Error))
		}
	}
	return total
}

// Retain one overflow byte/row to distinguish an oversized original from an
// exact bound. Copy before any later callback can reuse backing storage.
func (r cOwnerCompletionReceipt) inventorySnapshot() (cOwnerCompletionReceipt, bool) {
	truncated := false
	if r.Completion != nil {
		packet := *r.Completion
		r.Completion = &packet
	}
	cut := func(b []byte, limit int) []byte {
		truncated = truncated || len(b) > limit
		return bytes.Clone(b[:min(len(b), limit+1)])
	}
	text := func(s string, limit int) string {
		truncated = truncated || len(s) > limit
		return strings.Clone(s[:min(len(s), limit+1)])
	}
	r.History = cut(r.History, cOwnerHistoryMax)
	r.CommandOutput, r.CommandStderr = cut(r.CommandOutput, 64<<10), cut(r.CommandStderr, 64<<10)
	r.Capsule, r.CapsuleLastRead = cut(r.Capsule, bootstrapCapsuleMax), cut(r.CapsuleLastRead, bootstrapCapsuleMax)
	r.Outer.Output, r.Outer.Stderr = cut(r.Outer.Output, 64<<10), cut(r.Outer.Stderr, 64<<10)
	r.HistoryError, r.Outer.Error, r.Outer.Outer.Error = text(r.HistoryError, 4096), text(r.Outer.Error, 4096), text(r.Outer.Outer.Error, 4096)
	r.Outer.Outer.Execution.Point = text(r.Outer.Outer.Execution.Point, 128)
	h := r.Outer.Outer.History
	truncated = truncated || len(h) > 4096 || r.CapsuleTruncated
	r.Outer.Outer.History = slices.Clone(h[:min(len(h), 4097)])
	for i := range r.Outer.Outer.History {
		s := &r.Outer.Outer.History[i]
		s.Stage, s.Error = text(s.Stage, 128), text(s.Error, 4096)
	}
	return r, truncated
}

// Freeze all mutable expectations before reservation/provenance/guard callbacks.
// Each caller supplies original absolute ends; this function never renews them.
func freezeCOwnerInventory(input [10]cOwnerCompletionSpec, facts cOwnerQualificationFacts) ([10]cOwnerCompletionSpec, error) {
	specs := input
	for i := range specs {
		s := &specs[i]
		s.Outer.Launch.Args = slices.Clone(s.Outer.Launch.Args)
		s.Bootstrap = s.Bootstrap.snapshot()
	}
	for i, job := range cOwnerQualificationJobs() {
		s := specs[i]
		b := s.Binding
		b.Outer = 2 // Only shape checking; never a process observation or authority.
		if s.Binding.Outer != 0 || b.Job != job || b.Ordinal != specs[0].Binding.Ordinal+i || s.ABI != facts.Owner ||
			b.Artifact != s.Outer.Expected || s.Executable == ([32]byte{}) || s.Provenance == nil || s.ReserveBytes == nil ||
			s.Outer.Launch.Guard == nil || s.Outer.Reservation == nil || s.Outer.nativeFiles != nil || s.Outer.bootstrapFiles != nil || s.Outer.diagnosticEmptyOutput {
			return specs, errors.New("incomplete fixed C inventory binding")
		}
		if _, err := facts.expectation(b); err != nil {
			return specs, err
		}
		if _, err := s.Bootstrap.commandBinding(s); err != nil {
			return specs, err
		}
		first, capsule := specs[0], s.Bootstrap.Expected
		origin := first.Bootstrap.Expected
		if b.Artifact != first.Binding.Artifact || b.Input != first.Binding.Input || s.Executable != first.Executable || s.Bootstrap.SourceFile != first.Bootstrap.SourceFile ||
			capsule.Inputs != origin.Inputs || capsule.Namespace != origin.Namespace || capsule.ABI != origin.ABI || capsule.VM != origin.VM {
			return specs, errors.New("mixed C qualification inventory provenance")
		}
	}
	return specs, nil
}

// Recheck original bounded bytes against the frozen per-job inputs; a copied
// Matched boolean or nil adapter error cannot advance the inventory.
func checkCOwnerInventoryItem(s cOwnerCompletionSpec, facts cOwnerQualificationFacts, r cOwnerCompletionReceipt) error {
	o := r.Outer.Outer
	if r.HistoryError != "" || r.Outer.Error != "" || o.Error != "" ||
		!positiveCommandPID(o.PID) || o.PID == os.Getpid() || o.Group == syscall.Getpgrp() || o.Group != o.PID || o.Session != o.PID || o.OwnershipLost ||
		!o.Stopped || !o.KillAttempted || !o.KillSent || !o.Reaped || !o.Absent || o.Resumed || o.Registered || o.Observed ||
		o.StopRaw != uint32(syscall.SIGSTOP)<<8|0x7f || o.TerminalRaw != uint32(syscall.SIGKILL) || r.Outer.Kind != s.Binding.Kind ||
		len(r.Outer.Stderr) != 0 || len(r.CommandOutput) != 0 || len(r.CommandStderr) != 0 {
		return errors.New("incomplete C inventory completion")
	}
	expected, err := s.Bootstrap.commandBinding(s)
	if err != nil || !bytes.Equal(r.Capsule, expected) || !bytes.Equal(r.CapsuleLastRead, expected) {
		return errors.Join(errors.New("C inventory capsule differs from frozen expectation"), err)
	}
	b := s.Binding
	b.Outer = o.PID
	h, err := parseCOwnerHistory(r.History, b)
	if err != nil {
		return err
	}
	if !r.CompletionDecoded || r.Completion == nil {
		return errors.New("missing decoded C completion evidence")
	}
	packet, err := parseCCompletionPacket(r.Outer.Output)
	if err != nil || packet != *r.Completion {
		return errors.Join(errors.New("C inventory packet differs from retained decode"), err)
	}
	// File lengths are re-observed through the caller-held descriptors under its
	// original guard, never learned from packet counters or receipt metadata.
	if s.Files[5] == nil || s.Bootstrap.ImageFile == nil {
		return errors.New("missing C inventory held files")
	}
	var source, image os.FileInfo
	if err := bootstrapInputOperation(func() error { return s.Outer.Launch.Guard("C-inventory-recheck") }, func() (err error) { source, err = s.Files[5].Stat(); return }); err != nil {
		return err
	}
	if err := bootstrapInputOperation(func() error { return s.Outer.Launch.Guard("C-inventory-recheck") }, func() (err error) { image, err = s.Bootstrap.ImageFile.Stat(); return }); err != nil {
		return err
	}
	if err := compareCCompletionPacket(packet, s, b, h, r.Capsule, r.CapsuleLastRead, source.Size(), image.Size(), &facts); err != nil {
		return err
	}
	q, err := checkCOwnerQualification(h, packet.Summary[:packet.SummaryLength], b, facts)
	if err != nil || q != r.Qualification {
		return errors.Join(errors.New("C inventory comparison differs from original evidence"), err)
	}
	return nil
}

// Private component seam for behavioral tests, not whole-inventory admission.
// The concrete entry below must preflight before reaching this collector.
// No operator command/PID/runner API is introduced.
func collectCOwnerInventory(ctx context.Context, input [10]cOwnerCompletionSpec, facts cOwnerQualificationFacts, run func(context.Context, cOwnerCompletionSpec, *cOwnerQualificationFacts) (cOwnerCompletionReceipt, error)) (out cOwnerInventory, err error) {
	out = emptyCOwnerInventory()
	finish := func(e error) (cOwnerInventory, error) {
		if e != nil {
			message := e.Error()
			out.Error = strings.Clone(message[:min(len(message), 4097)])
		}
		return out, e
	}
	if ctx == nil || run == nil {
		return finish(errors.New("missing C inventory context/runner"))
	}
	if err := ctx.Err(); err != nil {
		return finish(err)
	}
	specs, err := freezeCOwnerInventory(input, facts)
	if err != nil {
		return finish(err)
	}
	for i := range out.Items {
		if err := ctx.Err(); err != nil {
			return finish(err)
		}
		item := &out.Items[i]
		item.Attempted = true
		out.Attempts++
		// Copy again: a callback must not mutate the frozen reference for checking.
		s := specs[i]
		s.Bootstrap = s.Bootstrap.snapshot()
		s.Outer.Launch.Args = slices.Clone(s.Outer.Launch.Args)
		f := facts
		// Reserve an independent bounded snapshot before the runner may launch.
		// This conservative ceiling includes overflow bytes, strings, step values
		// and the owned fixed packet. A caller whose unchanged aggregate cannot
		// cover it must deny; this collector never enlarges that aggregate.
		if e := bootstrapInputOperation(ctx.Err, func() error { return s.ReserveBytes(int64(cOwnerInventorySnapshotReserve)) }); e != nil {
			message := e.Error()
			item.Truncated = len(message) > 4096
			item.Error = strings.Clone(message[:min(len(message), 4097)])
			return finish(e)
		}
		r, e := run(ctx, s, &f)
		item.Receipt, item.Truncated = r.inventorySnapshot()
		if e == nil {
			if item.Truncated {
				e = errors.New("C inventory evidence truncated")
			} else {
				e = checkCOwnerInventoryItem(specs[i], facts, item.Receipt)
			}
		}
		e = errors.Join(e, ctx.Err())
		if e != nil {
			message := e.Error()
			item.Truncated = item.Truncated || len(message) > 4096
			item.Error = strings.Clone(message[:min(len(message), 4097)])
			return finish(e)
		}
	}
	out.Complete = true
	return finish(nil)
}

// Holds the sole runner throughout all ten jobs. Trusted native admission still
// reserves the WHOLE time/process/export inventory before calling; per-job guards
// and reservations retain their original limits and no retry/reset is supplied.
func (runner *completionRunner) inventoryCOwner(ctx context.Context, specs [10]cOwnerCompletionSpec, facts cOwnerQualificationFacts) (cOwnerInventory, error) {
	// No caller-supplied allowance or permissive callback can bypass this check.
	// Refuse the complete impossible schedule before a lock, debit or child.
	if err := checkCOwnerInventoryMemory(); err != nil {
		out := emptyCOwnerInventory()
		out.Error = err.Error()
		return out, err
	}
	if !runner.mu.TryLock() {
		out := emptyCOwnerInventory()
		out.Error = "completion runner busy"
		return out, errors.New(out.Error)
	}
	defer runner.mu.Unlock()
	return collectCOwnerInventory(ctx, specs, facts, runner.runCOwnerCheckedLocked)
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unsafe"
)

// Transport integration fixture only: serialize already synthetic history and
// fixed ABI values. The independent hand-authored comparison model remains the
// semantic oracle; this helper supplies no native observation or authority.
func coTransportPacket(s cOwnerCompletionSpec, b cOwnerBinding, history, summary []byte, sourceSize, imageSize int64, diagnostic bool) cCompletionPacket {
	h, err := parseCOwnerHistory(history, b)
	if err != nil {
		panic(err)
	}
	c, a := s.Bootstrap.Expected, s.ABI
	original, err := c.marshal()
	if err != nil {
		panic(err)
	}
	p := cCompletionPacket{OriginalLength: len(original), LastLength: len(original), SummaryLength: len(summary)}
	copy(p.Original[:], original)
	copy(p.Last[:], original)
	copy(p.Summary[:], summary)
	p.Numbers[0] = [29]uint64{cCompletionBool(diagnostic), cCompletionBool(h.Failed), uint64(len(original)), uint64(len(original)), 0, uint64(len(summary))}
	p.Numbers[1] = [29]uint64{uint64(b.Outer), uint64(b.Ordinal), uint64(b.Job), uint64(b.Kind), uint64(b.UID), 2, b.ExecEnd, h.Start, uint64(a.Command.SIGCHLD), uint64(a.Command.CLDExited), uint64(a.Killed), uint64(a.Dumped), uint64(a.Stop), uint64(a.EINTR), uint64(a.EAGAIN), uint64(a.ECHILD), uint64(a.Command.ESRCH), cCompletionSigned(a.Filter), uint64(a.ReceiptFlags), uint64(a.EventFlags), uint64(a.ExecFlags), uint64(a.ExitFlags), uint64(a.ExecNote), uint64(a.ExitNote)}
	phase := map[string]uint64{"QUALIFICATION": 1, "REPLAY": 2, "ADMITTED": 3}[c.Phase]
	p.Numbers[2] = [29]uint64{3, uint64(c.Job), uint64(c.Ordinal), uint64(c.Parent), uint64(c.Target), phase, 1, uint64(*c.ChildEUID), c.ExecEnd, c.StageEnd}
	p.Digests = [13][65]byte{cCompletionDigest(b.Artifact), cCompletionDigest(b.Vector), cCompletionDigest(b.Input), cCompletionDigest(c.Image), cCompletionDigest(c.Source), cCompletionDigest(c.Vector), cCompletionDigest(c.Inputs), cCompletionDigest(c.Namespace), cCompletionDigest(c.ABI), cCompletionDigest(c.VM), cCompletionDigest(s.Bootstrap.SourceFile), cCompletionDigest(c.Image), cCompletionDigest(s.Bootstrap.SourceFile)}
	var polls, cycles, deadline uint64 = 0, 1, 0
	for _, step := range h.Steps {
		if step.Event == 1 {
			continue
		}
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
		if step.Op >= 9 && step.Op <= 13 && step.Attempted {
			p.Numbers[step.Op-5] = cCompletionHistoryValue(step)
		}
		if step.Op == 11 && step.Attempted {
			deadline, _ = coUint(step.Fields[10], 64)
			deadline += 2000000000
		}
	}
	final := h.Steps[len(h.Steps)-1]
	clock, _ := coUint(final.Fields[10], 64)
	p.Numbers[3] = [29]uint64{uint64(h.Child), cCompletionBool(h.Failed), 0, 1, 1, 0, cCompletionBool(h.Summary), polls, uint64(final.Seq), uint64(h.Calls), uint64(len(h.Steps)), uint64(len(history)), clock, deadline, 1, 1, 1, 1, 1}
	source, image := uint64(sourceSize), uint64(imageSize)
	off := ((image - 1) / 131072) * 131072
	tail := image - off
	p.Numbers[9] = [29]uint64{1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 12, 0, 1, 1, 12, 0, 0, off, tail, tail, cycles * ((source+131071)/131072 + (image+131071)/131072), cycles * (source + image), uint64(len(original)), uint64(len(original)), uint64(len(original)), uint64(len(original)), uint64(len(original))}
	return p
}

func TestCCompletionInventoryDecodeMutation(t *testing.T) {
	for _, mode := range []string{"decode", "raw", "missing", "nil", "source-size", "packet-accounting"} {
		t.Run(mode, func(t *testing.T) {
			s := coInventoryModelSpecs(t)[0]
			r := coInventoryModelReceipt(s)
			if err := checkCOwnerInventoryItem(s, coQualificationTestFacts(), r); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "decode":
				r.Completion.Numbers[3][7]++
			case "raw":
				r.Outer.Output[0] = 'X'
			case "missing":
				r.CompletionDecoded = false
			case "nil":
				r.Completion = nil
			case "source-size":
				if err := s.Files[5].Truncate(18); err != nil {
					t.Fatal(err)
				}
			case "packet-accounting":
				inv := emptyCOwnerInventory()
				inv.Items[0].Receipt = r
				with := inv.retainedPayloadBytes()
				inv.Items[0].Receipt.CompletionDecoded = false
				if with != inv.retainedPayloadBytes() {
					t.Fatal("decoded owned arrays omitted")
				}
				inv.Items[0].Receipt.Completion = nil
				if with-inv.retainedPayloadBytes() != int64(unsafe.Sizeof(cCompletionPacket{})) {
					t.Fatal("owned packet storage count differs")
				}
				return
			}
			if checkCOwnerInventoryItem(s, coQualificationTestFacts(), r) == nil {
				t.Fatal("changed retained evidence accepted")
			}
		})
	}
}

func TestCCompletionInventoryReservationBeforeRunner(t *testing.T) {
	specs := coInventoryModelSpecs(t)
	denied := errors.New("unchanged aggregate full")
	calls := 0
	specs[0].ReserveBytes = func(n int64) error {
		if n <= cOwnerHistoryMax {
			t.Fatal("snapshot copies omitted")
		}
		return denied
	}
	out, err := collectCOwnerInventory(context.Background(), specs, coQualificationTestFacts(), func(context.Context, cOwnerCompletionSpec, *cOwnerQualificationFacts) (cOwnerCompletionReceipt, error) {
		calls++
		return cOwnerCompletionReceipt{}, nil
	})
	if !errors.Is(err, denied) || calls != 0 || out.Complete {
		t.Fatal("unreserved snapshot launched", calls, err)
	}
}

func TestCCompletionActualRawFailureRetention(t *testing.T) {
	for _, mode := range []string{"v2-packet-corrupt", "v2-packet-counter", "v2-packet-late"} {
		t.Run(mode, func(t *testing.T) {
			s := coBootstrapSpec(t)
			s.Outer.Launch.Args[4] = mode
			if mode == "v2-packet-late" {
				s.Outer.Launch.Args[4] = "v2-normal"
				guard := s.Outer.Launch.Guard
				s.Outer.Launch.Guard = func(stage string) error {
					if stage == "completion-check-after" {
						if _, err := s.Outer.Launch.Files[1].WriteAt([]byte{'X'}, 0); err != nil {
							return err
						}
					}
					return guard(stage)
				}
			}
			out, err := new(completionRunner).runCOwner(context.Background(), s)
			if err == nil || out.Qualification.Matched || len(out.Outer.Output) == 0 || !out.Outer.Outer.Reaped || !out.Outer.Outer.Absent {
				t.Fatal("failed original/cleanup lost", err)
			}
			if mode == "v2-packet-corrupt" && (out.Outer.Output[0] != 'X' || out.Completion != nil) {
				t.Fatal("malformed original repaired")
			}
			if mode != "v2-packet-corrupt" && out.Completion == nil {
				t.Fatal("failed decoded packet discarded")
			}
			if mode == "v2-packet-late" && !bytes.HasPrefix(out.Outer.Output, []byte("NV_BOOT_COMPLETION")) {
				t.Fatal("late mutation replaced original")
			}
		})
	}
}

// Compiler jobs remain ordinary zero-only completion; no compiler or native
// program is run by this value-model test.
func TestCCompletionCompilerContract(t *testing.T) {
	for _, job := range []int{4, 12} {
		t.Run(fmt.Sprint(job), func(t *testing.T) {
			s := coInventoryModelSpecs(t)[0]
			s.Binding.Job = job
			s.Binding.Kind = completionCompile
			s.Binding.ExecEnd = 30001000000
			s.Binding.Vector, _ = cOwnerVectorDigest(job)
			c := &s.Bootstrap.Expected
			c.Phase = capsuleTestCommand(job).Phase
			c.Job = job
			c.Vector = s.Binding.Vector
			c.ExecEnd = s.Binding.ExecEnd
			c.StageEnd = c.ExecEnd + 10000000000
			b := s.Binding
			b.Outer = 456
			history, summary := coTestSeed()
			rows := strings.Split(string(history), "\n")
			rows[0] = b.header() + "\t1000000\t30001000000"
			history = []byte(strings.Join(rows, "\n"))
			h, err := parseCOwnerHistory(history, b)
			if err != nil {
				t.Fatal(err)
			}
			original, err := s.Bootstrap.commandBinding(s)
			if err != nil {
				t.Fatal(err)
			}
			p := coTransportPacket(s, b, history, summary, 17, 131073, false)
			if err := compareCCompletionPacket(p, s, b, h, original, original, 17, 131073, nil); err != nil {
				t.Fatal(err)
			}
			q := coQualificationTestFacts()
			p.Numbers[0][0] = 1
			if compareCCompletionPacket(p, s, b, h, original, original, 17, 131073, &q) == nil {
				t.Fatal("compiler gained diagnostic admission")
			}
		})
	}
}

func TestCCompletionPrelaunchDecodeReservation(t *testing.T) {
	s := coBootstrapSpec(t)
	denied := errors.New("packet scratch omitted")
	calls := 0
	old := int64(cOwnerHistoryMax + 1 + 4*((64<<10)+1) + 2*(bootstrapCapsuleMax+1))
	s.ReserveBytes = func(n int64) error {
		if n != old+cCompletionDecodeReserve {
			t.Fatal("wrong bounded packet reservation", n)
		}
		return denied
	}
	s.Provenance = func(int) error { calls++; return nil }
	r, err := new(completionRunner).runCOwner(context.Background(), s)
	if !errors.Is(err, denied) || calls != 0 || r.Outer.Outer.PID != 0 || r.Completion != nil {
		t.Fatal("decode allowance not reserved before birth", err)
	}
}

// Exercise the concrete producer with the existing strict aggregate, not a
// successful reservation stub. Conservative independent copies must fail closed
// before the next child is born; no allowance release/reset is invented.
func TestCCompletionInventoryStrictAggregate(t *testing.T) {
	var specs [10]cOwnerCompletionSpec
	var charged int64
	var requests []int64
	denied := errors.New("strict aggregate cannot cover retained copies")
	for i, job := range cOwnerQualificationJobs() {
		s := coBootstrapSpecJob(t, job)
		s.Binding.Ordinal, s.Bootstrap.Expected.Ordinal = i+1, i+1
		data, err := s.Bootstrap.Expected.marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.Bootstrap.CapsuleFile.Name(), data, 0600); err != nil {
			t.Fatal(err)
		}
		s.Outer.Launch.Args[4] = "v2-qualification"
		s.ReserveBytes = func(n int64) error {
			requests = append(requests, n)
			if n < 0 || n > bootstrapExportLimit-charged {
				return denied
			}
			charged += n
			return nil
		}
		specs[i] = s
	}
	out, err := new(completionRunner).inventoryCOwner(context.Background(), specs, coQualificationTestFacts())
	if !errors.Is(err, denied) || out.Complete || out.Attempts < 2 || out.Attempts >= 10 || charged > bootstrapExportLimit {
		t.Fatal("aggregate was enlarged, reset or ignored", out.Attempts, charged, err)
	}
	blocked := out.Items[out.Attempts-1]
	if blocked.Receipt.Outer.Outer.PID != 0 || blocked.Receipt.Completion != nil || blocked.Receipt.HistoryReadAttempted || blocked.Error == "" {
		t.Fatal("unreserved child/evidence created")
	}
	for _, item := range out.Items[:out.Attempts-1] {
		outer := item.Receipt.Outer.Outer
		if !item.Receipt.Qualification.Matched || !outer.Reaped || !outer.Absent || !metadataProducerAbsent(outer.PID) {
			t.Fatal("earlier concrete child not safely completed", item.Job)
		}
	}
	t.Logf("strict_limit=%d charged=%d attempted=%d snapshot_request=%d handoff_request=%d denied_request=%d", bootstrapExportLimit, charged, out.Attempts, requests[0], requests[1], requests[len(requests)-1])
}

func TestCCompletionSkippedFramesAndFailedSnapshot(t *testing.T) {
	inv := emptyCOwnerInventory()
	for _, item := range inv.Items {
		if item.Receipt.Completion != nil {
			t.Fatal("skipped packet allocated")
		}
	}
	if inv.retainedPayloadBytes() != int64(unsafe.Sizeof(inv)) {
		t.Fatal("empty frames counted as packet payload")
	}
	s := coInventoryModelSpecs(t)[0]
	r := coInventoryModelReceipt(s)
	r.CompletionDecoded = false // Failure state must still preserve owned decoded facts.
	before := *r.Completion
	copy, truncated := r.inventorySnapshot()
	r.Completion.Original[0] ^= 1
	r.Completion.Summary[0] ^= 1
	r.Completion.Numbers[1][0]++
	if truncated || copy.Completion == nil || copy.Completion == r.Completion || *copy.Completion != before || copy.CompletionDecoded {
		t.Fatal("failed snapshot lost bytes or retained alias")
	}
}

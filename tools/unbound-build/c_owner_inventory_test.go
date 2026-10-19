// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"unsafe"
)

// Value/shape models only; empty file values are never used for native I/O.
func coInventoryModelSpecs(t *testing.T) (out [10]cOwnerCompletionSpec) {
	t.Helper()
	source, err := os.CreateTemp(t.TempDir(), "source")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { source.Close() })
	image, err := os.CreateTemp(t.TempDir(), "image")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { image.Close() })
	if err := source.Truncate(17); err != nil {
		t.Fatal(err)
	}
	if err := image.Truncate(131073); err != nil {
		t.Fatal(err)
	}
	for i, job := range cOwnerQualificationJobs() {
		b := coQualificationBinding(job)
		b.Outer, b.Ordinal = 0, i+1
		c := capsuleTestCommand(job)
		c.Parent, c.Ordinal, c.Image, c.Source, c.Vector, c.ExecEnd = os.Getpid(), b.Ordinal, b.Artifact, b.Input, b.Vector, b.ExecEnd
		c.StageEnd = c.ExecEnd + 10000000000
		out[i] = cOwnerCompletionSpec{
			Files: [6]*os.File{5: source}, Binding: b, ABI: coTestABI, Executable: b.Artifact,
			Outer:      completionSpec{Expected: b.Artifact, Launch: bootstrapLaunch{Args: []string{"model"}, Guard: func(string) error { return nil }}, Reservation: func(string) error { return nil }},
			Bootstrap:  &cOwnerBootstrapHandoff{Expected: c, SourceFile: b.Input, CapsuleFile: &os.File{}, ImageFile: image},
			Provenance: func(int) error { return nil }, ReserveBytes: func(int64) error { return nil },
		}
	}
	return out
}

func coInventoryModelReceipt(s cOwnerCompletionSpec) cOwnerCompletionReceipt {
	b := s.Binding
	b.Outer = os.Getpid() + 10000 + b.Ordinal // Synthetic, never adopted or signalled.
	history, summary := coQualificationSeed(b)
	h, _ := parseCOwnerHistory(history, b)
	q, _ := checkCOwnerQualification(h, summary, b, coQualificationTestFacts())
	capsule, _ := s.Bootstrap.commandBinding(s)
	source, _ := s.Files[5].Stat()
	image, _ := s.Bootstrap.ImageFile.Stat()
	packet := coTransportPacket(s, b, history, summary, source.Size(), image.Size(), true)
	wire, err := packet.marshal()
	if err != nil {
		panic(err)
	}
	return cOwnerCompletionReceipt{
		Completion: &packet, CompletionDecoded: true, Qualification: q, History: history, Capsule: capsule, CapsuleLastRead: bytes.Clone(capsule),
		Outer: completionReceipt{Kind: b.Kind, Output: wire, Outer: bootstrapReceipt{
			PID: b.Outer, Group: b.Outer, Session: b.Outer, Stopped: true, KillAttempted: true, KillSent: true, Reaped: true, Absent: true,
			StopRaw: uint32(syscall.SIGSTOP)<<8 | 0x7f, TerminalRaw: uint32(syscall.SIGKILL), History: []bootstrapStep{{Stage: "model cleanup"}},
		}},
	}
}

func TestCOwnerInventoryFixedOrderAndFailureRetention(t *testing.T) {
	for failAt := -1; failAt < 10; failAt++ {
		t.Run(strconv.Itoa(failAt), func(t *testing.T) {
			specs := coInventoryModelSpecs(t)
			var jobs []int
			var previous cOwnerCompletionReceipt
			sentinel := errors.New("original guard/cleanup failure")
			out, err := collectCOwnerInventory(context.Background(), specs, coQualificationTestFacts(), func(_ context.Context, s cOwnerCompletionSpec, f *cOwnerQualificationFacts) (cOwnerCompletionReceipt, error) {
				// Try to corrupt a prior callback's buffers and this callback's inputs.
				if len(previous.History) != 0 {
					previous.History[0] = 'X'
					previous.Outer.Outer.History[0].Stage = "changed"
				}
				jobs = append(jobs, s.Binding.Job)
				r := coInventoryModelReceipt(s)
				previous = r
				f.Raw[0].Known = false
				s.Bootstrap.Expected.Image[0] ^= 1
				s.Outer.Launch.Args[0] = "changed"
				if len(jobs)-1 == failAt {
					return r, sentinel
				}
				return r, nil
			})
			count := 10
			if failAt >= 0 {
				count = failAt + 1
			}
			want := cOwnerQualificationJobs()
			if out.Attempts != count || !slices.Equal(jobs, want[:count]) || out.Complete != (failAt < 0) || errors.Is(err, sentinel) != (failAt >= 0) {
				t.Fatal("order/retry/cause", out.Attempts, jobs, err)
			}
			for i, item := range out.Items {
				if item.Job != want[i] || item.Attempted != (i < count) {
					t.Fatal("skipped inventory", i)
				}
				if i < count && (item.Receipt.History[0] != 'N' || item.Receipt.Outer.Outer.History[0].Stage != "model cleanup" || item.Receipt.Qualification.CommandFailed != (i != 0 && i != 6)) {
					t.Fatal("failed facts or history rewritten", i)
				}
			}
			if failAt >= 0 && (out.Error != sentinel.Error() || out.Items[failAt].Error != sentinel.Error()) {
				t.Fatal("original error changed")
			}
		})
	}
}

func TestCOwnerInventoryPreflightsWholeSequence(t *testing.T) {
	for _, mode := range []string{"last-raw", "compiler", "ordinal", "foreign-outer", "abi", "image", "source", "fixture", "namespace", "vm", "inputs", "capsule", "missing-handoff", "nil-context", "cancelled", "nil-runner"} {
		t.Run(mode, func(t *testing.T) {
			specs, facts := coInventoryModelSpecs(t), coQualificationTestFacts()
			s := &specs[9]
			switch mode {
			case "last-raw":
				facts.Raw[8].Known = false
			case "compiler":
				s.Binding.Job = 12
			case "ordinal":
				s.Binding.Ordinal--
			case "foreign-outer":
				s.Binding.Outer = 123
			case "abi":
				s.ABI.Stop++
			case "image":
				s.Binding.Artifact[0] ^= 1
			case "source":
				s.Binding.Input[0] ^= 1
			case "fixture":
				s.Executable[0] ^= 1
			case "namespace":
				s.Bootstrap.Expected.Namespace[0] ^= 1
			case "vm":
				s.Bootstrap.Expected.VM[0] ^= 1
			case "inputs":
				s.Bootstrap.Expected.Inputs[0] ^= 1
			case "capsule":
				s.Bootstrap.Expected.Job = 10
			case "missing-handoff":
				s.Bootstrap = nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "nil-context" {
				ctx = nil
			}
			if mode == "cancelled" {
				cancel()
			}
			calls := 0
			run := func(context.Context, cOwnerCompletionSpec, *cOwnerQualificationFacts) (cOwnerCompletionReceipt, error) {
				calls++
				return cOwnerCompletionReceipt{}, nil
			}
			if mode == "nil-runner" {
				run = nil
			}
			r, err := collectCOwnerInventory(ctx, specs, facts, run)
			if err == nil || calls != 0 || r.Attempts != 0 || r.Complete || r.Error == "" {
				t.Fatal("bad later input launched earlier job", calls, err)
			}
		})
	}
}

func TestCOwnerInventoryRejectsRepairedResults(t *testing.T) {
	for _, mode := range []string{"matched", "history", "summary", "capsule", "last-read", "owner-error", "completion-error", "history-error", "cleanup", "foreign-group", "resumed", "observed", "raw", "stderr", "command-output", "oversize-history", "oversize-rows", "oversize-stage", "capsule-truncated", "late-cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			specs := coInventoryModelSpecs(t)
			calls := 0
			out, err := collectCOwnerInventory(ctx, specs, coQualificationTestFacts(), func(_ context.Context, s cOwnerCompletionSpec, _ *cOwnerQualificationFacts) (cOwnerCompletionReceipt, error) {
				calls++
				r := coInventoryModelReceipt(s)
				switch mode {
				case "matched":
					r.Qualification.Matched = false
				case "history":
					r.History[0] = 'X'
				case "summary":
					r.Outer.Output[0] = 'X'
				case "capsule":
					r.Capsule[0] = 'X'
				case "last-read":
					r.CapsuleLastRead[0] = 'X'
				case "owner-error":
					r.Outer.Outer.Error = "original failure"
				case "completion-error":
					r.Outer.Error = "original failure"
				case "history-error":
					r.HistoryError = "original failure"
				case "cleanup":
					r.Outer.Outer.Absent = false
				case "foreign-group":
					r.Outer.Outer.Group++
				case "resumed":
					r.Outer.Outer.Resumed = true
				case "observed":
					r.Outer.Outer.Observed = true
				case "raw":
					r.Outer.Outer.TerminalRaw++
				case "stderr":
					r.Outer.Stderr = []byte("diagnostic")
				case "command-output":
					r.CommandOutput = []byte("unexpected")
				case "oversize-history":
					r.History = make([]byte, cOwnerHistoryMax+2)
				case "oversize-rows":
					r.Outer.Outer.History = make([]bootstrapStep, 4098)
				case "oversize-stage":
					r.Outer.Outer.History[0].Stage = string(make([]byte, 130))
				case "capsule-truncated":
					r.CapsuleTruncated = true
				case "late-cancel":
					cancel()
				}
				return r, nil // A nil callback error cannot repair the original receipt.
			})
			if err == nil || out.Complete || calls != 1 || out.Attempts != 1 || out.Items[0].Error == "" {
				t.Fatal("inconsistent comparison advanced inventory", mode, err)
			}
			if mode == "late-cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost")
			}
			if mode == "oversize-history" && len(out.Items[0].Receipt.History) != cOwnerHistoryMax+1 {
				t.Fatal("overflow prefix lost")
			}
		})
	}
}

func TestCOwnerInventorySnapshotEveryBuffer(t *testing.T) {
	r := coInventoryModelReceipt(coInventoryModelSpecs(t)[0])
	r.CommandOutput, r.CommandStderr, r.Outer.Stderr = []byte("a"), []byte("b"), []byte("c")
	snapshot, truncated := r.inventorySnapshot()
	if truncated || !reflect.DeepEqual(snapshot, r) {
		t.Fatal("snapshot changed evidence")
	}
	for _, b := range [][]byte{r.History, r.Capsule, r.CapsuleLastRead, r.CommandOutput, r.CommandStderr, r.Outer.Output, r.Outer.Stderr} {
		b[0] ^= 1
	}
	r.Outer.Outer.History[0].Stage = "changed"
	r.Completion.Original[0] ^= 1
	r.Completion.Numbers[0][0] ^= 1
	if snapshot.Completion == r.Completion || *snapshot.Completion == *r.Completion {
		t.Fatal("fixed packet snapshot aliases original")
	}
	if snapshot.CommandOutput[0] != 'a' || snapshot.CommandStderr[0] != 'b' || snapshot.Outer.Stderr[0] != 'c' || snapshot.History[0] != 'N' || snapshot.Outer.Outer.History[0].Stage != "model cleanup" {
		t.Fatal("snapshot aliases originals")
	}
}

func TestCOwnerInventoryComponentActualOuterSequence(t *testing.T) {
	var specs [10]cOwnerCompletionSpec
	for i, job := range cOwnerQualificationJobs() {
		s := coBootstrapSpecJob(t, job)
		s.Binding.Ordinal = i + 1
		s.Bootstrap.Expected.Ordinal = i + 1
		data, err := s.Bootstrap.Expected.marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.Bootstrap.CapsuleFile.Name(), data, 0600); err != nil {
			t.Fatal(err)
		}
		s.Outer.Launch.Args[4] = "v2-qualification"
		specs[i] = s
	}
	var runner completionRunner
	checked := 0
	proof := specs[0].Provenance
	// Mutation of caller-owned later inputs must not alter the frozen inventory.
	specs[0].Provenance = func(pid int) error {
		if pid == 0 {
			checked++
			if _, err := runner.runCOwnerQualification(context.Background(), specs[0], coQualificationTestFacts()); err == nil {
				t.Fatal("interleaved handoff")
			}
			if _, err := runner.inventoryCOwner(context.Background(), specs, coQualificationTestFacts()); err == nil {
				t.Fatal("interleaved inventory")
			}
			specs[9].Bootstrap.Expected.Image[0] ^= 1
			specs[9].Outer.Launch.Args[4] = "changed"
		}
		return proof(pid)
	}
	out, err := collectCOwnerInventoryHostComponent(context.Background(), &runner, specs, coQualificationTestFacts())
	if err != nil || !out.Complete || out.Attempts != 10 || checked != 1 {
		t.Fatal("actual outer inventory, modeled inner", out.Attempts, err)
	}
	for _, item := range out.Items {
		if !item.Receipt.Outer.Outer.Reaped || !item.Receipt.Outer.Outer.Absent || !metadataProducerAbsent(item.Receipt.Outer.Outer.PID) {
			t.Fatal("actual outer survived", item.Job)
		}
		if item.Job >= 10 && (!item.Receipt.Qualification.CommandFailed || len(item.Receipt.Outer.Output) == 0 || item.Receipt.Completion.SummaryLength != 0) {
			t.Fatal("pending failure/empty summary changed")
		}
	}
	if !runner.mu.TryLock() {
		t.Fatal("inventory retained lock")
	}
	runner.mu.Unlock()
}

func TestCOwnerInventoryComponentActualFailureStopsSequence(t *testing.T) {
	var specs [10]cOwnerCompletionSpec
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
		specs[i] = s
	}
	sentinel := errors.New("denied later provenance")
	calls := 0
	specs[1].Provenance = func(int) error { return sentinel }
	for i := 2; i < len(specs); i++ {
		specs[i].Provenance = func(int) error { calls++; return nil }
	}
	var runner completionRunner
	out, err := collectCOwnerInventoryHostComponent(context.Background(), &runner, specs, coQualificationTestFacts())
	if !errors.Is(err, sentinel) || out.Complete || out.Attempts != 2 || calls != 0 || out.Items[1].Receipt.Outer.Outer.PID != 0 {
		t.Fatal("failed preparation advanced", out.Attempts, calls, err)
	}
	first := out.Items[0].Receipt.Outer.Outer
	if !first.Reaped || !first.Absent || !metadataProducerAbsent(first.PID) {
		t.Fatal("prior actual outer survived")
	}
	if !runner.mu.TryLock() {
		t.Fatal("failure retained lock")
	}
	runner.mu.Unlock()
}

func TestCOwnerInventorySnapshotBoundsAndPayload(t *testing.T) {
	r := coInventoryModelReceipt(coInventoryModelSpecs(t)[0])
	r.CommandOutput, r.CommandStderr = make([]byte, (64<<10)+2), make([]byte, (64<<10)+2)
	r.Outer.Output, r.Outer.Stderr = make([]byte, (64<<10)+2), make([]byte, (64<<10)+2)
	r.Capsule, r.CapsuleLastRead = make([]byte, bootstrapCapsuleMax+2), make([]byte, bootstrapCapsuleMax+2)
	r.HistoryError, r.Outer.Error, r.Outer.Outer.Error = string(make([]byte, 4098)), string(make([]byte, 4098)), string(make([]byte, 4098))
	r.Outer.Outer.History[0].Stage, r.Outer.Outer.History[0].Error = string(make([]byte, 130)), string(make([]byte, 4098))
	snapshot, truncated := r.inventorySnapshot()
	if !truncated {
		t.Fatal("oversize evidence not flagged")
	}
	for _, b := range [][]byte{snapshot.CommandOutput, snapshot.CommandStderr, snapshot.Outer.Output, snapshot.Outer.Stderr} {
		if len(b) != (64<<10)+1 {
			t.Fatal("stdio overflow prefix", len(b))
		}
	}
	if len(snapshot.Capsule) != bootstrapCapsuleMax+1 || len(snapshot.CapsuleLastRead) != bootstrapCapsuleMax+1 || len(snapshot.HistoryError) != 4097 || len(snapshot.Outer.Error) != 4097 || len(snapshot.Outer.Outer.Error) != 4097 || len(snapshot.Outer.Outer.History[0].Stage) != 129 || len(snapshot.Outer.Outer.History[0].Error) != 4097 {
		t.Fatal("diagnostic prefix bounds")
	}
	out := emptyCOwnerInventory()
	out.Error, out.Items[0].Error, out.Items[0].Receipt = "failed inventory", "failed item", snapshot
	want := int64(unsafe.Sizeof(out)) + int64(unsafe.Sizeof(cCompletionPacket{})) + int64(len(snapshot.Outer.Outer.History))*int64(unsafe.Sizeof(bootstrapStep{})) + int64(len(out.Error)+len(out.Items[0].Error)+len(snapshot.History)+4*((64<<10)+1)+2*(bootstrapCapsuleMax+1)+4*4097+129)
	if out.retainedPayloadBytes() != want {
		t.Fatal("failed/original payload undercount", out.retainedPayloadBytes(), want)
	}
}

// Component-only host fixture. This explicitly bypasses whole-plan admission to
// exercise prior sequencing/alias/cleanup contracts with synthetic reservations.
// It is test-only and must never be used as a successful concrete-entry receipt.
func collectCOwnerInventoryHostComponent(ctx context.Context, runner *completionRunner, specs [10]cOwnerCompletionSpec, facts cOwnerQualificationFacts) (cOwnerInventory, error) {
	if !runner.mu.TryLock() {
		return emptyCOwnerInventory(), errors.New("component runner busy")
	}
	defer runner.mu.Unlock()
	return collectCOwnerInventory(ctx, specs, facts, runner.runCOwnerCheckedLocked)
}

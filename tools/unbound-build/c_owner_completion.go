// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Unwired internal native caller contract: six fixed held files plus a held root.
// Shared with whole-inventory preflight: these are additive reservations,
// not observed payload sizes or an estimate of the Go process heap.
const cOwnerHandoffEvidenceReserve = cOwnerHistoryMax + 1 + 4*((64<<10)+1)
const cOwnerV2HandoffReserve = cOwnerHandoffEvidenceReserve + 2*(bootstrapCapsuleMax+1) + cCompletionDecodeReserve

// Authentication/aggregate reservation are independent trusted capabilities.
type cOwnerCompletionSpec struct {
	Outer        completionSpec
	Binding      cOwnerBinding // Outer filled only from the actual Go-owned supervisor.
	ABI          cOwnerABI
	Files        [6]*os.File // command-input/output/error, history, fixed executable, source.
	Executable   [32]byte
	Provenance   func(int) error
	ReserveBytes func(int64) error
	Bootstrap    *cOwnerBootstrapHandoff // Required for v2; nil only for historical v1 fixtures.
}
type cOwnerCompletionReceipt struct {
	HistoryReadAttempted, CommandOutputReadAttempted, CommandStderrReadAttempted bool
	Qualification                                                                cOwnerQualificationResult // Comparison only; failed command evidence stays failed.
	Outer                                                                        completionReceipt
	History, CommandOutput, CommandStderr                                        []byte
	Capsule                                                                      []byte // Original bounded held FD11 bytes, including failed handoffs.
	CapsuleLastRead                                                              []byte // Last guarded read; may precede a metadata failure.
	CapsuleTruncated                                                             bool
	HistoryError                                                                 string
	Completion                                                                   *cCompletionPacket // Owned only after reservation/decode; nil for skipped evidence.
	CompletionDecoded                                                            bool
}
type cOwnerRoutes struct {
	root     *os.File
	rootPath string
	rootInfo os.FileInfo
	uid      uint32
	files    [6]bootstrapRoute
	controls *cOwnerBootstrapControls
}

func (r *cOwnerRoutes) close() error {
	if r.root == nil {
		return nil
	}
	return r.root.Close()
}
func (r *cOwnerRoutes) verify(guard func() error) error {
	check := bootstrapPrivateRouteCheck(r.root, r.rootPath, r.rootInfo, r.uid, r.files[:], 4)
	if err := check(guard); err != nil {
		return err
	}
	if r.controls != nil {
		return r.controls.verify()
	}
	return nil
}

func openCOwnerRoutes(s cOwnerCompletionSpec, guard func() error) (*cOwnerRoutes, error) {
	if guard == nil || !filepath.IsAbs(s.Outer.Launch.Dir) || filepath.Clean(s.Outer.Launch.Dir) != s.Outer.Launch.Dir {
		return nil, errors.New("noncanonical C owner root")
	}
	var path string
	e := bootstrapInputOperation(guard, func() (err error) { path, err = filepath.EvalSymlinks(s.Outer.Launch.Dir); return })
	if e != nil || path != s.Outer.Launch.Dir {
		return nil, errors.Join(errors.New("C owner root symlink"), e)
	}
	r := &cOwnerRoutes{rootPath: path, uid: uint32(os.Geteuid())}
	e = bootstrapInputOperation(guard, func() (err error) { r.root, err = os.Open(path); return })
	if e != nil {
		return nil, errors.Join(e, r.close())
	}
	e = bootstrapInputOperation(guard, func() (err error) { r.rootInfo, err = r.root.Stat(); return })
	if e != nil {
		return nil, errors.Join(e, r.close())
	}
	fail := func(e error) (*cOwnerRoutes, error) { return nil, errors.Join(e, r.close()) }
	names := []string{"command-input", "command-output", "command-error", "history", "fixture", "supervisor.c"}
	empty := sha256.Sum256(nil)
	for i, f := range s.Files {
		if f == nil {
			return fail(errors.New("missing C owner held file"))
		}
		var st os.FileInfo
		e := bootstrapInputOperation(guard, func() (err error) { st, err = f.Stat(); return })
		if e != nil {
			return fail(e)
		}
		if i < 4 && st.Size() != 0 {
			return fail(errors.New("nonfresh C owner file"))
		}
		route := filepath.Join(path, names[i])
		if i == 4 && (s.Binding.Job == 4 || s.Binding.Job == 12) {
			route = "/usr/bin/cc"
		}
		cap, access := int64(64<<10), syscall.O_RDWR
		if i == 3 {
			cap = cOwnerHistoryMax
		}
		if i >= 4 {
			cap = 64 << 20
			access = syscall.O_RDONLY
		}
		if i == 0 {
			access = syscall.O_RDONLY
		}
		r.files[i] = bootstrapRoute{file: f, path: route, initial: st, cap: cap, access: access}
		if i == 0 {
			r.files[i].digest = &empty
		}
		if i == 4 {
			r.files[i].digest = &s.Executable
		}
		if i == 5 {
			r.files[i].digest = &s.Binding.Input
			if s.Bootstrap != nil {
				r.files[i].digest = &s.Bootstrap.SourceFile
			}
		}
		for _, outer := range s.Outer.Launch.Files {
			if outer == nil {
				return fail(errors.New("missing C outer route"))
			}
			var ost os.FileInfo
			e := bootstrapInputOperation(guard, func() (err error) { ost, err = outer.Stat(); return })
			if e != nil || os.SameFile(st, ost) {
				return fail(errors.Join(errors.New("C inner/outer route alias"), e))
			}
		}
	}
	if e := r.verify(guard); e != nil {
		return fail(e)
	}
	return r, nil
}

func snapshotCOwnerPublications(routes *cOwnerRoutes, out *cOwnerCompletionReceipt, failureOnly bool, guard func() error) error {
	if routes == nil || out == nil {
		return errors.New("missing C publication snapshot")
	}
	var failures error
	streams := []struct {
		index     int
		data      *[]byte
		attempted *bool
	}{
		{3, &out.History, &out.HistoryReadAttempted},
		{1, &out.CommandOutput, &out.CommandOutputReadAttempted},
		{2, &out.CommandStderr, &out.CommandStderrReadAttempted},
	}
	for _, stream := range streams {
		if *stream.attempted {
			continue
		}
		var result bootstrapPublicationRead
		var err error
		if failureOnly {
			result, err = readBootstrapFailurePublication(routes.files[stream.index], routes.uid)
		} else {
			result, err = readBootstrapHeldPublication(routes.files[stream.index], routes.uid, guard)
		}
		if failureOnly || result.Attempted {
			*stream.data = result.Bytes
			*stream.attempted = true
		}
		failures = errors.Join(failures, err)
		if err != nil && !failureOnly {
			return failures
		}
	}
	return failures
}

// Outer cleanup never adopts an inner PID. Parsed fork lineage can be sealed only
// after the trusted qualified producer and fixed binding/inode provenance agree.
func (runner *completionRunner) runCOwner(ctx context.Context, input cOwnerCompletionSpec) (out cOwnerCompletionReceipt, err error) {
	return runner.runCOwnerChecked(ctx, input, nil)
}

// Fixed v2 qualification route only. Nil error means expected diagnostic
// behavior and independent outer cleanup, never a successful inner command.
func (runner *completionRunner) runCOwnerQualification(ctx context.Context, input cOwnerCompletionSpec, facts cOwnerQualificationFacts) (cOwnerCompletionReceipt, error) {
	return runner.runCOwnerChecked(ctx, input, &facts)
}

func (runner *completionRunner) runCOwnerChecked(ctx context.Context, input cOwnerCompletionSpec, qualification *cOwnerQualificationFacts) (out cOwnerCompletionReceipt, err error) {
	if !runner.mu.TryLock() {
		return out, errors.New("completion runner busy")
	}
	defer runner.mu.Unlock()
	return runner.runCOwnerCheckedLocked(ctx, input, qualification)
}

// runner.mu is held across one handoff or the complete fixed inventory.
func (runner *completionRunner) runCOwnerCheckedLocked(ctx context.Context, input cOwnerCompletionSpec, qualification *cOwnerQualificationFacts) (out cOwnerCompletionReceipt, err error) {
	defer func() {
		if err != nil {
			out.Qualification.Matched = false
		}
	}()
	if ctx == nil {
		return out, errors.New("missing C completion context")
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	budget, validBudget := input.Binding.Kind.budget()
	if !validBudget {
		return out, errors.New("invalid C completion profile")
	}
	ctx, cancel := context.WithDeadline(ctx, time.Now().Add(budget))
	defer cancel()
	s := input
	s.Outer.Launch.Args = append([]string(nil), input.Outer.Launch.Args...)
	s.Bootstrap = input.Bootstrap.snapshot()
	vector, e := cOwnerVectorDigest(s.Binding.Job)
	if e != nil || s.Binding.Outer != 0 || s.Binding.Vector != vector || s.Binding.Artifact != s.Outer.Expected || s.Executable == ([32]byte{}) || s.Provenance == nil || s.ReserveBytes == nil || !s.ABI.valid() || s.Outer.nativeFiles != nil || s.Outer.bootstrapFiles != nil || s.Outer.diagnosticEmptyOutput || s.Outer.readGuard != nil || s.Outer.Launch.Guard == nil {
		return out, errors.New("incomplete fixed C handoff")
	}
	b := s.Binding
	b.Outer = 2
	if !b.valid() {
		return out, errors.New("invalid fixed C binding")
	}
	var fixed cOwnerQualificationFacts
	var fixedQualification *cOwnerQualificationFacts
	if qualification != nil {
		fixed = *qualification
		fixedQualification = &fixed
		if fixed.Owner != s.ABI {
			return out, errors.New("qualification and owner ABI disagree")
		}
		if _, e := fixed.expectation(b); e != nil {
			return out, e
		}
	}
	var capsuleExpected []byte
	if s.Binding.Version == 2 {
		capsuleExpected, e = s.Bootstrap.commandBinding(s)
		if e != nil {
			return out, e
		}
	} else if s.Bootstrap != nil {
		return out, errors.New("bootstrap controls require v2 binding")
	}
	// Reserve all output maxima before launch, inside caller's unchanged aggregate.
	// Each of the four command/outer streams can retain one overflow sentinel
	// as failed evidence. Reserve those actual bytes before a child is born.
	byteReserve := int64(cOwnerHandoffEvidenceReserve)
	if s.Bootstrap != nil {
		byteReserve = int64(cOwnerV2HandoffReserve)
	}
	if e = bootstrapInputOperation(ctx.Err, func() error { return s.ReserveBytes(byteReserve) }); e != nil {
		return out, e
	}
	if e = bootstrapInputOperation(ctx.Err, func() error { return s.Provenance(0) }); e != nil {
		return out, e
	}
	originalGuard := s.Outer.Launch.Guard
	readAuthority := func(stage string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		original := originalGuard(stage)
		return errors.Join(original, ctx.Err())
	}
	var controls *cOwnerBootstrapControls
	if s.Bootstrap != nil {
		controls, out.Capsule, e = openCOwnerBootstrapControls(s, capsuleExpected, func() error { return readAuthority("C-bootstrap-controls") })
		out.CapsuleTruncated = len(out.Capsule) > bootstrapCapsuleMax
		if e != nil {
			out.HistoryError = e.Error()
			return out, e
		}
	}
	if controls != nil {
		defer func() { out.CapsuleLastRead = bytes.Clone(controls.lastCapsule) }()
	}
	routes, e := openCOwnerRoutes(s, func() error { return readAuthority("C-bootstrap-controls") })
	if e != nil {
		return out, e
	}
	routes.controls = controls
	defer func() { err = errors.Join(err, routes.close()) }()
	snapshot := func(failureOnly bool) error {
		return snapshotCOwnerPublications(routes, &out, failureOnly, func() error { return readAuthority("C-history-checked") })
	}

	defer func() {
		if err != nil {
			e := snapshot(true)
			err = errors.Join(err, e)
			out.HistoryError = err.Error()
		}
	}()
	s.Outer.readGuard = readAuthority
	s.Outer.Launch.Guard = func(stage string) error {
		return routes.verify(func() error { return readAuthority(stage) })
	}

	var files [7]*os.File
	files[0] = routes.root
	copy(files[1:], s.Files[:])
	s.Outer.nativeFiles = &files
	if s.Bootstrap != nil {
		s.Outer.bootstrapFiles = &[2]*os.File{s.Bootstrap.CapsuleFile, s.Bootstrap.ImageFile}
	}
	// A v2 pending diagnostic still publishes a nonempty packet with an empty summary.
	s.Outer.diagnosticEmptyOutput = false
	out.Outer, err = runner.runLocked(ctx, s.Binding.Kind, s.Outer, func(actual int, summary, stderr []byte) error {
		if e := s.Provenance(actual); e != nil {
			return e
		} // Before interpreting any C header/PID.
		if e := routes.verify(func() error { return readAuthority("C-history-checked") }); e != nil {
			return e
		}
		if e := snapshot(false); e != nil {
			return e
		}
		b := s.Binding
		b.Outer = actual
		h, e := parseCOwnerHistory(out.History, b)
		if e != nil {
			return e
		}
		if s.Binding.Version == 2 {
			p, decodeErr := parseCCompletionPacket(summary)
			if decodeErr != nil {
				return decodeErr
			}
			out.Completion, out.CompletionDecoded = &p, true
			if e := compareCCompletionPacket(p, s, b, h, out.Capsule, controls.lastCapsule,
				routes.files[5].initial.Size(), controls.image.initial.Size(), fixedQualification); e != nil {
				return e
			}
			summary = out.Completion.Summary[:out.Completion.SummaryLength]
		}
		if qualification != nil {
			out.Qualification, e = checkCOwnerQualification(h, summary, b, fixed)
		} else {
			e = checkCOwnerHistory(h, summary, b, s.ABI)
		}
		if e != nil {
			return e
		}
		// Qualification jobs have no command output; compiler diagnostics are errors.
		if len(out.CommandOutput) != 0 || len(out.CommandStderr) != 0 || len(stderr) != 0 {
			return errors.New("unexpected fixed C command output")
		}
		original := [][]byte{out.CommandOutput, out.CommandStderr, out.History}
		if e := s.Outer.Launch.Guard("C-history-checked"); e != nil {
			return e
		}
		for i, index := range []int{1, 2, 3} {
			result, e := readBootstrapHeldPublication(routes.files[index], routes.uid, func() error { return readAuthority("C-history-checked") })
			after := result.Bytes
			if e != nil || !bytes.Equal(original[i], after) {
				return errors.Join(errors.New("C held evidence changed after check"), e)
			}
		}
		return nil
	})
	return out, err
}

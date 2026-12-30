// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"slices"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// RunFilterPublisher is the separate resolver-filter installed boundary. No
// source config/receipt/flag can supply its absent private native qualification.
// Refuse before opening stores, F/network, native DNS or resource operations.
func RunFilterPublisher(context.Context, io.Writer) error { return ErrNativeQualification }
func RunManualFilterPublisher(context.Context, io.Reader, io.Writer) error {
	return ErrNativeQualification
}

// The ledger stores the manual digest alone. Carry the length from the
// verified held section so the resolver can also bound this copy exactly.
type filterManualReader interface {
	io.Reader
	Size() int64
}

// Implementations belong to the fixed original-child/held-staging factory, not
// HTTP/CLI request handlers. The factory/role/FD issuer remains unqualified.
type filterUpdateIO interface {
	admission(*filterStore) error
	// Keep the job's report available for comparison through cleanup.
	produce(context.Context) (*filtering.Manifest, error)
	// A nil error proves that staging can be reclaimed. Discard is true
	// when the worker retired after cancellation or expiry.
	retire(context.Context) (discard bool, err error)
	runs() []io.Reader          // P's own retained precreated files; no caller-selected paths
	manual() (io.Reader, error) // actual root-protected current manual snapshot
	outputs() (io.Writer, io.Writer, error)
	seal(context.Context, filtering.Candidate) error // exact readback, file+directory durability
	verifySeal(filtering.Candidate) error
	artifacts(filtering.Candidate) (io.Reader, io.Reader, filterManualReader, error)
	close() error // one close per remaining owned descriptor, no file disposal
}
type filterPlan struct {
	owner     *filterStore
	candidate filtering.Candidate
	// Actual retained artifact owner, not digest-only publication instructions.
	artifacts filterUpdateIO
}
type filterNative interface {
	admission(*filterStore) error
	// Exact installed readback, all-worker/in-flight RPZ+cache settlement,
	// independent DNSSEC/alias/query postconditions and actual owned cleanup.
	// Neither command exit nor a point query supplies this private capability.
	apply(context.Context, filterPlan) ([32]byte, error)
}

// runFilterRefresh is the connected P transaction over the real shared durable
// store/streaming compiler. Portable tests replace I/O only. This function does
// not issue native authority; installed entry remains refusing. Busy generation
// commitment precedes F launch; Pending commitment precedes DNS effects.
func runFilterRefresh(ctx context.Context, s *filterStore, job filterUpdateIO, native filterNative, now uint64) (result error) {
	return runFilterUpdate(ctx, s, job, native, now, false)
}
func runFilterUpdate(ctx context.Context, s *filterStore, job filterUpdateIO, native filterNative, now uint64, manualEdit bool) (result error) {
	if ctx == nil || !s.ready() || job == nil || native == nil || job.admission(s) != nil || native.admission(s) != nil {
		return ErrNativeQualification
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 10*time.Minute || now == 0 || now < s.state.LastAttempt || !manualEdit && s.state.LastAttempt != 0 && now-s.state.LastAttempt < 86400 {
		return ErrUnavailable
	}
	policy, e := s.policy.compilerPolicy()
	if e != nil {
		return e
	}
	releaseWriter := true
	defer func() {
		if !s.disk.closeStartup() {
			result = ErrUnavailable
		}
		// After reserving a generation, require both known cleanup and
		// a confirmed return to Clean before releasing the original writer.
		if releaseWriter {
			s.disk.closeLock()
			if s.disk.uncertain || s.disk.held[7] >= 0 {
				result = ErrUnavailable
			}
		}
	}()
	if filtering.ContextErr(ctx) != nil {
		return ErrUnavailable
	}
	prior := *s.state
	state := prior
	state.Phase = "Updating"
	state.MaxGeneration++
	if manualEdit {
		state.Operation = "Manual"
	} else {
		state.LastAttempt = now
		state.Failure = ""
	}
	if e = s.put(state); e != nil {
		return e
	}
	releaseWriter = false
	finish := func(clean filterState) error {
		if err := s.put(clean); err != nil {
			return err
		}
		releaseWriter = true
		return nil
	}
	// Finish worker admission before the last cancellation check. Until
	// produce starts, we can still restore the unused daily attempt.
	if filtering.ContextErr(ctx) == nil && job.admission(s) != nil {
		return ErrUnavailable
	}
	if !s.updatingCurrent() {
		return ErrUnavailable
	}
	if filtering.ContextErr(ctx) != nil {
		// No worker was invoked. Keep the reserved generation and restore
		// the prior attempt and acknowledged state through a durable write.
		prior.MaxGeneration = state.MaxGeneration
		if e = finish(prior); e != nil {
			return e
		}
		return ErrUnavailable
	}
	report, produceErr := job.produce(ctx)
	// Capture the bounded reply before retirement can change it. Even a
	// missing or oversized reply requires original-child retirement.
	var manifest filtering.Manifest
	captured := produceErr == nil && report != nil &&
		len(report.Sources) <= filtering.MaxSources && len(report.Runs) <= filtering.MaxSources
	if captured {
		manifest.Sources = slices.Clone(report.Sources)
		manifest.Runs = slices.Clone(report.Runs)
	}
	reportMatches := func() bool {
		return captured && slices.Equal(manifest.Sources, report.Sources) && slices.Equal(manifest.Runs, report.Runs)
	}
	discard, e := job.retire(ctx)
	if e != nil || !s.updatingCurrent() {
		return ErrUnavailable
	}
	reject := func() error {
		// Compilation or sealing can fail after the retirement check.
		// Keep the workspace for recovery if the reservation was lost.
		if !s.updatingCurrent() || job.close() != nil {
			return ErrUnavailable
		}
		next := *s.state
		next.Phase = "Clean"
		if !manualEdit {
			next.Failure = "source-rejected"
		}
		next.Pending = nil
		next.Manifest = nil
		next.Manual = ""
		next.Operation = ""
		if finish(next) != nil {
			return ErrUnavailable
		}
		return ErrInput
	}
	if discard || filtering.ContextErr(ctx) != nil || !reportMatches() || !s.state.validManifest(policy, manifest) {
		return reject()
	}
	policy, e = s.compilerPolicy()
	if e != nil {
		return reject()
	}
	var candidate filtering.Candidate
	var manualHash string
	if manualEdit {
		compiler, ok := job.(interface {
			compileManual(context.Context, *filterStore) (filtering.Candidate, filtering.Artifact, error)
		})
		if !ok {
			return reject()
		}
		var m filtering.Artifact
		candidate, m, e = compiler.compileManual(ctx, s)
		manualHash = m.SHA256
	} else {
		runs := job.runs()
		if len(runs) == 0 || len(runs) != len(manifest.Runs) || filtering.ContextErr(ctx) != nil || !reportMatches() {
			return reject()
		}
		manual, err := job.manual()
		if err != nil || manual == nil || filtering.ContextErr(ctx) != nil {
			return reject()
		}
		catalog, rpz, err := job.outputs()
		if err != nil || catalog == nil || rpz == nil {
			return reject()
		}
		for i, run := range runs {
			if run == nil {
				return reject()
			}
			runs[i] = filterStageReader{ctx, run}
		}
		sum := sha256.New()
		candidate, e = filtering.Compile(policy, manifest, runs, filterStageReader{ctx, io.TeeReader(manual, sum)},
			filterStageWriter{ctx, catalog}, filterStageWriter{ctx, rpz}, s.state.MaxGeneration)
		manualHash = hex.EncodeToString(sum.Sum(nil))
		if e != nil || manualHash != s.state.AckManual || filtering.ContextErr(ctx) != nil || !reportMatches() {
			return reject()
		}
		e = job.seal(ctx, candidate)
	}
	if e != nil || !digestText(manualHash) || !reportMatches() {
		return reject()
	}
	if filtering.ContextErr(ctx) != nil || job.admission(s) != nil || native.admission(s) != nil ||
		job.verifySeal(candidate) != nil || filtering.ContextErr(ctx) != nil || !reportMatches() {
		return reject()
	}
	state = *s.state
	state.Phase = "Pending"
	state.Pending = &candidate
	state.Manifest = &manifest
	state.Manual = manualHash
	if e = s.put(state); e != nil {
		return e
	}
	// Recheck the writer's evidence on both sides of the adapter. The
	// filesystem observations can themselves outlast the job.
	pendingReady := func() bool {
		return filtering.ContextErr(ctx) == nil && s.pendingCurrent() && reportMatches() && filtering.ContextErr(ctx) == nil
	}
	if !pendingReady() {
		return ErrUnavailable
	}
	settlement, e := native.apply(ctx, filterPlan{owner: s, candidate: candidate, artifacts: job})
	if e != nil || settlement == ([32]byte{}) || !pendingReady() {
		return ErrUnavailable
	}
	if job.close() != nil || !reportMatches() {
		return ErrUnavailable
	}
	state = *s.state
	state.Phase = "Clean"
	previous := state.acknowledged()
	state.Previous = &previous
	state.Slot = candidate.Slot
	state.AckGeneration = candidate.Generation
	state.Catalog = candidate.Catalog
	state.RPZ = candidate.RPZ
	if !manualEdit {
		state.LastSuccess = now
	}
	state.Sources = append([]filtering.Receipt(nil), manifest.Sources...)
	state.AckManual = state.Manual
	state.Settlement = hex.EncodeToString(settlement[:])
	state.Pending = nil
	state.Manifest = nil
	state.Manual = ""
	state.Operation = ""
	// Finish any cleanup we started, then check the job before beginning
	// the Clean replacement. Once started, its durable outcome governs.
	if filtering.ContextErr(ctx) != nil {
		return ErrUnavailable
	}
	return finish(state)
}

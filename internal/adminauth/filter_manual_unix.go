// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"syscall"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// A revision is request data, not authentication or a live owner capability.
// The original admitted management-child path must supply its authorized edit;
// this compiler cannot create that admission or perform native publication.
type filterManualRevision struct {
	policy, incarnation, manual string
	generation                  uint32
	catalog                     filtering.Artifact
}

func (s *filterStore) manualRevision() filterManualRevision {
	return filterManualRevision{s.policyHash, s.policy.Incarnation, s.state.AckManual, s.state.AckGeneration, s.state.Catalog}
}

// compileManual uses the actual held current files and the same production RPZ
// compiler as feed refresh. Call only after actual original M retirement, while
// retaining the root Updating reservation. No F is launched or feed fetched.
func (w *filterWork) compileManual(ctx context.Context, s *filterStore, expected filterManualRevision, edit filtering.ManualEdit) (filtering.Candidate, filtering.Artifact, error) {
	var empty filtering.Candidate
	if w == nil || s == nil || s.policy == nil || s.state == nil || s.disk == nil || s.disk.uncertain || s.disk.held[7] < 0 || s.state.Phase != "Updating" || s.state.MaxGeneration <= s.state.AckGeneration || expected != s.manualRevision() || !w.retired || w.guard() != nil || w.currentCatalog.file != nil || w.manualNext.file != nil {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	policy, e := s.policy.compilerPolicy()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	if e = filtering.ContextErr(ctx); e != nil {
		return empty, filtering.Artifact{}, e
	}
	manual, e := w.openManual()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	if e = filtering.ContextErr(ctx); e != nil {
		return empty, filtering.Artifact{}, e
	}
	w.manualNext.file, e = w.dir.OpenFile("manual-next", os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	info, e := w.manualNext.file.Stat()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	facts, e := w.calls.facts(info)
	if e != nil || !filterRunFacts(facts, true) {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	w.created["manual-next"] = facts
	w.manualArtifact, e = filtering.EditManual(filterStageReader{ctx, manual}, s.state.AckManual, edit,
		filterStageWriter{ctx, w.manualNext.file})
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	if filtering.ContextErr(ctx) != nil || w.calls.sync(w.manualNext.file) != nil || filtering.ContextErr(ctx) != nil {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	// Only the fixed current catalog name inside the protected resolver owner
	// directory is accepted, never a request or feed-supplied path.
	w.currentCatalog.file, e = w.base.OpenFile("filter.catalog", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	info, e = w.currentCatalog.file.Stat()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	w.currentCatalogFacts, e = w.calls.facts(info)
	f := w.currentCatalogFacts
	if e != nil || f.uid != 0 || f.mode&0o177777 != 0o100600 || f.links != 1 || f.size != expected.catalog.Bytes {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	if e = filtering.ContextErr(ctx); e != nil {
		return empty, filtering.Artifact{}, e
	}
	// Hash the manual bytes consumed in each pass. A later readback alone
	// cannot detect a different valid rule restored before sealing.
	compile := func(file *os.File, rules filtering.Artifact, generation uint32, catalog, rpz io.Writer) (filtering.Candidate, error) {
		sum := sha256.New()
		input := io.TeeReader(io.NewSectionReader(file, 0, rules.Bytes), sum)
		c, err := filtering.CompileRetained(policy, s.state.Sources, expected.catalog,
			filterStageReader{ctx, io.NewSectionReader(w.currentCatalog.file, 0, f.size)},
			filterStageReader{ctx, input}, filterStageWriter{ctx, catalog}, filterStageWriter{ctx, rpz}, generation)
		if err != nil {
			return empty, err
		}
		if filtering.ContextErr(ctx) != nil || hex.EncodeToString(sum.Sum(nil)) != rules.SHA256 {
			return empty, ErrUnavailable
		}
		return c, nil
	}
	// Replay the acknowledged generation from the held catalog and original
	// rules. This checks their joint meaning, including manual-only rows,
	// protection and the RPZ serial, without creating another output file.
	original := filtering.Artifact{Bytes: w.manualFacts.size, SHA256: expected.manual}
	policy.RPZSlot = s.state.Slot
	prior, e := compile(w.manual.file, original, expected.generation, io.Discard, io.Discard)
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	if prior.Catalog != expected.catalog || prior.RPZ != s.state.RPZ {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	cat, rpz, e := w.outputs()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	policy, e = s.compilerPolicy()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	candidate, e := compile(w.manualNext.file, w.manualArtifact, s.state.MaxGeneration, cat, rpz)
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	// Seal checks the protected inputs and staged candidate after final sync.
	if e = w.seal(ctx, candidate); e != nil {
		return empty, filtering.Artifact{}, e
	}
	return candidate, w.manualArtifact, nil
}

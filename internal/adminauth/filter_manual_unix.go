// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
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
func (w *filterWork) compileManual(s *filterStore, expected filterManualRevision, edit filtering.ManualEdit) (filtering.Candidate, filtering.Artifact, error) {
	var empty filtering.Candidate
	if w == nil || s == nil || s.policy == nil || s.state == nil || s.disk == nil || s.disk.uncertain || s.disk.held[7] < 0 || s.state.Phase != "Updating" || s.state.MaxGeneration <= s.state.AckGeneration || expected != s.manualRevision() || !w.retired || w.guard() != nil || w.currentCatalog.file != nil || w.manualNext.file != nil {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	policy, e := s.policy.compilerPolicy()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	manual, e := w.openManual()
	if e != nil {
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
	w.manualArtifact, e = filtering.EditManual(manual, s.state.AckManual, edit, w.manualNext.file)
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	if w.calls.sync(w.manualNext.file) != nil {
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
	cat, rpz, e := w.outputs()
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	candidate, e := filtering.CompileRetained(policy, expected.catalog, io.NewSectionReader(w.currentCatalog.file, 0, f.size), io.NewSectionReader(w.manualNext.file, 0, w.manualArtifact.Bytes), cat, rpz, s.state.MaxGeneration)
	if e != nil {
		return empty, filtering.Artifact{}, e
	}
	// Recheck the current path AND held descriptor after consuming every byte.
	held, he := w.currentCatalog.file.Stat()
	named, ne := w.base.Lstat("filter.catalog")
	if he != nil || ne != nil {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	hf, he := w.calls.facts(held)
	nf, ne := w.calls.facts(named)
	if he != nil || ne != nil || hf != f || nf != f || w.verifyManualNext() != nil || w.seal(candidate) != nil {
		return empty, filtering.Artifact{}, ErrUnavailable
	}
	return candidate, w.manualArtifact, nil
}

func (w *filterWork) verifyManualNext() error {
	if w.manualNext.file == nil {
		return ErrUnavailable
	}
	h, e := w.manualNext.file.Stat()
	n, e2 := w.dir.Lstat("manual-next")
	if e != nil || e2 != nil {
		return ErrUnavailable
	}
	hf, e := w.calls.facts(h)
	nf, e2 := w.calls.facts(n)
	if e != nil || e2 != nil || hf != nf || !filterIdentity(hf, w.created["manual-next"]) || hf.size != w.manualArtifact.Bytes {
		return ErrUnavailable
	}
	return filterReadback(io.NewSectionReader(w.manualNext.file, 0, hf.size), w.manualArtifact)
}

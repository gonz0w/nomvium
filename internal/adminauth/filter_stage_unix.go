// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"context"
	"io"
	"os"
	"strconv"
	"syscall"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const filterManualPath = "/etc/nomvium/filter.manual"

type filterWorkCalls struct {
	openBase   func() (*os.Root, error)
	statBase   func() (os.FileInfo, error)
	openManual func() (*os.File, error)
	manualStat func() (os.FileInfo, error)
	facts      func(os.FileInfo) (verifierFacts, error)
	sync       func(*os.File) error
}

func filterFileFacts(i os.FileInfo) (verifierFacts, error) {
	if i == nil {
		return verifierFacts{}, ErrUnavailable
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok {
		return verifierFacts{}, ErrUnavailable
	}
	return nativeVerifierFacts(*s), nil
}
func filterIdentity(a, b verifierFacts) bool {
	return a.device == b.device && a.inode == b.inode && a.uid == b.uid && a.gid == b.gid && a.mode == b.mode && a.links == b.links && a.flags == b.flags && a.generation == b.generation
}

type filterHeldFile struct {
	file      *os.File
	attempted bool
}

func (f *filterHeldFile) close() error {
	if f.file == nil {
		return nil
	}
	if f.attempted {
		return ErrUnavailable
	}
	f.attempted = true
	return f.file.Close()
}

type filterWork struct {
	base, dir                               *os.Root
	name                                    string
	baseFacts, dirFacts                     verifierFacts
	readers, writers                        []filterHeldFile
	runFacts                                []verifierFacts
	created                                 map[string]verifierFacts
	catalog, rpz, manual, baseSync, dirSync filterHeldFile
	manualFacts                             verifierFacts
	currentCatalog, manualNext              filterHeldFile
	currentCatalogFacts                     verifierFacts
	sealed                                  *filtering.Candidate
	sealedFacts                             [3]verifierFacts
	manualArtifact                          filtering.Artifact
	calls                                   filterWorkCalls
	retired, closed, uncertain              bool
	baseCloseTried, dirCloseTried           bool
}

func newFilterWork(s *filterStore, calls *filterWorkCalls) (w *filterWork, result error) {
	w = &filterWork{created: make(map[string]verifierFacts)}
	w.calls = filterWorkCalls{
		openBase: func() (*os.Root, error) { return os.OpenRoot(filterNames()[6]) },
		statBase: func() (os.FileInfo, error) { return os.Stat(filterNames()[6]) },
		openManual: func() (*os.File, error) {
			return os.OpenFile(filterManualPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		},
		manualStat: func() (os.FileInfo, error) { return os.Lstat(filterManualPath) }, facts: filterFileFacts, sync: func(f *os.File) error { return f.Sync() },
	}
	if calls != nil {
		w.calls = *calls
	}
	if s == nil || s.state == nil || s.state.Phase != "Updating" || s.disk == nil || s.disk.held[7] < 0 || s.disk.uncertain {
		return w, ErrUnavailable
	}
	switch s.state.Operation {
	case "":
		w.readers = make([]filterHeldFile, filtering.MaxSources)
		w.writers = make([]filterHeldFile, filtering.MaxSources)
		w.runFacts = make([]verifierFacts, filtering.MaxSources)
	case "Manual":
		// Manual compilation consumes the acknowledged catalog and rules.
	default:
		return w, ErrUnavailable
	}
	var e error
	w.base, e = w.calls.openBase()
	if e != nil {
		return w, e
	}
	stat, e := w.base.Stat(".")
	if e != nil {
		return w, e
	}
	w.baseFacts, e = w.calls.facts(stat)
	if e != nil || !filterIdentity(w.baseFacts, s.disk.facts[6]) || !w.namedBaseMatches() {
		return w, ErrUnavailable
	}
	w.name = "work-" + strconv.FormatUint(uint64(s.state.MaxGeneration), 10)
	// O_EXCL-equivalent fresh directory: never adopt/remove a preexisting job.
	if e = w.base.Mkdir(w.name, 0o700); e != nil {
		return w, e
	}
	stat, e = w.base.Stat(".")
	if e != nil {
		return w, e
	}
	current, e := w.calls.facts(stat)
	old := w.baseFacts
	old.links = current.links
	if e != nil || !filterIdentity(old, current) {
		return w, ErrUnavailable
	}
	w.baseFacts = current
	w.dir, e = w.base.OpenRoot(w.name)
	if e != nil {
		return w, e
	}
	stat, e = w.dir.Stat(".")
	if e != nil {
		return w, e
	}
	w.dirFacts, e = w.calls.facts(stat)
	if e != nil || w.dirFacts.uid != 0 || w.dirFacts.mode&0o177777 != 0o040700 || w.dirFacts.links == 0 {
		return w, ErrUnavailable
	}
	w.baseSync.file, e = w.base.Open(".")
	if e != nil {
		return w, e
	}
	w.dirSync.file, e = w.dir.Open(".")
	if e != nil {
		return w, e
	}
	for i := range w.writers {
		name := "run" + strconv.Itoa(i)
		w.writers[i].file, e = w.dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if e != nil {
			return w, e
		}
		w.readers[i].file, e = w.dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return w, e
		}
		a, ae := w.writers[i].file.Stat()
		b, be := w.readers[i].file.Stat()
		if ae != nil || be != nil {
			return w, ErrUnavailable
		}
		fa, ae := w.calls.facts(a)
		fb, be := w.calls.facts(b)
		if ae != nil || be != nil || fa != fb || !filterRunFacts(fa, true) {
			return w, ErrUnavailable
		}
		w.runFacts[i] = fa
		w.created[name] = fa
	}
	if w.calls.sync(w.dirSync.file) != nil || w.calls.sync(w.baseSync.file) != nil || w.guard() != nil {
		return w, ErrUnavailable
	}
	return w, nil
}
func filterRunFacts(f verifierFacts, empty bool) bool {
	return f.uid == 0 && f.mode&0o177777 == 0o100600 && f.links == 1 && f.size >= 0 && f.size <= filtering.MaxRunBytes && (!empty || f.size == 0)
}
func (w *filterWork) guard() error {
	if w == nil || w.base == nil || w.dir == nil || w.uncertain || !w.namedBaseMatches() {
		return ErrUnavailable
	}
	a, e := w.base.Stat(".")
	b, e2 := w.base.Lstat(w.name)
	c, e3 := w.dir.Stat(".")
	if e != nil || e2 != nil || e3 != nil {
		return ErrUnavailable
	}
	fa, e := w.calls.facts(a)
	fb, e2 := w.calls.facts(b)
	fc, e3 := w.calls.facts(c)
	if e != nil || e2 != nil || e3 != nil || fb != fc || !filterIdentity(fa, w.baseFacts) || !filterIdentity(fc, w.dirFacts) {
		return ErrUnavailable
	}
	return nil
}

func (w *filterWork) namedBaseMatches() bool {
	info, err := w.calls.statBase()
	if err != nil {
		return false
	}
	named, err := w.calls.facts(info)
	return err == nil && filterIdentity(named, w.baseFacts)
}
func (w *filterWork) closeWriters() error {
	var bad bool
	for i := range w.writers {
		if w.writers[i].close() != nil {
			bad = true
		}
	}
	if bad {
		w.uncertain = true
		return ErrUnavailable
	}
	return nil
}
func (w *filterWork) markRetired() error {
	if w.guard() != nil {
		return ErrUnavailable
	}
	for i := range w.readers {
		f, e := w.readers[i].file.Stat()
		n, e2 := w.dir.Lstat("run" + strconv.Itoa(i))
		if e != nil || e2 != nil {
			return ErrUnavailable
		}
		ff, e := w.calls.facts(f)
		nf, e2 := w.calls.facts(n)
		if e != nil || e2 != nil || ff != nf || !filterIdentity(ff, w.runFacts[i]) || !filterRunFacts(ff, false) {
			return ErrUnavailable
		}
		w.runFacts[i] = ff
	}
	w.retired = true
	return nil
}
func (w *filterWork) runs(receipts []filtering.RunReceipt) []io.Reader {
	if !w.retired || w.closed || w.guard() != nil || len(receipts) == 0 || len(receipts) > len(w.readers) {
		return nil
	}
	// F fills a contiguous prefix of the fixed endpoints. Verify all
	// observations made at retirement before releasing any reader.
	for i, observed := range w.runFacts {
		var size int64
		if i < len(receipts) {
			size = receipts[i].Bytes
			if size <= 0 {
				return nil
			}
		}
		if observed.size != size {
			return nil
		}
	}
	if !w.stableRuns() {
		return nil
	}
	out := make([]io.Reader, len(receipts))
	for i := range out {
		out[i] = io.NewSectionReader(w.readers[i].file, 0, filtering.MaxRunBytes+1)
	}
	return out
}

// A digest covers only bytes consumed by the compiler. Keep checking the
// retirement observations for the whole set, including unused endpoints.
// Manual jobs have no run files.
func (w *filterWork) stableRuns() bool {
	for i, observed := range w.runFacts {
		name := "run" + strconv.Itoa(i)
		if !w.stableInput(w.readers[i].file, func() (os.FileInfo, error) { return w.dir.Lstat(name) }, observed) {
			return false
		}
	}
	return true
}

func (w *filterWork) openManual() (io.Reader, error) {
	if !w.retired || w.guard() != nil || w.manual.file != nil {
		return nil, ErrUnavailable
	}
	// Both roles pass here after retirement and before protected rule
	// access. Only feed updates should have any workspace members yet.
	if _, err := w.stageEntries(); err != nil {
		return nil, ErrUnavailable
	}
	n, e := w.calls.manualStat()
	if e != nil {
		return nil, e
	}
	expected, e := w.calls.facts(n)
	if e != nil || expected.uid != 0 || expected.mode&0o177777 != 0o100600 || expected.links != 1 || expected.size < 0 || expected.size > filtering.MaxArtifactBytes {
		return nil, ErrConfiguration
	}
	w.manual.file, e = w.calls.openManual()
	if e != nil {
		return nil, e
	}
	held, e := w.manual.file.Stat()
	if e != nil {
		return nil, e
	}
	actual, e := w.calls.facts(held)
	if e != nil || actual != expected {
		return nil, ErrUnavailable
	}
	w.manualFacts = actual
	return io.NewSectionReader(w.manual.file, 0, actual.size), nil
}
func (w *filterWork) outputs() (io.Writer, io.Writer, error) {
	if !w.retired || w.guard() != nil || w.catalog.file != nil || w.rpz.file != nil {
		return nil, nil, ErrUnavailable
	}
	var e error
	w.catalog.file, e = w.dir.OpenFile("catalog", os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if e != nil {
		return nil, nil, e
	}
	info, e := w.catalog.file.Stat()
	if e != nil {
		return nil, nil, e
	}
	facts, e := w.calls.facts(info)
	if e != nil || !filterRunFacts(facts, true) {
		return nil, nil, ErrUnavailable
	}
	w.created["catalog"] = facts
	w.rpz.file, e = w.dir.OpenFile("rpz", os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if e != nil {
		return nil, nil, e
	}
	info, e = w.rpz.file.Stat()
	if e != nil {
		return nil, nil, e
	}
	facts, e = w.calls.facts(info)
	if e != nil || !filterRunFacts(facts, true) {
		return nil, nil, ErrUnavailable
	}
	w.created["rpz"] = facts
	return w.catalog.file, w.rpz.file, nil
}

// stagedFacts requires both views to still designate the original work file.
func (w *filterWork) stagedFacts(name string, file *os.File, size int64) (verifierFacts, error) {
	original, owned := w.created[name]
	if !owned || file == nil {
		return verifierFacts{}, ErrUnavailable
	}
	info, heldErr := file.Stat()
	named, routeErr := w.dir.Lstat(name)
	if heldErr != nil || routeErr != nil {
		return verifierFacts{}, ErrUnavailable
	}
	held, heldErr := w.calls.facts(info)
	route, routeErr := w.calls.facts(named)
	if heldErr != nil || routeErr != nil || held != route ||
		!filterIdentity(held, original) || held.size != size {
		return verifierFacts{}, ErrUnavailable
	}
	return held, nil
}

type filterStagedArtifact struct {
	name string
	file *os.File
	want filtering.Artifact
}

func (w *filterWork) stagedArtifacts(c filtering.Candidate) []filterStagedArtifact {
	staged := []filterStagedArtifact{
		{"catalog", w.catalog.file, c.Catalog},
		{"rpz", w.rpz.file, c.RPZ},
	}
	if w.manualNext.file != nil {
		staged = append(staged, filterStagedArtifact{"manual-next", w.manualNext.file, w.manualArtifact})
	}
	return staged
}

func (w *filterWork) seal(ctx context.Context, c filtering.Candidate) error {
	if !w.retired || w.sealed != nil || w.guard() != nil || w.manual.file == nil || w.catalog.file == nil || w.rpz.file == nil {
		return ErrUnavailable
	}
	var observed [3]verifierFacts

	// Complete durable writes before observing the whole candidate. Manual-next
	// was synced when it was written, before it was consumed by the compiler.
	for _, file := range []*os.File{w.catalog.file, w.rpz.file, w.dirSync.file} {
		if filtering.ContextErr(ctx) != nil || w.calls.sync(file) != nil {
			return ErrUnavailable
		}
	}
	if filtering.ContextErr(ctx) != nil || w.guard() != nil {
		return ErrUnavailable
	}
	for i, item := range w.stagedArtifacts(c) {
		facts, err := w.stagedFacts(item.name, item.file, item.want.Bytes)
		if err != nil || filterReadback(filterStageReader{ctx, io.NewSectionReader(item.file, 0, filtering.MaxArtifactBytes+1)}, item.want) != nil {
			return ErrUnavailable
		}
		observed[i] = facts
	}

	if err := w.verifyObservations(c, observed); err != nil {
		return err
	}
	if err := filtering.ContextErr(ctx); err != nil {
		return err
	}
	w.sealed, w.sealedFacts = &c, observed
	return nil
}

// verifySeal rechecks the same observations before Pending and at reader
// handoff. It does not rehash files or authorize native operations.
func (w *filterWork) verifySeal(c filtering.Candidate) error {
	if w == nil || w.closed || w.sealed == nil || *w.sealed != c {
		return ErrUnavailable
	}
	return w.verifyObservations(c, w.sealedFacts)
}

func (w *filterWork) verifyObservations(c filtering.Candidate, observed [3]verifierFacts) error {
	if w.guard() != nil || !w.stableRuns() {
		return ErrUnavailable
	}
	if !w.stableInput(w.manual.file, w.calls.manualStat, w.manualFacts) {
		return ErrUnavailable
	}
	if w.currentCatalog.file != nil &&
		!w.stableInput(w.currentCatalog.file, func() (os.FileInfo, error) { return w.base.Lstat("filter.catalog") }, w.currentCatalogFacts) {
		return ErrUnavailable
	}
	for i, item := range w.stagedArtifacts(c) {
		facts, err := w.stagedFacts(item.name, item.file, item.want.Bytes)
		if err != nil || facts != observed[i] {
			return ErrUnavailable
		}
	}
	if _, err := w.stageEntries(); err != nil {
		return ErrUnavailable
	}
	return w.guard()
}

func (w *filterWork) stableInput(file *os.File, stat func() (os.FileInfo, error), original verifierFacts) bool {
	info, heldErr := file.Stat()
	named, routeErr := stat()
	if heldErr != nil || routeErr != nil {
		return false
	}
	held, heldErr := w.calls.facts(info)
	route, routeErr := w.calls.facts(named)
	return heldErr == nil && routeErr == nil && held == original && route == original
}

// artifacts transfers readers of the actual sealed, still-owned files to the
// resolver adapter. Hashes alone never select native input or grant authority.
func (w *filterWork) artifacts(c filtering.Candidate) (io.Reader, io.Reader, filterManualReader, error) {
	if w.verifySeal(c) != nil {
		return nil, nil, nil, ErrUnavailable
	}
	manual := w.manual.file
	size := w.manualFacts.size
	if w.manualNext.file != nil {
		manual, size = w.manualNext.file, w.manualArtifact.Bytes
	}
	return io.NewSectionReader(w.catalog.file, 0, c.Catalog.Bytes), io.NewSectionReader(w.rpz.file, 0, c.RPZ.Bytes), io.NewSectionReader(manual, 0, size), nil
}

// Rewind the held directory for every observation. A prior successful scan
// cannot establish membership at sealing, handoff or disposal. Read at most
// one entry beyond the fixed set of files created by this invocation.
func (w *filterWork) stageEntries() ([]os.DirEntry, error) {
	if pos, err := w.dirSync.file.Seek(0, io.SeekStart); err != nil || pos != 0 {
		return nil, ErrUnavailable
	}
	entries, err := w.dirSync.file.ReadDir(len(w.created) + 1)
	if err != nil && err != io.EOF || len(entries) != len(w.created) {
		return nil, ErrUnavailable
	}
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if _, owned := w.created[name]; !owned || seen[name] {
			return nil, ErrUnavailable
		}
		seen[name] = true
	}
	return entries, nil
}

// Disposal is limited to exact files created by THIS original job, after known
// F retirement. No RemoveAll, historical scan, adoption or failed-close retry.
func (w *filterWork) close() error {
	if w == nil || w.closed || !w.retired || w.guard() != nil {
		return ErrUnavailable
	}
	w.closed = true
	// Confirm the whole inventory before relinquishing handles or removing files.
	entries, err := w.stageEntries()
	if err != nil {
		w.uncertain = true
		return ErrUnavailable
	}
	for _, entry := range entries {
		if !w.ownsStageFile(entry.Name()) {
			w.uncertain = true
			return ErrUnavailable
		}
	}
	for i := range w.readers {
		if !w.writers[i].attempted && w.writers[i].close() != nil {
			w.uncertain = true
		}
		if w.readers[i].close() != nil {
			w.uncertain = true
		}
	}
	for _, file := range []*filterHeldFile{&w.catalog, &w.rpz, &w.manualNext, &w.manual, &w.currentCatalog} {
		if file.close() != nil {
			w.uncertain = true
		}
	}
	if w.uncertain {
		return ErrUnavailable
	}
	for _, entry := range entries {
		name := entry.Name()
		if w.guard() != nil || !w.ownsStageFile(name) || w.dir.Remove(name) != nil {
			w.uncertain = true
			return ErrUnavailable
		}
	}
	if w.calls.sync(w.dirSync.file) != nil || w.dirSync.close() != nil {
		return ErrUnavailable
	}
	w.dirCloseTried = true
	if w.dir.Close() != nil {
		return ErrUnavailable
	}
	// Parent's name must still designate the same newly-created directory.
	n, e := w.base.Lstat(w.name)
	if e != nil {
		return ErrUnavailable
	}
	nf, e := w.calls.facts(n)
	if e != nil || !filterIdentity(nf, w.dirFacts) || !w.namedBaseMatches() ||
		w.base.Remove(w.name) != nil || w.calls.sync(w.baseSync.file) != nil {
		return ErrUnavailable
	}
	if w.baseSync.close() != nil {
		return ErrUnavailable
	}
	w.baseCloseTried = true
	return w.base.Close()
}

func (w *filterWork) ownsStageFile(name string) bool {
	expected, owned := w.created[name]
	if !owned {
		return false
	}
	info, err := w.dir.Lstat(name)
	if err != nil {
		return false
	}
	named, err := w.calls.facts(info)
	return err == nil && filterIdentity(named, expected)
}

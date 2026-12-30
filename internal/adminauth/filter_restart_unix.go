// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Actual retained current inputs, not a restart or previous-owner proof. The
// private native qualification must independently exclude the previous owner.
// Calls reuse the existing file-adapter interception; production fixes nil.
type filterCurrentCalls struct {
	filterResolverCalls
	lstat func(string) (os.FileInfo, error)
}
type filterCurrent struct {
	root                               *filterStore
	calls                              *filterCurrentCalls
	dirs                               [4]*os.Root
	dirFacts                           [4]verifierFacts
	dirClosed                          [4]bool
	files                              [7]filterHeldFile
	facts                              [7]verifierFacts
	wants                              [7]filtering.Artifact
	names                              [7]string
	present                            [7]bool
	stateBytes, policyBytes, diskBytes []byte
	policyHash, enrollmentHash         string
	candidate                          filtering.Candidate
	opened, closeAttempted, uncertain  bool
}

func currentFilterPhase(s *filterStore) bool {
	return s != nil && s.policy != nil && s.state != nil &&
		s.policy.ResolverMode == filtering.StockResolverMode &&
		s.state.validate(s.policy, s.policyHash) && (s.state.Phase == "Prepared" || s.state.Phase == "Clean")
}

func compileCurrentFilter(s *filterStore, catalog, manual io.Reader) (filtering.Candidate, error) {
	var empty filtering.Candidate
	if !currentFilterPhase(s) || s.state.Phase != "Clean" || catalog == nil || manual == nil {
		return empty, ErrConfiguration
	}
	p, err := s.policy.compilerPolicy()
	if err != nil {
		return empty, err
	}
	p.RPZSlot = s.state.Slot
	manualHash := sha256.New()
	c, err := filtering.CompileRetained(p, s.state.Sources, s.state.Catalog, catalog, io.TeeReader(manual, manualHash), io.Discard, io.Discard, s.state.AckGeneration)
	if err != nil || c.Catalog != s.state.Catalog || c.RPZ != s.state.RPZ ||
		c.Generation != s.state.AckGeneration || c.Slot != s.state.Slot ||
		hex.EncodeToString(manualHash.Sum(nil)) != s.state.AckManual {
		return empty, ErrConfiguration
	}
	return c, nil
}

func (f *filterCurrent) leaves() filterCurrentCalls {
	return filterStartupLeaves(f.calls)
}
func filterStartupLeaves(calls *filterCurrentCalls) filterCurrentCalls {
	c := filterCurrentCalls{filterResolverCalls: filterResolverCalls{openRoot: os.OpenRoot, facts: filterFileFacts}, lstat: os.Lstat}
	if calls != nil {
		c = *calls
	}
	return c
}
func currentFilterPaths() [4]string {
	return [4]string{filterNames()[6], filterNames()[2], "/var/unbound/nomvium", "/var/unbound/etc"}
}
func currentFileDirectory(i int) int {
	if i == 6 {
		return 3
	}
	return i % 3
}
func (f *filterCurrent) open() error {
	if f == nil || f.opened || f.closeAttempted || f.uncertain || !currentFilterPhase(f.root) || f.root.state.Phase != "Clean" || f.root.disk == nil || f.root.disk.files == nil {
		return ErrNativeQualification
	}
	f.opened = true // A partial opening can never be replayed or replaced.
	s := f.root
	var err error
	f.stateBytes, err = json.Marshal(s.state)
	if err != nil {
		return ErrConfiguration
	}
	f.policyBytes, err = json.Marshal(s.policy)
	if err != nil {
		return ErrConfiguration
	}
	f.diskBytes = bytes.Clone(s.disk.staged)
	f.policyHash, f.enrollmentHash = s.policyHash, s.enrollmentHash
	prior := s.disk.facts
	if !s.ledgerCurrent() || s.disk.reopenHeld(f.diskBytes) != nil {
		return ErrUnavailable
	}
	for i, v := range prior {
		if !filterLedgerNodeMatches(v, s.disk.facts[i]) {
			return ErrUnavailable
		}
	}
	_, active, a := filtering.StockSlot(s.state.Slot)
	opposite, b := filtering.OtherStockSlot(s.state.Slot)
	_, inactive, c := filtering.StockSlot(opposite)
	if !a || !b || !c {
		return ErrConfiguration
	}
	f.names = [7]string{"filter.catalog", "filter.manual", active, "filter.catalog.previous", "filter.manual.previous", inactive, "unbound.conf"}
	f.wants = [7]filtering.Artifact{s.state.Catalog, {Bytes: -1, SHA256: s.state.AckManual}, s.state.RPZ, {}, {}, {}, {Bytes: -1, SHA256: s.policy.ResolverConfig}}
	f.present = [7]bool{true, true, true, false, false, false, true}
	if old := s.state.Previous; old != nil {
		f.wants[3], f.wants[4], f.wants[5] = old.Catalog, filtering.Artifact{Bytes: -1, SHA256: old.Manual}, old.RPZ
		f.present[3], f.present[4], f.present[5] = true, true, true
	}
	calls := f.leaves()
	if calls.openRoot == nil || calls.facts == nil || calls.lstat == nil {
		return ErrNativeQualification
	}
	for i, path := range currentFilterPaths() {
		f.dirs[i], err = calls.openRoot(path)
		if err != nil || f.dirs[i] == nil {
			return ErrUnavailable
		}
		info, err := f.dirs[i].Stat(".")
		if err != nil {
			return ErrUnavailable
		}
		v, err := calls.facts(info)
		if err != nil || v.uid != 0 || v.mode&0o170000 != 0o040000 || v.mode&0o7022 != 0 ||
			i == 0 && !filterIdentity(v, s.disk.facts[6]) || i == 1 && !filterIdentity(v, s.disk.facts[2]) {
			return ErrUnavailable
		}
		f.dirFacts[i] = v
	}
	modes := [7]uint32{0o600, 0o600, 0o644, 0o600, 0o600, 0o644, 0o644}
	for i, name := range f.names {
		r := f.dirs[currentFileDirectory(i)]
		if !f.present[i] {
			if _, err := r.Lstat(name); !os.IsNotExist(err) {
				return ErrUnavailable
			}
			continue
		}
		f.files[i].file, err = r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil || f.files[i].file == nil {
			return ErrUnavailable
		}
		info, err := f.files[i].file.Stat()
		if err != nil {
			return ErrUnavailable
		}
		v, err := calls.facts(info)
		if err != nil || v.uid != 0 || v.mode&0o177777 != 0o100000|modes[i] || v.links != 1 || v.size < 0 ||
			v.size > filtering.MaxArtifactBytes || i == 6 && v.size > 8192 || f.wants[i].Bytes >= 0 && v.size != f.wants[i].Bytes {
			return ErrUnavailable
		}
		f.facts[i], f.wants[i].Bytes = v, v.size
		if filterReadback(io.NewSectionReader(f.files[i].file, 0, v.size), f.wants[i]) != nil {
			return ErrUnavailable
		}
	}
	return f.guard()
}

func (f *filterCurrent) ledger() error {
	if f == nil || f.root == nil || f.root.disk == nil || !f.opened || f.uncertain || f.closeAttempted {
		return ErrUnavailable
	}
	s, d := f.root, f.root.disk
	if d.uncertain || d.held[7] < 0 || !currentFilterPhase(s) || s.state.Phase != "Clean" ||
		s.policyHash != f.policyHash || s.enrollmentHash != f.enrollmentHash || !bytes.Equal(d.staged, f.diskBytes) || !d.consistent(false) || !d.nextAbsent() {
		return ErrUnavailable
	}
	state, err := json.Marshal(s.state)
	policy, err2 := json.Marshal(s.policy)
	if err != nil || err2 != nil || !bytes.Equal(state, f.stateBytes) || !bytes.Equal(policy, f.policyBytes) {
		return ErrUnavailable
	}
	for _, input := range []struct {
		index  int
		digest string
		exact  []byte
	}{
		{3, f.policyHash, nil}, {8, "", f.diskBytes}, {9, f.enrollmentHash, nil},
	} {
		b, err := d.readNode(input.index, filterStateLimit)
		if err != nil || input.digest != "" && publisherDigest(b) != input.digest || input.exact != nil && !bytes.Equal(b, input.exact) {
			return ErrUnavailable
		}
	}
	return nil
}
func (f *filterCurrent) guard() error {
	if f.ledger() != nil {
		return ErrUnavailable
	}
	calls := f.leaves()
	for i, path := range currentFilterPaths() {
		r := f.dirs[i]
		if r == nil || f.dirClosed[i] {
			return ErrUnavailable
		}
		held, err := r.Stat(".")
		named, err2 := calls.lstat(path)
		if err != nil || err2 != nil {
			return ErrUnavailable
		}
		h, err := calls.facts(held)
		n, err2 := calls.facts(named)
		if err != nil || err2 != nil || h != n || !filterIdentity(h, f.dirFacts[i]) {
			return ErrUnavailable
		}
	}
	for i, name := range f.names {
		r := f.dirs[currentFileDirectory(i)]
		if !f.present[i] {
			if _, err := r.Lstat(name); !os.IsNotExist(err) {
				return ErrUnavailable
			}
			continue
		}
		held := &f.files[i]
		if held.file == nil || held.attempted {
			return ErrUnavailable
		}
		hi, err := held.file.Stat()
		ni, err2 := r.Lstat(name)
		if err != nil || err2 != nil {
			return ErrUnavailable
		}
		h, err := calls.facts(hi)
		n, err2 := calls.facts(ni)
		if err != nil || err2 != nil || h != n || h != f.facts[i] {
			return ErrUnavailable
		}
	}
	for _, item := range []struct {
		dir  int
		name string
	}{{0, "filter.catalog.next"}, {1, "filter.manual.next"}, {2, f.names[2] + ".next"}, {2, f.names[5] + ".next"}} {
		if _, err := f.dirs[item.dir].Lstat(item.name); !os.IsNotExist(err) {
			return ErrUnavailable
		}
	}
	return nil
}
func (f *filterCurrent) verify() error {
	if f.guard() != nil {
		return ErrUnavailable
	}
	c, err := compileCurrentFilter(f.root,
		io.NewSectionReader(f.files[0].file, 0, f.facts[0].size), io.NewSectionReader(f.files[1].file, 0, f.facts[1].size))
	if err != nil || f.guard() != nil {
		return ErrConfiguration
	}
	f.candidate = c
	return nil
}
func (f *filterCurrent) close() error {
	if f == nil || !f.opened || f.root == nil || f.root.disk == nil || f.closeAttempted {
		return ErrUnavailable
	}
	f.closeAttempted = true
	for i := range f.files {
		if f.files[i].close() != nil {
			f.uncertain = true
		}
	}
	for i, r := range f.dirs {
		if r != nil && !f.dirClosed[i] {
			f.dirClosed[i] = true
			if r.Close() != nil {
				f.uncertain = true
			}
		}
	}
	if f.uncertain {
		f.root.disk.uncertain = true
		return ErrUnavailable
	}
	return nil
}

func runCurrentFilterLoad(ctx context.Context, s *filterStore, control *filterStockControl) error {
	if ctx == nil || !currentFilterPhase(s) || s.state.Phase != "Clean" || control == nil || control.root != s ||
		control.initialAttempted || control.admission(s) != nil {
		return ErrNativeQualification
	}
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) || deadline.After(control.until) {
		return ErrUnavailable
	}
	control.initialAttempted = true
	current := control.current
	if current == nil {
		current = &filterCurrent{root: s, calls: control.currentCalls}
		control.current = current // Retain actual partial inputs before effects.
		if current.open() != nil {
			return ErrUnavailable
		}
	} else if current.root != s || !current.opened || current.closeAttempted {
		return ErrNativeQualification
	}
	if current.verify() != nil {
		return ErrUnavailable
	}
	proof, err := control.currentStartup(ctx, current.candidate)
	if err != nil || proof == ([32]byte{}) || current.guard() != nil || control.known() != nil || current.close() != nil {
		return ErrUnavailable
	}
	// No put/commit/gen burn/slot rotation/freshness update. Only known readers
	// then known ledger closure permit the borrowed writer's once-only release.
	if !s.disk.closeStartup() {
		return ErrUnavailable
	}
	s.disk.closeLock()
	if s.disk.uncertain || s.disk.held[7] >= 0 {
		return ErrUnavailable
	}
	return nil
}

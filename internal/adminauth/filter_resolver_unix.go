// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sync/atomic"
	"syscall"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// No production issuer exists. Admission must bind the complete installed
// resolver/config/namespace/resource closure and exclusive original caller,
// including actual retirement of the previously acknowledged serving workers
// before their old backup files may be retired. Parsed Clean/Previous is data.
// settle must implement actual command ownership, all-worker/in-flight RPZ and
// cache settlement, independent postconditions and known helper cleanup. A
// reload exit, point query or persisted file/hash cannot implement this proof.
type filterResolverSettlement interface {
	admission(*filterStore) error
	settle(context.Context, filterPlan) ([32]byte, error)
}
type filterResolverCalls struct {
	openRoot func(string) (*os.Root, error)
	statPath func(string) (os.FileInfo, error)
	create   func(*os.Root, string, os.FileMode) (*os.File, error)
	facts    func(os.FileInfo) (verifierFacts, error)
	sync     func(*os.File) error
}
type filterResolverTarget struct {
	root                    *os.Root
	dir                     filterHeldFile
	name, rollback          string
	standby                 bool
	mode                    os.FileMode
	current, next, previous filtering.Artifact
	input                   io.Reader
	created                 filterHeldFile
	// A zero observation requires absence. A verified regular file always
	// has a nonzero type and link count, including an empty manual file.
	currentFacts, nextFacts, previousFacts verifierFacts
}
type filterResolverNative struct {
	root       *filterStore
	settlement filterResolverSettlement
	calls      *filterResolverCalls // nil in fixed production composition
	used       atomic.Bool
	targets    [3]filterResolverTarget // retained on any uncertain/partial return
	configRoot *os.Root
	reads      []*filterHeldFile
}

func (n *filterResolverNative) admission(s *filterStore) error {
	if n == nil || s == nil || s != n.root || s.disk == nil || s.disk.uncertain || s.disk.held[7] < 0 || s.disk.files.effectiveUID() != 0 || n.settlement == nil || s.policy == nil || !s.state.validate(s.policy, s.policyHash) {
		return ErrNativeQualification
	}
	p, e := json.Marshal(s.policy)
	if e != nil || publisherDigest(p) != s.policyHash {
		return ErrNativeQualification
	}
	h, e := s.disk.files.fstat(s.disk.held[7])
	named, e2 := s.disk.files.lstat(filterNames()[7])
	if e != nil || e2 != nil || h != named || h != s.disk.facts[7] {
		return ErrNativeQualification
	}
	if s.policy.ResolverMode == filtering.StockResolverMode && n.stockAdmission(s) != nil {
		return ErrNativeQualification
	}
	return n.settlement.admission(s)
}
func (n *filterResolverNative) apply(ctx context.Context, p filterPlan) ([32]byte, error) {
	if ctx == nil || filtering.ContextErr(ctx) != nil || n.admission(p.owner) != nil || !n.used.CompareAndSwap(false, true) ||
		!p.owner.pendingCurrent() || *p.owner.state.Pending != p.candidate || p.artifacts == nil {
		return [32]byte{}, ErrNativeQualification
	}
	calls := filterResolverCalls{openRoot: os.OpenRoot, statPath: os.Stat, facts: filterFileFacts, sync: func(f *os.File) error { return f.Sync() }}
	if n.calls != nil {
		calls = *n.calls
	}
	if calls.create == nil {
		calls.create = func(r *os.Root, name string, mode os.FileMode) (*os.File, error) {
			return r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
		}
	}
	cat, rpz, manual, e := p.artifacts.artifacts(p.candidate)
	if e != nil {
		return [32]byte{}, e
	}
	if cat == nil || rpz == nil || manual == nil {
		return [32]byte{}, ErrUnavailable
	}
	s := p.owner
	nextManual := filtering.Artifact{Bytes: manual.Size(), SHA256: s.state.Manual}
	if !validFilterArtifact(nextManual) {
		return [32]byte{}, ErrUnavailable
	}
	n.targets = [3]filterResolverTarget{
		{name: "filter.catalog", mode: 0o600, current: s.state.Catalog, next: p.candidate.Catalog, input: cat},
		{name: "filter.manual", mode: 0o600, current: filtering.Artifact{Bytes: -1, SHA256: s.state.AckManual}, next: nextManual, input: manual},
		{name: "filter.rpz", mode: 0o644, current: s.state.RPZ, next: p.candidate.RPZ, input: rpz},
	}
	for i := range n.targets {
		t := &n.targets[i]
		t.rollback = t.name + ".previous"
	}
	if s.policy.ResolverMode == filtering.StockResolverMode {
		t := &n.targets[2]
		_, t.name, _ = filtering.StockSlot(p.candidate.Slot)
		_, t.rollback, _ = filtering.StockSlot(s.state.Slot)
		t.standby = true
	}
	paths := [3]string{filterNames()[6], filterNames()[2], "/var/unbound/nomvium"}
	var directoryFacts [3]verifierFacts
	for i := range n.targets {
		t := &n.targets[i]
		t.root, e = calls.openRoot(paths[i])
		if e != nil {
			return [32]byte{}, e
		}
		info, e := t.root.Stat(".")
		if e != nil {
			return [32]byte{}, e
		}
		f, e := calls.facts(info)
		if e != nil || f.uid != 0 || f.mode&0o170000 != 0o040000 || f.mode&0o022 != 0 {
			return [32]byte{}, ErrUnavailable
		}
		// The ledger observed both the catalog and manual directories
		// before Pending. Do not take a new baseline at resolver handoff.
		if i == 0 && !filterIdentity(f, s.disk.facts[6]) ||
			i == 1 && !filterIdentity(f, s.disk.facts[2]) {
			return [32]byte{}, ErrUnavailable
		}
		directoryFacts[i] = f
		t.dir.file, e = t.root.Open(".")
		if e != nil {
			return [32]byte{}, e
		}
		if s.state.Previous != nil {
			switch i {
			case 0:
				t.previous = s.state.Previous.Catalog
			case 1:
				t.previous = filtering.Artifact{Bytes: -1, SHA256: s.state.Previous.Manual}
			case 2:
				t.previous = s.state.Previous.RPZ
			}
		}
		// Inspect every current/previous input before altering any target. The
		// settlement capability must prove previous generations fully retired.
		if t.standby {
			// The active file stays in place as rollback. Only replace the other slot.
			t.previousFacts, e = n.read(ctx, t.root, t.rollback, &t.current, t.mode, calls)
			if e != nil {
				return [32]byte{}, e
			}
			if s.state.Previous == nil {
				if _, e = t.root.Lstat(t.name); !os.IsNotExist(e) {
					return [32]byte{}, ErrUnavailable
				}
			} else if t.currentFacts, e = n.read(ctx, t.root, t.name, &t.previous, t.mode, calls); e != nil {
				return [32]byte{}, e
			}
		} else {
			if t.currentFacts, e = n.read(ctx, t.root, t.name, &t.current, t.mode, calls); e != nil {
				return [32]byte{}, e
			}
			if s.state.Previous == nil {
				if _, e = t.root.Lstat(t.name + ".previous"); !os.IsNotExist(e) {
					return [32]byte{}, ErrUnavailable
				}
			} else if t.previousFacts, e = n.read(ctx, t.root, t.rollback, &t.previous, t.mode, calls); e != nil {
				return [32]byte{}, e
			}
		}
		if _, e = t.root.Lstat(t.name + ".next"); !os.IsNotExist(e) {
			return [32]byte{}, ErrUnavailable
		}
	}
	// The immutable enrolled config/profile is independently checked against
	// actual held bytes. Admission additionally covers included dependencies;
	// hashing one config alone is not that closure or a new positive profile.
	const configPath = "/var/unbound/etc"
	n.configRoot, e = calls.openRoot(configPath)
	if e != nil {
		return [32]byte{}, e
	}
	info, e := n.configRoot.Stat(".")
	if e != nil {
		return [32]byte{}, e
	}
	configFacts, e := calls.facts(info)
	if e != nil || configFacts.uid != 0 || configFacts.mode&0o170000 != 0o040000 || configFacts.mode&0o022 != 0 {
		return [32]byte{}, ErrUnavailable
	}
	config := filtering.Artifact{Bytes: -1, SHA256: s.policy.ResolverConfig}
	configFile, e := n.read(ctx, n.configRoot, "unbound.conf", &config, 0, calls)
	if e != nil {
		return [32]byte{}, e
	}
	// A held root still accesses the original directory when the installed
	// path resolves elsewhere. Check both the routes and the complete
	// expected set, including names that must still be absent. Drift in
	// any member stops the next change to the others.
	publicationMatches := func() bool {
		if filtering.ContextErr(ctx) != nil || !s.pendingCurrent() {
			return false
		}
		for i, path := range paths {
			t := &n.targets[i]
			if !filterResolverDirectoryMatches(path, directoryFacts[i], calls) ||
				!filterResolverNamedMatches(t.root, t.name, t.currentFacts, calls) ||
				!filterResolverNamedMatches(t.root, t.rollback, t.previousFacts, calls) ||
				!filterResolverNamedMatches(t.root, t.name+".next", t.nextFacts, calls) {
				return false
			}
		}
		return filterResolverDirectoryMatches(configPath, configFacts, calls) &&
			filterResolverNamedMatches(n.configRoot, "unbound.conf", configFile, calls) && filtering.ContextErr(ctx) == nil
	}
	for i := range n.targets {
		t := &n.targets[i]
		if n.admission(s) != nil || !publicationMatches() {
			return [32]byte{}, ErrUnavailable
		}
		if s.state.Previous != nil && !t.standby {
			previous := t.name + ".previous"
			if !filterResolverNamedMatches(t.root, previous, t.previousFacts, calls) || filtering.ContextErr(ctx) != nil ||
				t.root.Remove(previous) != nil || calls.sync(t.dir.file) != nil {
				return [32]byte{}, ErrUnavailable
			}
			t.previousFacts = verifierFacts{}
			if !publicationMatches() {
				return [32]byte{}, ErrUnavailable
			}
		}
		if filtering.ContextErr(ctx) != nil {
			return [32]byte{}, ErrUnavailable
		}
		t.created.file, e = calls.create(t.root, t.name+".next", t.mode)
		if e != nil {
			return [32]byte{}, e
		}
		// Set only this O_EXCL-created owned descriptor, never global umask.
		// A restrictive inherited mask must not turn the resolver input private.
		if t.created.file.Chmod(t.mode) != nil {
			return [32]byte{}, ErrUnavailable
		}
		input := filterStageReader{ctx, t.input}
		output := filterStageWriter{ctx, t.created.file}
		if copyFilterArtifact(output, input, t.next.Bytes) != nil {
			return [32]byte{}, ErrUnavailable
		}
		if filtering.ContextErr(ctx) != nil || calls.sync(t.created.file) != nil || filtering.ContextErr(ctx) != nil || calls.sync(t.dir.file) != nil {
			return [32]byte{}, ErrUnavailable
		}
		// Retain the exact observation that was hashed. The original
		// descriptor must still agree with that observation.
		t.nextFacts, e = n.read(ctx, t.root, t.name+".next", &t.next, t.mode, calls)
		if e != nil {
			return [32]byte{}, e
		}
		info, e := t.created.file.Stat()
		if e != nil {
			return [32]byte{}, e
		}
		facts, e := calls.facts(info)
		if e != nil || facts != t.nextFacts || t.created.close() != nil {
			return [32]byte{}, ErrUnavailable
		}
	}
	for i := range n.targets {
		t := &n.targets[i]
		if n.admission(s) != nil || filtering.ContextErr(ctx) != nil {
			return [32]byte{}, ErrUnavailable
		}
		if !publicationMatches() {
			return [32]byte{}, ErrUnavailable
		}
		if !t.standby {
			current, e := n.read(ctx, t.root, t.name, &t.current, t.mode, calls)
			if e != nil {
				return [32]byte{}, e
			}
			if current != t.currentFacts || !publicationMatches() {
				return [32]byte{}, ErrUnavailable
			}
			t.previousFacts, e = t.rename(ctx, t.name, t.rollback, current, verifierFacts{}, calls)
			if e != nil {
				return [32]byte{}, ErrUnavailable
			}
			t.currentFacts = verifierFacts{}
			if !publicationMatches() {
				return [32]byte{}, ErrUnavailable
			}
		}
		t.currentFacts, e = t.rename(ctx, t.name+".next", t.name, t.nextFacts, t.currentFacts, calls)
		if e != nil {
			return [32]byte{}, ErrUnavailable
		}
		t.nextFacts = verifierFacts{}
		if !publicationMatches() {
			return [32]byte{}, ErrUnavailable
		}
	}

	// This is a postcondition on the complete installed set. Hash each
	// current file and its rollback copy after all renames and syncs. Retain
	// the observations across settlement to detect drift after readback.
	for i := range n.targets {
		if filtering.ContextErr(ctx) != nil {
			return [32]byte{}, ErrUnavailable
		}
		t := &n.targets[i]
		facts, err := n.read(ctx, t.root, t.name, &t.next, t.mode, calls)
		if err != nil || facts != t.currentFacts {
			return [32]byte{}, ErrUnavailable
		}
		facts, err = n.read(ctx, t.root, t.rollback, &t.current, t.mode, calls)
		if err != nil || facts != t.previousFacts {
			return [32]byte{}, ErrUnavailable
		}
	}
	if n.admission(s) != nil || !publicationMatches() {
		return [32]byte{}, ErrUnavailable
	}
	// Recheck the same placed files and confirmed Pending writer between
	// control commands, including the switch from the old slot to the new one.
	if control, ok := n.settlement.(*filterStockControl); ok {
		control.publicationMatches = publicationMatches
	}
	proof, e := n.settlement.settle(ctx, p)
	if e != nil || proof == ([32]byte{}) || !publicationMatches() {
		return [32]byte{}, ErrUnavailable
	}
	// Each close is attempted once. Any failure preserves Pending and this
	// same native owner; a retry may not adopt files, handles or a receipt.
	for i := range n.targets {
		t := &n.targets[i]
		if t.dir.close() != nil || t.root.Close() != nil {
			return [32]byte{}, ErrUnavailable
		}
	}
	if n.configRoot.Close() != nil {
		return [32]byte{}, ErrUnavailable
	}
	return proof, nil
}

func (t *filterResolverTarget) rename(ctx context.Context, from, to string, source, destination verifierFacts, calls filterResolverCalls) (verifierFacts, error) {
	if !filterResolverNamedMatches(t.root, from, source, calls) || !filterResolverNamedMatches(t.root, to, destination, calls) ||
		filtering.ContextErr(ctx) != nil || t.root.Rename(from, to) != nil {
		return verifierFacts{}, ErrUnavailable
	}
	// Only ctime may change on rename. Keep this observation through
	// directory sync, full readback and settlement for both renames.
	renamed, err := filterResolverNamedFacts(t.root, to, calls)
	source.ctimeS, source.ctimeNS = renamed.ctimeS, renamed.ctimeNS
	if err != nil || renamed != source || calls.sync(t.dir.file) != nil {
		return verifierFacts{}, ErrUnavailable
	}
	return renamed, nil
}

func filterResolverDirectoryMatches(path string, expected verifierFacts, calls filterResolverCalls) bool {
	info, err := calls.statPath(path)
	if err != nil {
		return false
	}
	facts, err := calls.facts(info)
	return err == nil && filterIdentity(facts, expected)
}

func filterResolverNamedMatches(root *os.Root, name string, expected verifierFacts, calls filterResolverCalls) bool {
	if expected == (verifierFacts{}) {
		_, err := root.Lstat(name)
		return os.IsNotExist(err)
	}
	facts, err := filterResolverNamedFacts(root, name, calls)
	return err == nil && facts == expected
}

func filterResolverNamedFacts(root *os.Root, name string, calls filterResolverCalls) (verifierFacts, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return verifierFacts{}, err
	}
	return calls.facts(info)
}

func (n *filterResolverNative) read(ctx context.Context, root *os.Root, name string, want *filtering.Artifact, mode os.FileMode, calls filterResolverCalls) (observed verifierFacts, result error) {
	if err := filtering.ContextErr(ctx); err != nil {
		return verifierFacts{}, err
	}
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	held := &filterHeldFile{file: f}
	n.reads = append(n.reads, held)
	defer func() {
		if held.close() != nil {
			observed, result = verifierFacts{}, ErrUnavailable
		}
	}()
	if e != nil {
		return verifierFacts{}, e
	}
	h, e := f.Stat()
	namedInfo, e2 := root.Lstat(name)
	if e != nil || e2 != nil {
		return verifierFacts{}, ErrUnavailable
	}
	hf, e := calls.facts(h)
	nf, e2 := calls.facts(namedInfo)
	if e != nil || e2 != nil || hf != nf || hf.uid != 0 || hf.links != 1 || hf.mode&0o170000 != 0o100000 || hf.mode&0o022 != 0 || hf.size < 0 || hf.size > filtering.MaxArtifactBytes || mode != 0 && hf.mode&0o777 != uint32(mode) {
		return verifierFacts{}, ErrUnavailable
	}
	if want.Bytes < 0 {
		want.Bytes = hf.size
	}
	if hf.size != want.Bytes || filterReadback(filterStageReader{ctx, io.NewSectionReader(f, 0, hf.size)}, *want) != nil || filtering.ContextErr(ctx) != nil {
		return verifierFacts{}, ErrUnavailable
	}
	h, e = f.Stat()
	namedInfo, e2 = root.Lstat(name)
	if e != nil || e2 != nil {
		return verifierFacts{}, ErrUnavailable
	}
	end, e := calls.facts(h)
	named, e2 := calls.facts(namedInfo)
	if e != nil || e2 != nil || end != hf || named != hf || filtering.ContextErr(ctx) != nil {
		return verifierFacts{}, ErrUnavailable
	}
	return hf, nil
}

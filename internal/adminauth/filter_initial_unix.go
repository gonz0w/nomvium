// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// The original fresh-target lifetime and complete installed resolver profile
// have no production issuer. All installed selections refuse before effects.
const initialFilterNativeQualified = false

var initialFilterAttempted atomic.Bool
var initialFilterRoot *filterStore
var initialFilterSeed *filterSeed

// RunInitialFilterEnrollment is the existing root enrollment tool's --filter
// selection. It neither fetches feeds nor loads a resolver nor acknowledges DNS.
func RunInitialFilterEnrollment() error {
	if !initialFilterNativeQualified {
		return ErrNativeQualification
	}
	if !initialFilterAttempted.CompareAndSwap(false, true) {
		return ErrUnavailable
	}
	return enrollProtectedFilter()
}

func enrollProtectedFilter() error {
	s, initial, err := openInitialFilter(nativeFilterFiles{})
	initialFilterRoot = s
	if err != nil {
		return err // Retain every actually obtained lock/handle on uncertainty.
	}
	seed := &filterSeed{root: s, initial: initial}
	initialFilterSeed = seed
	if seed.open() != nil || seed.verify() != nil {
		return ErrUnavailable
	}
	next := filterState{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation,
		Phase: "Prepared", MaxGeneration: 1, Initial: initial}
	if !next.validate(s.policy, s.policyHash) || !s.disk.stateAbsent() || !s.disk.nextAbsent() || !s.disk.consistent(false) {
		return ErrConfiguration
	}
	raw, err := json.Marshal(&next)
	if err != nil || len(raw) > filterStateLimit {
		return ErrConfiguration
	}
	s.disk.staged = raw
	if s.disk.commit() != nil {
		return ErrUnavailable
	}
	s.state = &next
	if seed.close() != nil || !s.disk.closeStartup() {
		return ErrUnavailable
	}
	s.disk.closeLock()
	if s.disk.uncertain || s.disk.held[7] >= 0 {
		return ErrUnavailable
	}
	return nil
}

func openInitialFilter(files ownerFiles) (*filterStore, *filterInitial, error) {
	d := &recordStore{files: files, layout: filterLayout(), enrolling: true}
	for i := range d.held {
		d.held[i] = -1
	}
	s := &filterStore{disk: d}
	fail := func() (*filterStore, *filterInitial, error) { return s, nil, ErrConfiguration }
	if files == nil || files.effectiveUID() != 0 {
		return fail()
	}
	for _, i := range []int{0, 1, 2, 3, 4, 5, 6, 7, 9} {
		if d.openNode(i) != nil {
			return fail()
		}
	}
	raw, err := d.readNode(3, filterStateLimit)
	if err != nil || publisherJSON(raw, filterStateLimit, &s.policy) != nil || s.policy == nil {
		return fail()
	}
	if _, err = s.policy.compilerPolicy(); err != nil || s.policy.ResolverMode != filtering.StockResolverMode {
		return fail()
	}
	s.policyHash = publisherDigest(raw)
	var enrollment filterEnrollment
	raw, err = d.readNode(9, filterStateLimit)
	if err != nil || publisherJSON(raw, filterStateLimit, &enrollment) != nil || !enrollment.valid(s.policy, s.policyHash) || enrollment.Initial == nil || !d.stateAbsent() || !d.nextAbsent() || !d.consistent(false) {
		return fail()
	}
	s.enrollmentHash = publisherDigest(raw)
	return s, enrollment.Initial, nil
}

// Fixed seed inputs are actual protected installer placements. Neither these
// checks nor successful recompilation proves freshness or native loaded state.
type filterSeed struct {
	root      *filterStore
	calls     *filterCurrentCalls // nil in fixed production composition
	initial   *filterInitial
	dirs      [4]*os.Root
	dirFacts  [4]verifierFacts
	dirClosed [4]bool
	files     [4]filterHeldFile
	facts     [4]verifierFacts
	uncertain bool
}

func (s *filterSeed) open() error {
	if s == nil || s.root == nil || s.root.disk == nil || s.root.disk.uncertain || s.root.disk.held[7] < 0 || !s.initial.valid(s.root.policy) {
		return ErrUnavailable
	}
	paths := currentFilterPaths()
	names := [4]string{"filter.catalog", "filter.manual", "filter-a.rpz", "unbound.conf"}
	modes := [4]uint32{0o600, 0o600, 0o644, 0o644}
	wants := [4]filtering.Artifact{s.initial.Candidate.Catalog, {Bytes: -1, SHA256: s.initial.Manual}, s.initial.Candidate.RPZ, {Bytes: -1, SHA256: s.root.policy.ResolverConfig}}
	calls := filterStartupLeaves(s.calls)
	if calls.openRoot == nil || calls.facts == nil || calls.lstat == nil {
		return ErrNativeQualification
	}
	for i := range s.dirs {
		if s.dirs[i] != nil {
			return ErrUnavailable
		}
		r, err := calls.openRoot(paths[i])
		s.dirs[i] = r
		if err != nil {
			return ErrUnavailable
		}
		info, err := r.Stat(".")
		if err != nil {
			return ErrUnavailable
		}
		f, err := calls.facts(info)
		if err != nil || f.uid != 0 || f.mode&0o170000 != 0o040000 || f.mode&0o7022 != 0 || i == 0 && !filterIdentity(f, s.root.disk.facts[6]) || i == 1 && !filterIdentity(f, s.root.disk.facts[2]) {
			return ErrUnavailable
		}
		s.dirFacts[i] = f
		s.files[i].file, err = r.OpenFile(names[i], os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return ErrUnavailable
		}
		info, err = s.files[i].file.Stat()
		if err != nil {
			return ErrUnavailable
		}
		f, err = calls.facts(info)
		if err != nil || f.uid != 0 || f.mode&0o177777 != 0o100000|modes[i] || f.links != 1 || f.size < 0 || i == 3 && f.size > 8192 || f.size > filtering.MaxArtifactBytes || wants[i].Bytes >= 0 && f.size != wants[i].Bytes {
			return ErrUnavailable
		}
		s.facts[i] = f
		wants[i].Bytes = f.size
		if filterReadback(io.NewSectionReader(s.files[i].file, 0, f.size), wants[i]) != nil {
			return ErrUnavailable
		}
	}
	return s.guard()
}

func (s *filterSeed) guard() error {
	if s == nil || s.root == nil || s.root.disk == nil || s.root.disk.uncertain || s.root.disk.held[7] < 0 || s.uncertain {
		return ErrUnavailable
	}
	if state := s.root.state; state != nil {
		if state.Initial != s.initial || !s.root.ledgerCurrent() || (state.Phase != "Prepared" && (state.Phase != "Loading" || !s.root.writerCurrent())) {
			return ErrUnavailable
		}
	} else if !s.root.disk.enrolling || !s.root.disk.consistent(false) || !s.root.disk.stateAbsent() || !s.root.disk.nextAbsent() {
		return ErrUnavailable
	}
	h, err := s.root.disk.files.fstat(s.root.disk.held[7])
	n, err2 := s.root.disk.files.lstat(filterNames()[7])
	if err != nil || err2 != nil || h != n || h != s.root.disk.facts[7] {
		return ErrUnavailable
	}
	paths := currentFilterPaths()
	names := [4]string{"filter.catalog", "filter.manual", "filter-a.rpz", "unbound.conf"}
	calls := filterStartupLeaves(s.calls)
	for i, r := range s.dirs {
		if r == nil || s.dirClosed[i] || s.files[i].file == nil || s.files[i].attempted {
			return ErrUnavailable
		}
		held, err := r.Stat(".")
		named, err2 := calls.lstat(paths[i])
		if err != nil || err2 != nil {
			return ErrUnavailable
		}
		hf, err := calls.facts(held)
		nf, err2 := calls.facts(named)
		if err != nil || err2 != nil || hf != nf || !filterIdentity(hf, s.dirFacts[i]) {
			return ErrUnavailable
		}
		held, err = s.files[i].file.Stat()
		named, err2 = r.Lstat(names[i])
		if err != nil || err2 != nil {
			return ErrUnavailable
		}
		hf, err = calls.facts(held)
		nf, err2 = calls.facts(named)
		if err != nil || err2 != nil || hf != nf || hf != s.facts[i] {
			return ErrUnavailable
		}
	}
	for i, names := range seedAbsentNames() {
		for _, name := range names {
			if _, err := s.dirs[i].Lstat(name); !os.IsNotExist(err) {
				return ErrUnavailable
			}
		}
	}
	return nil
}

func (s *filterSeed) verify() error {
	if s.guard() != nil {
		return ErrUnavailable
	}
	err := compileFilterSeed(s.root.policy, s.initial,
		io.NewSectionReader(s.files[0].file, 0, s.facts[0].size), io.NewSectionReader(s.files[1].file, 0, s.facts[1].size))
	if err != nil || s.guard() != nil {
		return ErrConfiguration
	}
	return nil
}

func compileFilterSeed(policy *filterPolicy, initial *filterInitial, catalog, manual io.Reader) error {
	if !initial.valid(policy) || catalog == nil || manual == nil {
		return ErrConfiguration
	}
	p, err := policy.compilerPolicy()
	if err != nil {
		return err
	}
	p.RPZSlot = "a"
	manualHash := sha256.New()
	c, err := filtering.CompileRetained(p, initial.Sources, initial.Candidate.Catalog, catalog, io.TeeReader(manual, manualHash), io.Discard, io.Discard, 1)
	if err != nil || c != initial.Candidate || hex.EncodeToString(manualHash.Sum(nil)) != initial.Manual {
		return ErrConfiguration
	}
	return nil
}

func (s *filterSeed) close() error {
	for i := range s.files {
		if s.files[i].close() != nil {
			s.uncertain = true
		}
	}
	for i, r := range s.dirs {
		if r != nil && !s.dirClosed[i] {
			s.dirClosed[i] = true
			if r.Close() != nil {
				s.uncertain = true
			}
		}
	}
	if s.uncertain {
		s.root.disk.uncertain = true
		return ErrUnavailable
	}
	return nil
}

// Source composition consumes the actual installation/profile and seed owner.
// The absent native issuer is not replaced by a parsed Prepared record.
func runInitialFilterLoad(ctx context.Context, s *filterStore, control *filterStockControl, now uint64) error {
	if ctx == nil || s == nil || s.state == nil || s.state.Phase != "Prepared" || !s.state.validate(s.policy, s.policyHash) || control == nil || control.root != s || control.initialAttempted || control.admission(s) != nil || now == 0 {
		return ErrNativeQualification
	}
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) || deadline.After(control.until) {
		return ErrUnavailable
	}
	control.initialAttempted = true // Unknown preparation/commit cannot be retried.
	seed := control.seed
	if seed == nil {
		seed = &filterSeed{root: s, initial: s.state.Initial, calls: control.currentCalls}
		control.seed = seed
		if seed.open() != nil {
			return ErrUnavailable
		}
	}
	if seed.root != s || seed.verify() != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	next := *s.state
	next.Phase = "Loading"
	if ctx.Err() != nil || s.put(next) != nil {
		return ErrUnavailable // No native command before known durable Loading.
	}
	proof, err := control.initial(ctx, seed.initial.Candidate)
	if err != nil || proof == ([32]byte{}) || seed.guard() != nil || seed.close() != nil || control.known() != nil {
		return ErrUnavailable
	}
	next = initialFilterAcknowledgement(*s.state, proof)
	if ctx.Err() != nil || s.put(next) != nil {
		return ErrUnavailable // Guard removed, but no claimed durable ack on failure.
	}
	s.disk.closeLock()
	if s.disk.uncertain || s.disk.held[7] >= 0 {
		return ErrUnavailable
	}
	return nil
}

// This new CLI selection has the same refusal-before-effects contract. The
// private qualified entry/installation issuer is still missing, so no flag or
// bootstrap receipt may supply the source consumer's profile argument.
func RunInitialFilterPublisher(context.Context, io.Writer) error {
	if !initialFilterNativeQualified {
		return ErrNativeQualification
	}
	return ErrNativeQualification
}

// This only constructs the proposed replacement. The original Loading writer
// must still commit it after confirmed control and seed retirement.
func initialFilterAcknowledgement(next filterState, proof [32]byte) filterState {
	seed := next.Initial
	next.Phase, next.Slot = "Clean", seed.Candidate.Slot
	next.AckGeneration = 1
	next.Catalog, next.RPZ = seed.Candidate.Catalog, seed.Candidate.RPZ
	next.Sources = append([]filtering.Receipt(nil), seed.Sources...)
	next.AckManual = seed.Manual
	next.Settlement = hex.EncodeToString(proof[:])
	// A local seed is not a successful HTTPS refresh. Leave both timestamps zero.
	next.Initial = nil
	return next
}

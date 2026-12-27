// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"sync/atomic"
	"syscall"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type filterSeedDeclaration struct {
	Version uint8               `json:"v"`
	Policy  string              `json:"policy"`
	Catalog filtering.Artifact  `json:"catalog"`
	Manual  string              `json:"manual_sha256"`
	Sources []filtering.Receipt `json:"sources"`
}

func (d *filterSeedDeclaration) valid(p *filterPolicy, policy string) bool {
	return d != nil && d.Version == 1 && d.Policy == policy && p != nil && p.ResolverMode == filtering.StockResolverMode &&
		validFilterArtifact(d.Catalog) && d.Catalog.Bytes >= int64(len(filtering.CatalogHeader)) && digestText(d.Manual) && validFilterSources(d.Sources, p)
}

type filterSetupFile struct {
	path           string
	fd             int
	facts          verifierFacts
	closeAttempted bool
	sealed         bool
	preplaced      bool
}
type filterSetup struct {
	root          *filterStore
	directories   [3]filterSetupFile
	inputs        [6]filterSetupFile
	outputs       [5]filterSetupFile
	declaration   filterSeedDeclaration
	network       filterNetwork
	configuration []byte
	uncertain     bool
	used          bool
}

var filterSetupAttempted atomic.Bool
var filterSetupRetained *filterSetup

// RunInitialFilterSeedPreparation is the existing root tool's fixed --filter-seed
// selection. Original fresh-target custody is still absent. Refuse before UID,
// file, key, resource or process effects; no CLI flag can supply that premise.
func RunInitialFilterSeedPreparation() error {
	if !initialFilterNativeQualified {
		return ErrNativeQualification
	}
	if !filterSetupAttempted.CompareAndSwap(false, true) {
		return ErrUnavailable
	}
	s := newFilterSetup()
	filterSetupRetained = s
	return s.prepare()
}
func seedOutputs() [5]string {
	return [5]string{"/var/db/nomvium-filter/filter.catalog", filterManualPath, "/var/unbound/nomvium/filter-a.rpz", filterControlConfig, filterNames()[9]}
}

type seedFiles interface {
	ownerFiles
	createSeed(index int, mode uint32) (int, error)
}

func (nativeFilterFiles) createSeed(index int, mode uint32) (int, error) {
	paths := seedOutputs()
	if index < 0 || index >= len(paths) || mode != [5]uint32{0600, 0600, 0644, 0644, 0600}[index] {
		return -1, ErrConfiguration
	}
	fd, err := syscall.Open(paths[index], syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, mode)
	if err == nil && (syscall.Fchmod(fd, mode) != nil || syscall.Fchown(fd, 0, 0) != nil) {
		return fd, ErrUnavailable
	}
	return fd, err
}
func newFilterSetup() *filterSetup {
	d := &recordStore{files: nativeFilterFiles{}, layout: filterLayout()}
	for i := range d.held {
		d.held[i] = -1
	}
	s := &filterSetup{root: &filterStore{disk: d}}
	for i, path := range [3]string{"/var/unbound", "/var/unbound/nomvium", "/var/unbound/etc"} {
		s.directories[i] = filterSetupFile{path: path, fd: -1}
	}
	for i, path := range [6]string{"/etc/nomvium/filter.network", "/etc/nomvium/filter.seed", "/etc/nomvium/seed.catalog", "/etc/nomvium/seed.manual", "/etc/nomvium/publisher.policy", "/etc/nomvium/owner.policy"} {
		s.inputs[i] = filterSetupFile{path: path, fd: -1}
	}
	for i, path := range seedOutputs() {
		s.outputs[i] = filterSetupFile{path: path, fd: -1}
	}
	return s
}
func setupRegular(f verifierFacts, mode uint32, cap int64) bool {
	return f.uid == 0 && f.mode&0o177777 == 0o100000|mode && f.links == 1 && f.size >= 0 && f.size <= cap
}
func (s *filterSetup) openInput(f *filterSetupFile, mode uint32, cap int64) error {
	if f == nil || f.fd >= 0 || f.closeAttempted {
		return ErrUnavailable
	}
	files := s.root.disk.files
	before, err := files.lstat(f.path)
	if err != nil || !setupRegular(before, mode, cap) {
		return ErrConfiguration
	}
	f.fd, err = files.open(f.path, false)
	if err != nil || f.fd < 0 {
		return ErrUnavailable
	}
	held, err := files.fstat(f.fd)
	if err != nil || held != before {
		return ErrUnavailable
	}
	f.facts = held
	return nil
}
func (s *filterSetup) readSmall(f *filterSetupFile, cap int) ([]byte, error) {
	if f.fd < 0 || f.facts.size < 1 || f.facts.size > int64(cap) {
		return nil, ErrConfiguration
	}
	a, b := make([]byte, cap+1), make([]byte, cap+1)
	n, err := s.root.disk.files.pread(f.fd, a, 0)
	m, err2 := s.root.disk.files.pread(f.fd, b, 0)
	if err != nil || err2 != nil || n != int(f.facts.size) || n != m || string(a[:n]) != string(b[:m]) {
		return nil, ErrConfiguration
	}
	return a[:n], nil
}

type filterSetupReader struct {
	setup *filterSetup
	file  *filterSetupFile
}

func (r filterSetupReader) ReadAt(b []byte, offset int64) (int, error) {
	if r.setup == nil || r.file == nil || r.file.fd < 0 || r.file.closeAttempted || offset < 0 {
		return 0, ErrUnavailable
	}
	n, err := r.setup.root.disk.files.pread(r.file.fd, b, offset)
	if n < 0 || n > len(b) {
		return 0, ErrUnavailable
	}
	if err == nil && n < len(b) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
func (s *filterSetup) reader(i int) io.Reader {
	f := &s.inputs[i]
	return io.NewSectionReader(filterSetupReader{s, f}, 0, f.facts.size)
}

func (s *filterSetup) open() error {
	if s == nil || s.root == nil || s.root.disk.files.effectiveUID() != 0 {
		return ErrNativeQualification
	}
	d := s.root.disk
	for _, i := range []int{0, 1, 2, 3, 4, 5, 6, 7} {
		if d.openNode(i) != nil {
			return ErrConfiguration
		}
	}
	raw, err := d.readNode(3, filterStateLimit)
	if err != nil || publisherJSON(raw, filterStateLimit, &s.root.policy) != nil || s.root.policy == nil {
		return ErrConfiguration
	}
	p := s.root.policy
	if _, err = p.compilerPolicy(); err != nil || p.ResolverMode != filtering.StockResolverMode {
		return ErrConfiguration
	}
	s.root.policyHash = publisherDigest(raw)
	for i := range s.directories {
		f := &s.directories[i]
		before, err := d.files.lstat(f.path)
		if err != nil || before.uid != 0 || before.mode&0o170000 != 0o040000 || before.mode&0o7022 != 0 || before.links == 0 {
			return ErrConfiguration
		}
		f.fd, err = d.files.open(f.path, true)
		if err != nil || f.fd < 0 {
			return ErrUnavailable
		}
		f.facts, err = d.files.fstat(f.fd)
		if err != nil || f.facts != before {
			return ErrUnavailable
		}
	}
	for i := range s.inputs {
		mode, cap := uint32(0o600), int64(filterStateLimit)
		if i == 0 {
			cap = 8192
		}
		if i == 2 || i == 3 {
			cap = filtering.MaxArtifactBytes
		}
		if i >= 4 {
			mode, cap = 0o644, 8192
		}
		if s.openInput(&s.inputs[i], mode, cap) != nil {
			return ErrConfiguration
		}
	}
	network, err := s.readSmall(&s.inputs[0], 8192)
	seed, err2 := s.readSmall(&s.inputs[1], filterStateLimit)
	if err != nil || err2 != nil || publisherJSON(network, 8192, &s.network) != nil || publisherDigest(network) != p.ClientScope ||
		publisherJSON(seed, filterStateLimit, &s.declaration) != nil || !s.declaration.valid(p, s.root.policyHash) || s.inputs[2].facts.size != s.declaration.Catalog.Bytes {
		return ErrConfiguration
	}
	pb, err := s.readSmall(&s.inputs[4], 8192)
	ob, err2 := s.readSmall(&s.inputs[5], 8192)
	if err != nil || err2 != nil {
		return ErrConfiguration
	}
	pp, err := parsePublisherPolicy(pb)
	op, err2 := parseOwnerPolicy(ob)
	if err != nil || err2 != nil {
		return ErrConfiguration
	}
	s.configuration, err = stockFilterConfiguration(p, pp, op, &s.network)
	if err != nil || publisherDigest(s.configuration) != p.ResolverConfig {
		return ErrConfiguration
	}
	if filterReadback(s.reader(2), s.declaration.Catalog) != nil || filterReadback(s.reader(3), filtering.Artifact{Bytes: s.inputs[3].facts.size, SHA256: s.declaration.Manual}) != nil {
		return ErrConfiguration
	}
	// The original installer can place the generated complete config through
	// its generic configuration operation. A matching file is DATA, never fresh
	// custody or startup authority. Unknown stock config is not overwritten.
	if _, err = d.files.lstat(s.outputs[3].path); err == nil {
		f := &s.outputs[3]
		if s.openInput(f, 0o644, 8192) != nil {
			return ErrConfiguration
		}
		data, err := s.readSmall(f, 8192)
		if err != nil || string(data) != string(s.configuration) {
			return ErrConfiguration
		}
		f.preplaced, f.sealed = true, true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ErrConfiguration
	}
	return s.guard(true)
}

func seedAbsentNames() [3][]string {
	return [3][]string{{"filter.catalog.previous", "filter.catalog.next"}, {"filter.manual.previous", "filter.manual.next"}, {"filter-b.rpz", "filter-a.rpz.next", "filter-b.rpz.next"}}
}
func (s *filterSetup) guard(absent bool) error {
	if s == nil || s.uncertain || s.root == nil || s.root.disk.uncertain || !s.root.disk.stateAbsent() || !s.root.disk.nextAbsent() {
		return ErrUnavailable
	}
	files := s.root.disk.files
	// Our own exclusive file creations change directory size/times. Keep exact
	// held/named identity/role and immutable policy/lock metadata; do not mistake
	// mutable directory contents for an inode replacement or fresh authority.
	for i, fd := range s.root.disk.held {
		if fd < 0 {
			continue
		}
		h, err := files.fstat(fd)
		n, err2 := files.lstat(s.root.disk.names()[i])
		if err != nil || err2 != nil || h != n || !s.root.disk.role(h, i, false) {
			return ErrUnavailable
		}
		if i == 3 || i == 7 {
			if h != s.root.disk.facts[i] {
				return ErrUnavailable
			}
		} else if !filterIdentity(h, s.root.disk.facts[i]) {
			return ErrUnavailable
		}
	}
	for i, names := range seedAbsentNames() {
		for _, name := range names {
			if _, err := files.lstat(currentFilterPaths()[i] + "/" + name); !errors.Is(err, fs.ErrNotExist) {
				return ErrUnavailable
			}
		}
	}
	for i := range s.directories {
		f := &s.directories[i]
		h, err := files.fstat(f.fd)
		n, err2 := files.lstat(f.path)
		if err != nil || err2 != nil || h != n || !filterIdentity(h, f.facts) || f.closeAttempted {
			return ErrUnavailable
		}
	}
	for i := range s.inputs {
		f := &s.inputs[i]
		h, err := files.fstat(f.fd)
		n, err2 := files.lstat(f.path)
		if err != nil || err2 != nil || h != n || h != f.facts || f.closeAttempted {
			return ErrUnavailable
		}
	}
	for i := range s.outputs {
		f := &s.outputs[i]
		if f.fd < 0 {
			if _, err := files.lstat(f.path); !errors.Is(err, fs.ErrNotExist) {
				return ErrUnavailable
			}
		} else {
			if absent && !(i == 3 && f.preplaced && f.sealed) || f.closeAttempted {
				return ErrUnavailable
			}
			h, err := files.fstat(f.fd)
			n, err2 := files.lstat(f.path)
			if err != nil || err2 != nil || h != n || !filterIdentity(h, f.facts) || h.size < 0 || h.size > filtering.MaxArtifactBytes || f.sealed && h != f.facts {
				return ErrUnavailable
			}
		}
	}
	return nil
}

type filterSetupWriter struct {
	setup *filterSetup
	file  *filterSetupFile
	bytes int64
}

func (w *filterSetupWriter) Write(b []byte) (int, error) {
	if w == nil || w.setup == nil || w.setup.uncertain || w.file == nil || w.file.fd < 0 || w.file.sealed || w.file.closeAttempted || int64(len(b)) > filtering.MaxArtifactBytes-w.bytes {
		return 0, ErrUnavailable
	}
	n, err := w.setup.root.disk.files.write(w.file.fd, b)
	if err != nil || n != len(b) {
		w.setup.uncertain = true
		if n < 0 || n > len(b) {
			n = 0
		}
		return n, ErrUnavailable
	}
	w.bytes += int64(n)
	return n, nil
}
func (s *filterSetup) create(i int, mode uint32) (*filterSetupWriter, error) {
	f := &s.outputs[i]
	if s.guard(false) != nil || f.fd >= 0 {
		return nil, ErrUnavailable
	}
	files, ok := s.root.disk.files.(seedFiles)
	if !ok {
		return nil, ErrUnavailable
	}
	var err error
	f.fd, err = files.createSeed(i, mode)
	if err != nil || f.fd < 0 {
		return nil, ErrUnavailable
	}
	f.facts, err = s.root.disk.files.fstat(f.fd)
	n, err2 := s.root.disk.files.lstat(f.path)
	if err != nil || err2 != nil || f.facts != n || !setupRegular(n, mode, 0) {
		return nil, ErrUnavailable
	}
	return &filterSetupWriter{setup: s, file: f}, nil
}
func (s *filterSetup) seal(i int, want filtering.Artifact) error {
	f := &s.outputs[i]
	if f.fd < 0 || f.closeAttempted || s.guard(false) != nil || s.root.disk.files.sync(f.fd) != nil {
		return ErrUnavailable
	}
	h, err := s.root.disk.files.fstat(f.fd)
	n, err2 := s.root.disk.files.lstat(f.path)
	if err != nil || err2 != nil || h != n || !filterIdentity(h, f.facts) || h.size != want.Bytes {
		return ErrUnavailable
	}
	f.facts = h
	reader := io.NewSectionReader(filterSetupReader{s, f}, 0, h.size)
	if filterReadback(reader, want) != nil {
		return ErrUnavailable
	}
	end, err := s.root.disk.files.fstat(f.fd)
	n, err2 = s.root.disk.files.lstat(f.path)
	if err != nil || err2 != nil || end != f.facts || n != f.facts {
		return ErrUnavailable
	}
	f.sealed = true
	return nil
}
func (s *filterSetup) syncDirectories() error {
	for _, fd := range []int{s.root.disk.held[6], s.root.disk.held[2], s.directories[1].fd, s.directories[2].fd} {
		if s.guard(false) != nil || s.root.disk.files.sync(fd) != nil {
			return ErrUnavailable
		}
	}
	return nil
}
func (s *filterSetup) prepare() error {
	if s == nil || s.used {
		return ErrUnavailable
	}
	s.used = true // Partial effects/unknown durability are never retried.
	if err := s.open(); err != nil {
		return err
	}
	p, err := s.root.policy.compilerPolicy()
	if err != nil {
		return err
	}
	p.RPZSlot = "a"
	manualHash := sha256.New()
	expected, err := filtering.CompileRetained(p, s.declaration.Sources, s.declaration.Catalog, s.reader(2), io.TeeReader(s.reader(3), manualHash), io.Discard, io.Discard, 1)
	if err != nil || expected.Catalog != s.declaration.Catalog || hex.EncodeToString(manualHash.Sum(nil)) != s.declaration.Manual || s.guard(true) != nil {
		return ErrConfiguration
	}
	manualHash.Reset()
	cat, err := s.create(0, 0o600)
	if err != nil {
		return err
	}
	rpz, err := s.create(2, 0o644)
	if err != nil {
		return err
	}
	candidate, err := filtering.CompileRetained(p, s.declaration.Sources, s.declaration.Catalog, s.reader(2), io.TeeReader(s.reader(3), manualHash), cat, rpz, 1)
	if err != nil || candidate != expected || hex.EncodeToString(manualHash.Sum(nil)) != s.declaration.Manual || s.guard(false) != nil {
		return ErrConfiguration
	}
	manual, err := s.create(1, 0o600)
	if err != nil {
		return err
	}
	var buffer [32768]byte
	n, err := io.CopyBuffer(manual, s.reader(3), buffer[:])
	if err != nil || n != s.inputs[3].facts.size {
		return ErrUnavailable
	}
	if !s.outputs[3].preplaced {
		config, err := s.create(3, 0o644)
		if err != nil {
			return err
		}
		if _, err = config.Write(s.configuration); err != nil {
			return err
		}
	}
	wants := [4]filtering.Artifact{candidate.Catalog, {Bytes: n, SHA256: s.declaration.Manual}, candidate.RPZ, {Bytes: int64(len(s.configuration)), SHA256: publisherDigest(s.configuration)}}
	for i, want := range wants {
		if s.seal(i, want) != nil {
			return ErrUnavailable
		}
	}
	if s.syncDirectories() != nil {
		return ErrUnavailable
	}
	initial := &filterInitial{Candidate: candidate, Manual: s.declaration.Manual, Sources: append([]filtering.Receipt(nil), s.declaration.Sources...)}
	enrollment := filterEnrollment{Version: 1, Policy: s.root.policyHash, Incarnation: s.root.policy.Incarnation, Profile: s.root.policy.Profile, Initial: initial}
	if !enrollment.valid(s.root.policy, s.root.policyHash) {
		return ErrConfiguration
	}
	b, err := json.Marshal(enrollment)
	if err != nil || len(b) > filterStateLimit {
		return ErrConfiguration
	}
	last, err := s.create(4, 0o600)
	if err != nil {
		return err
	}
	if _, err = last.Write(b); err != nil || s.seal(4, filtering.Artifact{Bytes: int64(len(b)), SHA256: publisherDigest(b)}) != nil || s.syncDirectories() != nil || s.guard(false) != nil {
		return ErrUnavailable
	}
	// All output readbacks, name bindings and directory durability are known
	// before any success closure. Errors retain this exact owner; no reset/GC.
	for i := range s.outputs {
		if s.closeOne(&s.outputs[i]) != nil {
			return ErrUnavailable
		}
	}
	for i := range s.inputs {
		if s.closeOne(&s.inputs[i]) != nil {
			return ErrUnavailable
		}
	}
	for i := range s.directories {
		if s.closeOne(&s.directories[i]) != nil {
			return ErrUnavailable
		}
	}
	if !s.root.disk.closeStartup() {
		return ErrUnavailable
	}
	s.root.disk.closeLock()
	if s.root.disk.uncertain || s.root.disk.held[7] >= 0 {
		return ErrUnavailable
	}
	return nil
}
func (s *filterSetup) closeOne(f *filterSetupFile) error {
	if f.fd < 0 || f.closeAttempted {
		return ErrUnavailable
	}
	f.closeAttempted = true
	if s.root.disk.files.close(f.fd) != nil {
		s.uncertain = true
		s.root.disk.uncertain = true
		return ErrUnavailable
	}
	return nil
}

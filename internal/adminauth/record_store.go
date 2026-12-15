// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"strings"
	"sync"

	"github.com/gonz0w/nomvium/internal/records"
)

type ownerFiles interface {
	verifierFiles
	openLock() (int, error)
	lock(int) error
	createNext() (int, error)
	write(int, []byte) (int, error)
	sync(int) error
	renameNext() error
}

func ownerNames() [10]string {
	return [10]string{"/", "/etc", "/etc/nomvium", "/etc/nomvium/owner.policy", "/var", "/var/db", "/var/db/nomvium-management", "/var/db/nomvium-management/owner.lock", "/var/db/nomvium-management/owner.state", "/etc/nomvium/owner.initial"}
}

const ownerNext = "/var/db/nomvium-management/owner.next"

type ownerPolicy struct {
	principal, reference, incarnation string
	zoneIDs                           []string
	zones                             []byte
	digest                            [32]byte
}

func parseOwnerPolicy(data []byte) (*ownerPolicy, error) {
	if len(data) < 1 || len(data) > 8192 || data[len(data)-1] != '\n' {
		return nil, ErrConfiguration
	}
	for _, b := range data {
		if b > 126 || b < 32 && b != '\n' && b != '\t' {
			return nil, ErrConfiguration
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	if len(lines) < 5 || len(lines) > 12 || lines[0] != "nomvium-owner-policy-v1" {
		return nil, ErrConfiguration
	}
	p := &ownerPolicy{digest: sha256.Sum256(data)}
	for i, item := range []struct {
		prefix string
		dst    *string
	}{{"principal=", &p.principal}, {"reference=", &p.reference}, {"incarnation=", &p.incarnation}} {
		value, ok := strings.CutPrefix(lines[i+1], item.prefix)
		if !ok || !identifier(value) {
			return nil, ErrConfiguration
		}
		*item.dst = value
	}
	zones := make([]map[string]string, 0, len(lines)-4)
	for _, line := range lines[4:] {
		value, ok := strings.CutPrefix(line, "zone=")
		fields := strings.Split(value, "\t")
		if !ok || len(fields) != 3 || !identifier(fields[0]) || len(p.zoneIDs) > 0 && p.zoneIDs[len(p.zoneIDs)-1] >= fields[0] {
			return nil, ErrConfiguration
		}
		p.zoneIDs = append(p.zoneIDs, fields[0])
		zones = append(zones, map[string]string{"id": fields[0], "name": fields[1], "kind": fields[2]})
	}
	wire, err := json.Marshal(map[string]any{"version": 1, "zones": zones, "records": []any{}})
	if err != nil {
		return nil, ErrConfiguration
	}
	draft, err := records.ParseDraft(wire)
	if err != nil {
		return nil, ErrConfiguration
	}
	p.zones = catalogZones(draft)
	return p, nil
}

func catalogZones(d *records.Draft) []byte {
	var catalog struct{ Zones json.RawMessage }
	if json.Unmarshal(d.Export(), &catalog) != nil {
		return nil
	}
	return catalog.Zones
}

type recordStore struct {
	files             ownerFiles
	uid               uint32
	held              [10]int
	facts             [10]verifierFacts
	staged            []byte
	uncertain         bool
	outcome           checkpointOutcome
	enrolling         bool
	layout            *recordLayout
	validateCandidate func(*recordStore) error
	lockMu            sync.Mutex // Serializes the sole close attempt after worker drainage.
}

// This describes only this owned startup attempt, never recovery or native DNS.
// A failed rename or later failure cannot be reported as unchanged checkpoint.
type checkpointOutcome uint8

const (
	checkpointUnchanged checkpointOutcome = iota
	checkpointCommitUnknown
	checkpointConfirmed
)

func ownerRole(f verifierFacts, node int, uid uint32, emptyState bool) bool {
	if f.mode&0o7000 != 0 {
		return false
	}
	if node != 3 && node != 7 && node != 8 && node != 9 {
		if f.mode&0o170000 != 0o040000 || f.links == 0 {
			return false
		}
		if node == 6 {
			return f.uid == uid && f.mode&0o777 == 0o700
		}
		return f.uid == 0 && f.mode&0o022 == 0
	}
	if f.mode&0o170000 != 0o100000 || f.links != 1 {
		return false
	}
	if node == 3 || node == 9 {
		limit := int64(8192)
		if node == 9 {
			limit = 65536
		}
		return f.uid == 0 && f.mode&0o777 == 0o644 && f.size > 0 && f.size <= limit
	}
	if f.uid != uid || f.mode&0o777 != 0o600 {
		return false
	}
	if node == 7 || emptyState {
		return f.size == 0
	}
	return f.size > 0 && f.size <= 196608
}

func (s *recordStore) openNode(i int) error {
	name := s.names()[i]
	before, err := s.files.lstat(name)
	if err != nil || !s.role(before, i, false) {
		return ErrConfiguration
	}
	var fd int
	if i == 7 {
		fd, err = s.files.openLock()
	} else {
		fd, err = s.files.open(name, i != 3 && i != 8 && i != 9)
	}
	if err != nil || fd < 0 {
		return ErrConfiguration
	}
	s.held[i] = fd
	after, err := s.files.fstat(fd)
	if err != nil || after != before || !s.role(after, i, false) {
		return ErrConfiguration
	}
	s.facts[i] = before
	if i == 7 && s.files.lock(fd) != nil {
		return ErrConfiguration
	}
	return nil
}

func (s *recordStore) readNode(i, limit int) ([]byte, error) {
	size := s.facts[i].size
	if size < 1 || size > int64(limit) || size == math.MaxInt {
		return nil, ErrConfiguration
	}
	// Probe one byte beyond the held file's observed size on both passes.
	want := int(size)
	first := make([]byte, want+1)
	n, err := s.files.pread(s.held[i], first, 0)
	if err != nil || n != want {
		return nil, ErrConfiguration
	}
	second := make([]byte, want+1)
	m, err := s.files.pread(s.held[i], second, 0)
	if err != nil || m != n || !bytes.Equal(first[:n], second[:m]) {
		return nil, ErrConfiguration
	}
	return first[:n], nil
}

func (s *recordStore) nextAbsent() bool {
	_, err := s.files.lstat(s.nextName())
	return errors.Is(err, fs.ErrNotExist)
}

func (s *recordStore) consistent(committed bool) bool {
	for i, name := range s.names() {
		if s.held[i] < 0 {
			continue
		}
		held, err := s.files.fstat(s.held[i])
		named, e := s.files.lstat(name)
		if err != nil || e != nil || held != named || !s.role(held, i, false) {
			return false
		}
		old := s.facts[i]
		if committed && i == 6 { // Our own exclusive create/rename changes these.
			old.size, old.mtimeS, old.mtimeNS, old.ctimeS, old.ctimeNS = held.size, held.mtimeS, held.mtimeNS, held.ctimeS, held.ctimeNS
		}
		if held != old {
			return false
		}
	}
	return true
}

func (s *recordStore) stateAbsent() bool {
	_, err := s.files.lstat(s.names()[8])
	return errors.Is(err, fs.ErrNotExist)
}

// Each numeric descriptor has one close attempt. Unknown cleanup cannot refund
// lifetime or trigger another close of a possibly reused descriptor number.
func (s *recordStore) closeOne(i int) bool {
	if s.held[i] < 0 {
		return !s.uncertain
	}
	fd := s.held[i]
	s.held[i] = -1
	if s.files.close(fd) != nil {
		s.uncertain = true
		return false
	}
	return true
}

func (s *recordStore) closeStartup() bool {
	for i := len(s.held) - 1; i >= 0; i-- {
		if i != 7 {
			s.closeOne(i)
		}
	}
	return !s.uncertain
}

func (s *recordStore) closeLock() {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if !s.uncertain {
		s.closeOne(7)
	}
}

func (s *recordStore) commit() error {
	return s.commitBound(nil)
}

// Initial publication holds the generation-one management checkpoint and
// its lock throughout the ledger commit. Recheck that source on both sides
// of rename. A change after rename leaves the ledger outcome unknown.
func (s *recordStore) commitBound(management *recordStore) error {
	sourceCurrent := func() bool {
		return management == nil || (management.held[7] >= 0 && management.exactCandidate() &&
			management.consistent(false) && management.nextAbsent())
	}
	if !s.consistent(false) || !s.nextAbsent() || !s.closeOne(8) {
		return ErrUnavailable
	}
	fd, err := s.files.createNext()
	if fd >= 0 {
		s.held[8] = fd
	} // A failed post-open setup still owns one close.
	if err != nil || fd < 0 {
		return ErrUnavailable
	}
	// Reuse state ownership slot for next, then for the committed readback.
	s.held[8] = fd
	facts, err := s.files.fstat(fd)
	if err != nil || !s.role(facts, 8, true) {
		return ErrUnavailable
	}
	named, err := s.files.lstat(s.nextName())
	if err != nil || named != facts {
		return ErrUnavailable
	}
	n, err := s.files.write(fd, s.staged)
	if err != nil || n != len(s.staged) || s.files.sync(fd) != nil {
		return ErrUnavailable
	}
	facts, err = s.files.fstat(fd)
	named, e := s.files.lstat(s.nextName())
	if err != nil || e != nil || facts != named || !s.role(facts, 8, false) || facts.size != int64(len(s.staged)) {
		return ErrUnavailable
	}
	if s.validateCandidate != nil {
		if !s.exactCandidate() || s.validateCandidate(s) != nil || !s.exactCandidate() {
			return ErrUnavailable
		}
		after, e := s.files.fstat(fd)
		named, e2 := s.files.lstat(s.nextName())
		if e != nil || e2 != nil || after != facts || named != facts {
			return ErrUnavailable
		}
	}
	if !s.closeOne(8) {
		return ErrUnavailable
	}
	if s.enrolling && (!s.checkClosedNext(facts) || !sourceCurrent() || !s.consistent(true) ||
		!s.nextMatches(facts) || !s.stateAbsent()) {
		return ErrUnavailable
	}
	if !s.enrolling && s.layout != nil && s.layout.verifyReplacement {
		// Slot 8 no longer holds the original destination. Its observation
		// survives the temporary reader used to check the closed stage.
		if !s.checkClosedNext(facts) || !s.consistent(true) || !s.nextMatches(facts) {
			return ErrUnavailable
		}
		current, err := s.files.lstat(s.names()[8])
		if err != nil || current != s.facts[8] {
			return ErrUnavailable
		}
	}
	s.outcome = checkpointCommitUnknown
	if s.files.renameNext() != nil || s.files.sync(s.held[6]) != nil {
		return ErrUnavailable
	}
	if s.openNode(8) != nil {
		return ErrUnavailable
	}
	committedFacts := s.facts[8]
	// Rename can change ctime; it must not replace the inode we wrote/synced.
	facts.ctimeS, facts.ctimeNS = committedFacts.ctimeS, committedFacts.ctimeNS
	if committedFacts != facts {
		return ErrUnavailable
	}
	data, err := s.readNode(8, 196608)
	if err != nil || !bytes.Equal(data, s.staged) || !s.consistent(true) || !s.nextAbsent() || !sourceCurrent() {
		return ErrUnavailable
	}
	s.outcome = checkpointConfirmed
	return nil
}

func (s *recordStore) nextMatches(want verifierFacts) bool {
	named, err := s.files.lstat(s.nextName())
	return err == nil && named == want
}

// Enrollment and filter updates create next write-only. After sync and
// close, borrow the empty state slot for one no-follow reader. Even failed
// readback must retire it once. The caller checks the name again afterward.
func (s *recordStore) checkClosedNext(want verifierFacts) bool {
	if !s.nextMatches(want) {
		return false
	}
	fd, err := s.files.open(s.nextName(), false)
	if err != nil || fd < 0 {
		return false
	}
	s.held[8] = fd
	before, err := s.files.fstat(fd)
	ok := err == nil && before == want && s.exactCandidate()
	after, err := s.files.fstat(fd)
	return s.closeOne(8) && ok && err == nil && after == want
}

// The fixed layouts share the audited replacement/cleanup sequence; neither
// file names nor ownership predicates come from a publication request.
type recordLayout struct {
	names             [10]string
	next              string
	role              func(verifierFacts, int, bool) bool
	verifyReplacement bool
}

func (s *recordStore) names() [10]string {
	if s.layout != nil {
		return s.layout.names
	}
	return ownerNames()
}
func (s *recordStore) nextName() string {
	if s.layout != nil {
		return s.layout.next
	}
	return ownerNext
}
func (s *recordStore) role(f verifierFacts, i int, empty bool) bool {
	if s.layout != nil {
		return s.layout.role(f, i, empty)
	}
	return ownerRole(f, i, s.uid, empty)
}

// reopenHeld transfers sole lock ownership, never duplicates/unlocks/recreates
// it. The caller owns the serialized worker through all I/O and cleanup.
func (s *recordStore) reopenHeld(expected []byte) error {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if s.uncertain || s.held[7] < 0 {
		return ErrUnavailable
	}
	for i, fd := range s.held {
		if i != 7 && fd >= 0 {
			return ErrUnavailable
		}
	}
	for i := range s.held {
		if i != 7 && s.openNode(i) != nil {
			return ErrUnavailable
		}
	}
	data, err := s.readNode(8, 196608)
	if err != nil || !bytes.Equal(data, expected) || !s.consistent(false) || !s.nextAbsent() {
		return ErrUnavailable
	}
	s.outcome = checkpointUnchanged
	return nil
}
func (s *recordStore) replaceHeld(expected, next []byte) error {
	err := s.reopenHeld(expected)
	if err == nil {
		s.staged = bytes.Clone(next)
		err = s.commit()
	}
	if !s.closeStartup() {
		err = ErrUnavailable
	}
	return err
}

// Check the held file against the exact staged bytes twice, including EOF.
// Used for enrollment readback and around the fixed zone validator.
func (s *recordStore) exactCandidate() bool {
	if len(s.staged) == 0 || len(s.staged) > 196608 || s.held[8] < 0 {
		return false
	}
	for range 2 {
		data := make([]byte, len(s.staged)+1)
		n, err := s.files.pread(s.held[8], data, 0)
		if err != nil || n != len(s.staged) || !bytes.Equal(data[:n], s.staged) {
			return false
		}
	}
	return true
}

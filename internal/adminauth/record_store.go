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

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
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

func ownerNames() [9]string {
	return [9]string{"/", "/etc", "/etc/nomvium", "/etc/nomvium/owner.policy", "/var", "/var/db", "/var/db/nomvium-management", "/var/db/nomvium-management/owner.lock", "/var/db/nomvium-management/owner.state"}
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
	files     ownerFiles
	uid       uint32
	held      [9]int
	facts     [9]verifierFacts
	staged    []byte
	uncertain bool
	outcome   checkpointOutcome
	lockMu    sync.Mutex // Serializes the sole close attempt after worker drainage.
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
	if node != 3 && node != 7 && node != 8 {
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
	if node == 3 {
		return f.uid == 0 && f.mode&0o777 == 0o644 && f.size > 0 && f.size <= 8192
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
	name := ownerNames()[i]
	before, err := s.files.lstat(name)
	if err != nil || !ownerRole(before, i, s.uid, false) {
		return ErrConfiguration
	}
	var fd int
	if i == 7 {
		fd, err = s.files.openLock()
	} else {
		fd, err = s.files.open(name, i != 3 && i != 8)
	}
	if err != nil || fd < 0 {
		return ErrConfiguration
	}
	s.held[i] = fd
	after, err := s.files.fstat(fd)
	if err != nil || after != before || !ownerRole(after, i, s.uid, false) {
		return ErrConfiguration
	}
	s.facts[i] = before
	if i == 7 && s.files.lock(fd) != nil {
		return ErrConfiguration
	}
	return nil
}

func (s *recordStore) readNode(i, limit int) ([]byte, error) {
	first, second := make([]byte, limit+1), make([]byte, limit+1)
	n, err := s.files.pread(s.held[i], first, 0)
	if err != nil || n != int(s.facts[i].size) || n < 1 || n > limit {
		return nil, ErrConfiguration
	}
	m, err := s.files.pread(s.held[i], second, 0)
	if err != nil || m != n || !bytes.Equal(first[:n], second[:m]) {
		return nil, ErrConfiguration
	}
	return first[:n], nil
}

func (s *recordStore) nextAbsent() bool {
	_, err := s.files.lstat(ownerNext)
	return errors.Is(err, fs.ErrNotExist)
}

func (s *recordStore) consistent(committed bool) bool {
	for i, name := range ownerNames() {
		if s.held[i] < 0 {
			continue
		}
		held, err := s.files.fstat(s.held[i])
		named, e := s.files.lstat(name)
		if err != nil || e != nil || held != named || !ownerRole(held, i, s.uid, false) {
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

func loadRecordStore(b *Bootstrap, files ownerFiles) (*recordStore, *records.Draft, *records.ManualAuthority, error) {
	s := &recordStore{files: files, outcome: checkpointUnchanged}
	for i := range s.held {
		s.held[i] = -1
	}
	fail := func() (*recordStore, *records.Draft, *records.ManualAuthority, error) {
		return s, nil, nil, ErrConfiguration
	}
	uid := files.effectiveUID()
	if uid <= 0 || uid > math.MaxUint32 {
		return fail()
	}
	s.uid = uint32(uid)
	for i := range s.held {
		if err := s.openNode(i); err != nil {
			return fail()
		}
	}
	if !s.nextAbsent() {
		return fail()
	}
	policyBytes, err := s.readNode(3, 8192)
	if err != nil {
		return fail()
	}
	stateBytes, err := s.readNode(8, 196608)
	if err != nil || !s.consistent(false) || !s.nextAbsent() {
		return fail()
	}
	policy, err := parseOwnerPolicy(policyBytes)
	if err != nil || policy.principal != b.Authentication().state.principal || policy.reference != b.PolicyReference() {
		return fail()
	}
	checkpoint, err := ownercheckpoint.Parse(stateBytes)
	if err != nil {
		return fail()
	}
	meta := checkpoint.Summary()
	if meta.Phase != ownercheckpoint.Ready || meta.Incarnation != policy.incarnation || meta.PolicyDigest != policy.digest {
		return fail()
	}
	current, err := records.ParseDraft(checkpoint.IntendedCatalog())
	if err != nil || !bytes.Equal(catalogZones(current), policy.zones) {
		return fail()
	}
	candidate, err := ownercheckpoint.StageStartup(checkpoint)
	if err != nil {
		return fail()
	}
	authority, err := records.NewManualAuthority(current, policy.principal, policy.zoneIDs, meta.Incarnation, candidate.Summary().Generation)
	if err != nil {
		return fail()
	}
	s.staged = candidate.Export()
	return s, current, authority, nil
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
	if !s.consistent(false) || !s.nextAbsent() || !s.closeOne(8) {
		return ErrUnavailable
	}
	fd, err := s.files.createNext()
	if err != nil || fd < 0 {
		return ErrUnavailable
	}
	// Reuse state ownership slot for next, then for the committed readback.
	s.held[8] = fd
	facts, err := s.files.fstat(fd)
	if err != nil || !ownerRole(facts, 8, s.uid, true) {
		return ErrUnavailable
	}
	named, err := s.files.lstat(ownerNext)
	if err != nil || named != facts {
		return ErrUnavailable
	}
	n, err := s.files.write(fd, s.staged)
	if err != nil || n != len(s.staged) || s.files.sync(fd) != nil {
		return ErrUnavailable
	}
	facts, err = s.files.fstat(fd)
	named, e := s.files.lstat(ownerNext)
	if err != nil || e != nil || facts != named || !ownerRole(facts, 8, s.uid, false) || facts.size != int64(len(s.staged)) {
		return ErrUnavailable
	}
	if !s.closeOne(8) {
		return ErrUnavailable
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
	if err != nil || !bytes.Equal(data, s.staged) || !s.consistent(true) || !s.nextAbsent() {
		return ErrUnavailable
	}
	s.outcome = checkpointConfirmed
	return nil
}

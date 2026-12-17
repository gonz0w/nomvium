// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const filterStateLimit = 32768
const filterNext = "/var/db/nomvium-filter/filter.next"

func filterNames() [10]string {
	return [10]string{"/", "/etc", "/etc/nomvium", "/etc/nomvium/filter.policy", "/var", "/var/db", "/var/db/nomvium-filter", "/var/db/nomvium-filter/filter.lock", "/var/db/nomvium-filter/filter.state", "/etc/nomvium/filter.enrollment"}
}
func filterLayout() *recordLayout {
	return &recordLayout{names: filterNames(), next: filterNext, verifyReplacement: true, role: func(f verifierFacts, i int, empty bool) bool {
		if f.uid != 0 || f.mode&0o7000 != 0 {
			return false
		}
		if i != 3 && i != 7 && i != 8 && i != 9 {
			return f.mode&0o170000 == 0o040000 && f.links > 0 && f.mode&0o022 == 0 && (i != 6 || f.mode&0o777 == 0o700)
		}
		if f.mode&0o170000 != 0o100000 || f.links != 1 || f.mode&0o777 != 0o600 {
			return false
		}
		if i == 7 || empty {
			return f.size == 0
		}
		return f.size > 0 && f.size <= filterStateLimit
	}}
}

// This enrollment is separate from publisherPolicy and cannot grant any NSD or
// private-zone operation. Source URL trust is F-observed, not provider signing.
type filterPolicy struct {
	Version          uint8                      `json:"v"`
	Reference        string                     `json:"reference"`
	Incarnation      string                     `json:"incarnation"`
	Profile          string                     `json:"profile"`
	ClientScope      string                     `json:"client_scope"`
	ResolverConfig   string                     `json:"resolver_config_sha256"`
	UpdaterUID       uint32                     `json:"updater_uid"`
	UpdaterGID       uint32                     `json:"updater_gid"`
	UpdaterSHA256    string                     `json:"updater_sha256"`
	Principal        string                     `json:"principal,omitempty"`
	ManagementUID    uint32                     `json:"management_uid,omitempty"`
	ManagementGID    uint32                     `json:"management_gid,omitempty"`
	ManagementSHA256 string                     `json:"management_sha256,omitempty"`
	Sources          []filtering.EnrolledSource `json:"sources"`
	Private          []string                   `json:"private_suffixes"`
	Infrastructure   []string                   `json:"infrastructure"`
}

func (p *filterPolicy) compilerPolicy() (filtering.Policy, error) {
	if p == nil || p.Version != 1 || !identifier(p.Reference) || !identifier(p.Incarnation) || !digestText(p.Profile) || !digestText(p.ClientScope) || !digestText(p.ResolverConfig) || !digestText(p.UpdaterSHA256) || p.UpdaterUID == 0 || p.UpdaterGID == 0 || len(p.Sources) < 1 || len(p.Sources) > filtering.MaxSources || len(p.Private) < 1 || len(p.Private) > 128 || len(p.Infrastructure) > 128 {
		return filtering.Policy{}, ErrConfiguration
	}
	if (p.Principal != "" || p.ManagementUID != 0 || p.ManagementGID != 0 || p.ManagementSHA256 != "") && (!identifier(p.Principal) || p.ManagementUID == 0 || p.ManagementGID == 0 || p.ManagementUID == p.UpdaterUID || p.ManagementGID == p.UpdaterGID || !digestText(p.ManagementSHA256)) {
		return filtering.Policy{}, ErrConfiguration
	}
	out := filtering.Policy{ProtectedSuffixes: append([]string(nil), p.Private...), ProtectedNames: append([]string(nil), p.Infrastructure...)}
	for _, s := range p.Sources {
		host, e := filtering.EnrollmentHost(s)
		if e != nil {
			return filtering.Policy{}, ErrConfiguration
		}
		for _, t := range out.Sources {
			if t.ID == s.Source.ID {
				return filtering.Policy{}, ErrConfiguration
			}
		}
		out.Sources = append(out.Sources, s.Source)
		out.ProtectedNames = append(out.ProtectedNames, host)
	}
	for _, list := range [][]string{p.Private, p.Infrastructure} {
		for _, n := range list {
			// Private single-label suffixes such as lan. are protected too.
			if !publisherDNSName(n) {
				return filtering.Policy{}, ErrConfiguration
			}
		}
	}
	return out, nil
}

type filterState struct {
	Version       uint8                `json:"v"`
	Policy        string               `json:"policy"`
	Incarnation   string               `json:"incarnation"`
	Phase         string               `json:"phase"`
	Operation     string               `json:"operation,omitempty"`
	MaxGeneration uint32               `json:"max_generation"`
	AckGeneration uint32               `json:"ack_generation"`
	Catalog       filtering.Artifact   `json:"catalog"`
	RPZ           filtering.Artifact   `json:"rpz"`
	Sources       []filtering.Receipt  `json:"sources"`
	AckManual     string               `json:"ack_manual_sha256"`
	Pending       *filtering.Candidate `json:"pending,omitempty"`
	Manifest      *filtering.Manifest  `json:"manifest,omitempty"`
	Manual        string               `json:"manual_sha256,omitempty"`
	LastAttempt   uint64               `json:"last_attempt"`
	LastSuccess   uint64               `json:"last_success"`
	Failure       string               `json:"failure,omitempty"`
	Settlement    string               `json:"settlement,omitempty"`
	Previous      *filterPrevious      `json:"previous,omitempty"`
}
type filterPrevious struct {
	Generation uint32             `json:"generation"`
	Catalog    filtering.Artifact `json:"catalog"`
	RPZ        filtering.Artifact `json:"rpz"`
	Manual     string             `json:"manual_sha256"`
}

func validFilterArtifact(a filtering.Artifact) bool {
	return a.Bytes >= 0 && a.Bytes <= filtering.MaxArtifactBytes && digestText(a.SHA256)
}
func (s *filterState) validManifest(policy filtering.Policy, m filtering.Manifest) bool {
	switch s.Operation {
	case "":
		return policy.ValidateManifest(m) == nil
	case "Manual":
		// Manual changes have no updater and must preserve the exact
		// acknowledged receipts, including raw hashes and counts.
		return len(m.Runs) == 0 && slices.Equal(m.Sources, s.Sources)
	}
	return false
}
func (s *filterState) validate(p *filterPolicy, policy string) bool {
	compiler, err := p.compilerPolicy()
	if err != nil || s == nil || s.Version != 1 || s.Policy != policy || s.Incarnation != p.Incarnation ||
		s.MaxGeneration == 0 || s.AckGeneration == 0 || s.AckGeneration > s.MaxGeneration ||
		!validFilterArtifact(s.Catalog) || !validFilterArtifact(s.RPZ) || s.RPZ.Bytes == 0 ||
		s.LastSuccess > s.LastAttempt || compiler.ValidateReceipts(s.Sources) != nil ||
		!digestText(s.Settlement) || !digestText(s.AckManual) {
		return false
	}
	if s.Previous != nil && (s.Previous.Generation == 0 || s.Previous.Generation >= s.AckGeneration || !validFilterArtifact(s.Previous.Catalog) || !validFilterArtifact(s.Previous.RPZ) || !digestText(s.Previous.Manual)) {
		return false
	}
	// The policy validator requires the full management role with a principal.
	if s.Operation == "Manual" && p.Principal == "" {
		return false
	}
	// Manual transitions carry the last feed result through Updating and Pending.
	if s.Failure != "" && (s.Failure != "source-rejected" || s.Phase != "Clean" && s.Operation != "Manual") {
		return false
	}
	// A rejected or unfinished feed attempt cannot already be a success.
	// Zero denotes no attempt yet, which is valid before the first refresh.
	feedInProgress := s.Phase != "Clean" && s.Operation == ""
	if (feedInProgress || s.Failure != "") && s.LastAttempt <= s.LastSuccess {
		return false
	}
	switch s.Phase {
	case "Clean":
		return s.Pending == nil && s.Manifest == nil && s.Manual == "" && s.Operation == ""
	case "Updating":
		return s.MaxGeneration > s.AckGeneration && s.Pending == nil && s.Manifest == nil && s.Manual == "" && (s.Operation == "" || s.Operation == "Manual")
	case "Pending":
		return s.MaxGeneration > s.AckGeneration && s.Pending != nil && s.Pending.Generation == s.MaxGeneration &&
			(s.Operation == "Manual" || s.Manual == s.AckManual) &&
			s.Pending.Records <= filtering.MaxRecords && validFilterArtifact(s.Pending.RPZ) && s.Pending.RPZ.Bytes > 0 &&
			validFilterArtifact(s.Pending.Catalog) && s.Manifest != nil && s.validManifest(compiler, *s.Manifest) && digestText(s.Manual)
	}
	return false
}

type filterStore struct {
	disk                       *recordStore
	policy                     *filterPolicy
	state                      *filterState
	policyHash, enrollmentHash string
}

// Protected fixed paths and the same audited atomic replacement/held-writer
// machinery are reused. No request selects a path, file owner, native operation
// or source grant, and parsed state never creates an admitted live invocation.
func openFilterStore(files ownerFiles) (*filterStore, error) {
	d := &recordStore{files: files, layout: filterLayout()}
	for i := range d.held {
		d.held[i] = -1
	}
	s := &filterStore{disk: d}
	fail := func() (*filterStore, error) { return s, ErrConfiguration }
	if files == nil || files.effectiveUID() != 0 {
		return fail()
	}
	for i := range d.held {
		if d.openNode(i) != nil {
			return fail()
		}
	}
	b, e := d.readNode(3, filterStateLimit)
	if e != nil {
		return fail()
	}
	var p filterPolicy
	if publisherJSON(b, filterStateLimit, &p) != nil {
		return fail()
	}
	if _, e = p.compilerPolicy(); e != nil {
		return fail()
	}
	s.policy = &p
	s.policyHash = publisherDigest(b)
	data, e := d.readNode(8, filterStateLimit)
	if e != nil || publisherJSON(data, filterStateLimit, &s.state) != nil || !s.state.validate(&p, s.policyHash) {
		return fail()
	}
	// Enrollment binds this externally commissioned cold-recovery identity and
	// immutable policy. It cannot detect unannounced image rollback/live cloning.
	var enrollment struct {
		Version     uint8  `json:"v"`
		Policy      string `json:"policy"`
		Incarnation string `json:"incarnation"`
		Profile     string `json:"profile"`
	}
	b, e = d.readNode(9, filterStateLimit)
	if e != nil || publisherJSON(b, filterStateLimit, &enrollment) != nil || enrollment.Version != 1 || enrollment.Policy != s.policyHash || enrollment.Incarnation != p.Incarnation || enrollment.Profile != p.Profile || !d.consistent(false) || !d.nextAbsent() {
		return fail()
	}
	s.enrollmentHash = publisherDigest(b)
	d.staged = bytes.Clone(data)
	if !d.closeStartup() {
		return fail()
	}
	return s, nil
}

// Only this writer's confirmed replacement can authorize the next step.
// A record parsed at startup is evidence for recovery, even if its bytes match.
func (s *filterStore) matchesCommit(state filterState) bool {
	return s.disk.outcome == checkpointConfirmed && s.matchesLedger(state)
}

func (s *filterStore) matchesLedger(state filterState) bool {
	b, err := json.Marshal(&state)
	return err == nil && bytes.Equal(b, s.disk.staged)
}

func filterIdentity(a, b verifierFacts) bool {
	return a.device == b.device && a.inode == b.inode && a.uid == b.uid && a.gid == b.gid &&
		a.mode == b.mode && a.links == b.links && a.flags == b.flags && a.generation == b.generation
}

// Creating and disposing of a workspace can change a parent directory's
// link count, size and timestamps. Keep its identity and protections fixed.
// Regular files, including the lock, still require an exact observation.
func filterLedgerNodeMatches(prior, current verifierFacts) bool {
	if prior.mode&0o170000 != 0o040000 {
		return prior == current
	}
	prior.links = current.links
	return current.links > 0 && filterIdentity(prior, current)
}

func (s *filterStore) pendingCurrent() bool {
	return s.state != nil && s.state.Phase == "Pending" && s.state.Pending != nil && s.writerCurrent()
}

func (s *filterStore) updatingCurrent() bool {
	return s.state != nil && s.state.Phase == "Updating" && s.writerCurrent()
}

// Keep the identities observed at the last confirmed transition through
// worker execution and resolver publication. Product files in the same
// directories can rotate. Never reopen or acquire another writer here.
func (s *filterStore) writerCurrent() bool {
	d := s.disk
	if d.uncertain || d.held[7] < 0 || !s.matchesCommit(*s.state) {
		return false
	}
	for i, name := range filterNames() {
		named, err := d.files.lstat(name)
		if err != nil || !filterLedgerNodeMatches(d.facts[i], named) {
			return false
		}
	}
	held, err := d.files.fstat(d.held[7])
	return err == nil && held == d.facts[7] && d.nextAbsent()
}

func (s *filterState) acknowledged() filterPrevious {
	return filterPrevious{Generation: s.AckGeneration, Catalog: s.Catalog, RPZ: s.RPZ, Manual: s.AckManual}
}

// Standalone validation also accepts historical Clean records. Only the
// exact candidate can complete this writer's confirmed Pending transition.
func (s *filterState) acceptsCompletion(next filterState) bool {
	success := s.LastAttempt
	if s.Operation == "Manual" {
		success = s.LastSuccess
	}
	return next.Phase == "Clean" && next.MaxGeneration == s.MaxGeneration &&
		next.AckGeneration == s.Pending.Generation && next.Catalog == s.Pending.Catalog &&
		next.RPZ == s.Pending.RPZ && next.AckManual == s.Manual &&
		slices.Equal(next.Sources, s.Manifest.Sources) &&
		next.Previous != nil && *next.Previous == s.acknowledged() &&
		next.LastAttempt == s.LastAttempt && next.LastSuccess == success && next.Failure == s.Failure
}

func (s *filterStore) put(next filterState) error {
	if s == nil || s.disk == nil || s.state == nil || !next.validate(s.policy, s.policyHash) {
		return ErrInput
	}
	// Clean has no operation marker. Check both sides to cover manual
	// reservation and the return to Clean after rejection or settlement.
	if next.Operation == "Manual" || s.state.Operation == "Manual" {
		if next.LastAttempt != s.state.LastAttempt || next.LastSuccess != s.state.LastSuccess ||
			next.Failure != s.state.Failure || !slices.Equal(next.Sources, s.state.Sources) {
			return ErrUnavailable
		}
	}
	if next.Phase == "Pending" {
		// Pending adds only the candidate and its inputs to the exact
		// reservation, including its operation, generation and prior policy.
		reserved := next
		reserved.Phase = "Updating"
		reserved.Pending, reserved.Manifest, reserved.Manual = nil, nil, ""
		if !s.matchesCommit(reserved) {
			return ErrUnavailable
		}
	}
	// Startup may supply Clean. Only this writer's own confirmed Updating
	// or Pending can authorize further writes, even a rejection or restore.
	switch s.state.Phase {
	case "Clean":
		if !s.matchesLedger(*s.state) {
			return ErrUnavailable
		}
	case "Updating":
		if !s.matchesCommit(*s.state) {
			return ErrUnavailable
		}
	case "Pending":
		if !s.pendingCurrent() || !s.state.acceptsCompletion(next) {
			return ErrUnavailable
		}
	default:
		return ErrUnavailable
	}
	b, e := json.Marshal(&next)
	if e != nil || len(b) > filterStateLimit {
		return ErrInput
	}
	// Reopening after a transition must not silently accept a replaced policy
	// or cold-recovery enrollment while retaining the old parsed authority.
	prior := s.disk.facts
	e = s.disk.reopenHeld(s.disk.staged)
	if e == nil {
		// Reopening refreshes the observations. An identical copy cannot
		// replace any input, including before reservation or on rejection.
		for i := range prior {
			if !filterLedgerNodeMatches(prior[i], s.disk.facts[i]) {
				e = ErrUnavailable
				break
			}
		}
	}
	if e == nil {
		pb, pe := s.disk.readNode(3, filterStateLimit)
		eb, ee := s.disk.readNode(9, filterStateLimit)
		if pe != nil || ee != nil || publisherDigest(pb) != s.policyHash || publisherDigest(eb) != s.enrollmentHash {
			e = ErrUnavailable
		} else {
			s.disk.staged = bytes.Clone(b)
			e = s.disk.commit()
			if e != nil {
				// A failed replacement may leave a staged file or an
				// unconfirmed rename. Keep the original lock and prevent
				// reuse even if our last confirmed state is still Clean.
				s.disk.uncertain = true
			}
		}
	}
	if !s.disk.closeStartup() {
		e = ErrUnavailable
	}
	if e != nil {
		return e
	}
	s.state = &next
	return nil
}
func (s *filterStore) ready() bool {
	return s != nil && s.disk != nil && s.policy != nil && s.state != nil && !s.disk.uncertain && s.disk.held[7] >= 0 && s.state.validate(s.policy, s.policyHash) && s.state.Phase == "Clean" && s.state.MaxGeneration < math.MaxUint32
}

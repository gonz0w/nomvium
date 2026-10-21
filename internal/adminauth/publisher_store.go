// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

func publisherNames() [10]string {
	return [10]string{"/", "/etc", "/etc/nomvium", "/etc/nomvium/publisher.policy", "/var", "/var/db", "/var/db/nomvium-publication", "/var/db/nomvium-publication/native.lock", "/var/db/nomvium-publication/native.state", "/etc/nomvium/publisher.enrollment"}
}

const publisherNext = "/var/db/nomvium-publication/native.next"

func publisherLayout(gid uint32) *recordLayout {
	return &recordLayout{names: publisherNames(), next: publisherNext, role: func(f verifierFacts, i int, empty bool) bool {
		if f.mode&0o7000 != 0 || f.uid != 0 {
			return false
		}
		if i != 3 && i != 7 && i != 8 && i != 9 {
			if f.mode&0o170000 != 0o040000 || f.links == 0 {
				return false
			}
			if i == 6 {
				return f.mode&0o777 == 0o750 && f.gid == gid
			}
			return f.mode&0o022 == 0
		}
		if f.mode&0o170000 != 0o100000 || f.links != 1 {
			return false
		}
		if i == 3 {
			return f.mode&0o777 == 0o644 && f.size > 0 && f.size <= 8192
		}
		if i == 7 {
			return f.mode&0o777 == 0o600 && f.size == 0
		}
		limit := int64(publisherStateLimit)
		if i == 9 {
			limit = publisherWireLimit
		}
		return f.mode&0o777 == 0o640 && f.gid == gid && (empty && f.size == 0 || !empty && f.size > 0 && f.size <= limit)
	}}
}

type publisherEnrollment struct {
	Version  uint8           `json:"v"`
	Policy   string          `json:"policy"`
	Profile  string          `json:"profile"`
	Serial   uint32          `json:"serial"`
	Catalog  json.RawMessage `json:"catalog"`
	ZoneHash string          `json:"zone_hash"`
}
type publisherStore struct {
	disk       *recordStore
	policy     *publisherPolicy
	state      *publisherState
	enrollment publisherEnrollment
}

// Read-only M provenance uses the same role checks, held/named identity and
// double reads, but never opens the root-only lock or writes any native file.
// Root must already hold native.lock before Busy is exposed to its sole child.
func openPublisherStore(files ownerFiles, writer bool) (*publisherStore, error) {
	s := &recordStore{files: files, layout: publisherLayout(0)}
	for i := range s.held {
		s.held[i] = -1
	}
	p := &publisherStore{disk: s}
	fail := func() (*publisherStore, error) { return p, ErrConfiguration }
	if files == nil || writer && files.effectiveUID() != 0 {
		return fail()
	}
	for _, i := range []int{0, 1, 2, 3} {
		if s.openNode(i) != nil {
			return fail()
		}
	}
	data, err := s.readNode(3, 8192)
	if err != nil {
		return fail()
	}
	policy, err := parsePublisherPolicy(data)
	if err != nil {
		return fail()
	}
	p.policy = policy
	if !writer && uint32(files.effectiveUID()) != policy.UID {
		return fail()
	}
	s.layout = publisherLayout(policy.GID)
	for i := 4; i < 10; i++ {
		if !writer && i == 7 {
			continue
		}
		if s.openNode(i) != nil {
			return fail()
		}
	}
	lockFacts, err := files.lstat(publisherNames()[7])
	if err != nil || !s.role(lockFacts, 7, false) {
		return fail()
	}
	stateBytes, err := s.readNode(8, publisherStateLimit)
	if err != nil {
		return fail()
	}
	p.state, err = parsePublisherState(stateBytes, policy, publisherDigest(data))
	if err != nil {
		return fail()
	}
	enrollmentBytes, err := s.readNode(9, publisherWireLimit)
	if err != nil || publisherJSON(enrollmentBytes, publisherWireLimit, &p.enrollment) != nil {
		return fail()
	}
	e := &p.enrollment
	baseline, err := records.ParseDraft(e.Catalog)
	if err != nil || !bytes.Equal(e.Catalog, baseline.Export()) || e.Version != 1 || e.Policy != p.state.Policy || e.Profile != policy.Profile {
		return fail()
	}
	zone, err := publisherZone(policy, baseline, e.Serial)
	if err != nil || publisherDigest(zone) != e.ZoneHash {
		return fail()
	}
	// Initial evidence is immutable provenance, not a fabricated publication ack.
	if p.state.AckGeneration == 0 && (!bytes.Equal(e.Catalog, p.state.Catalog) || e.Serial != p.state.Serial || e.ZoneHash != p.state.ZoneHash) {
		return fail()
	}
	after, err := files.lstat(publisherNames()[7])
	if err != nil || lockFacts != after || !s.consistent(false) || !s.nextAbsent() {
		return fail()
	}
	s.staged = bytes.Clone(stateBytes)
	return p, nil
}
func (p *publisherStore) closeInputs() bool {
	return p != nil && p.disk != nil && p.disk.closeStartup()
}
func (p *publisherStore) put(next publisherState) error {
	if !next.validate(p.policy, p.state.Policy) {
		return ErrInput
	}
	frame := publisherStateBytes(&next)
	if frame == nil {
		return ErrInput
	}
	if err := p.disk.replaceHeld(p.disk.staged, frame); err != nil {
		return err
	}
	p.state = &next
	return nil
}

type publisherBinding struct {
	epoch                     uint64
	policy, incarnation, base string
}

func (b *publisherBinding) matches(s *publisherState) bool {
	return b != nil && s.Phase == "Busy" && len(s.Pending) == 0 && b.epoch == s.Epoch && b.policy == s.Policy && b.incarnation == s.Incarnation && b.base == revisionOf(s.Catalog)
}
func revisionOf(catalog []byte) string {
	d, err := records.ParseDraft(catalog)
	if err != nil {
		return ""
	}
	return d.Revision()
}

// Missing root provenance retains only the unchanged seed-only startup profile.
// A partially installed root profile cannot silently fall back to that profile.
func ownerPublisherProvenance(s *recordStore, policy *ownerPolicy, initial *records.Draft, cp *ownercheckpoint.Checkpoint, binding *publisherBinding) error {
	absent := true
	for _, name := range []string{publisherNames()[3], publisherNames()[6], publisherNames()[7], publisherNames()[8], publisherNames()[9], publisherNext} {
		_, err := s.files.lstat(name)
		if err == nil {
			absent = false
		} else if !errors.Is(err, fs.ErrNotExist) {
			return ErrConfiguration
		}
	}
	if absent {
		if binding != nil || cp.Summary().HasAck || !bytes.Equal(cp.IntendedCatalog(), initial.Export()) {
			return ErrConfiguration
		}
		return nil
	}
	root, err := openPublisherStore(s.files, false)
	if root == nil {
		return ErrConfiguration
	}
	if !root.closeInputs() {
		s.uncertain = true
		err = ErrConfiguration
	}
	if err != nil {
		return err
	}
	r, p, meta := root.state, root.policy, cp.Summary()
	if p.ManagementPolicy != publisherDigestPolicy(policy) || p.Principal != policy.principal || p.Reference != policy.reference || p.Incarnation != policy.incarnation || !bytes.Equal(root.enrollment.Catalog, initial.Export()) || !bytes.Equal(r.Catalog, cp.IntendedCatalog()) {
		return ErrConfiguration
	}
	if binding == nil {
		if r.Phase != "Clean" || meta.Generation < r.ManagementGeneration || meta.Generation == r.ManagementGeneration && publisherDigest(cp.Export()) != r.ManagementHash {
			return ErrConfiguration
		}
	} else if !binding.matches(r) || meta.Generation != r.ManagementGeneration || publisherDigest(cp.Export()) != r.ManagementHash {
		return ErrConfiguration
	}
	if r.AckGeneration == 0 {
		if meta.HasAck {
			return ErrConfiguration
		}
	} else if !meta.HasAck || meta.AckGeneration != r.AckGeneration || meta.AckRevision != revisionOf(r.Catalog) || hexReceipt(meta.AckReceiptDigest) != r.AckReceipt {
		return ErrConfiguration
	}
	return nil
}
func publisherDigestPolicy(p *ownerPolicy) string { return hexReceipt(p.digest) }
func hexReceipt(d [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range d {
		out[2*i] = digits[b>>4]
		out[2*i+1] = digits[b&15]
	}
	return string(out)
}

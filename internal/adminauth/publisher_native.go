// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"sync/atomic"
)

// Only the installed/qualified implementation may supply these owned I/O
// operations. No production constructor exists. Fixture implementations are
// private; a parsed policy/message cannot supply process or settlement proof.
type publisherOwnedNative interface {
	admission() error
	command(publisherCommand) error
	settle(publisherNativePlan) ([32]byte, error)
	exchange(publisherDNSQuestion) ([]byte, error)
	terminal() error
}
type publisherDNSQuestion struct {
	endpoint netip.AddrPort
	tcp      bool
	packet   []byte
}
type publisherNativeIO struct {
	root  *publisherStore
	files ownerFiles
	owned publisherOwnedNative
	used  atomic.Bool
}

var _ publisherNative = (*publisherNativeIO)(nil)

func (n *publisherNativeIO) admission() error {
	if n == nil || n.files == nil || n.owned == nil {
		return ErrNativeQualification
	}
	return n.owned.admission()
}
func (n *publisherNativeIO) terminal() error {
	if n == nil || n.owned == nil {
		return ErrUnavailable
	}
	return n.owned.terminal()
}
func (n *publisherNativeIO) cleanupFailed() {
	if n != nil {
		if cleanup, ok := n.owned.(interface{ cleanupFailed() }); ok {
			cleanup.cleanupFailed()
		}
	}
}

func publisherZoneNames() [10]string {
	return [10]string{"/", "/etc", "/etc/nomvium", "/etc/nomvium/publisher.policy", "/var", "/var/nsd", "/var/nsd/zones", "/var/db/nomvium-publication/native.lock", "/var/nsd/zones/nomvium.zone", "/etc/nomvium/publisher.enrollment"}
}

const publisherZoneNext = "/var/nsd/zones/nomvium.zone.next"

func publisherZoneLayout(gid uint32) *recordLayout {
	parent := publisherLayout(gid)
	return &recordLayout{names: publisherZoneNames(), next: publisherZoneNext, role: func(f verifierFacts, i int, empty bool) bool {
		if i == 6 {
			return f.uid == 0 && f.mode&0o177777 == 0o040755 && f.links > 0
		}
		if i == 8 {
			return f.uid == 0 && f.mode&0o177777 == 0o100644 && f.links == 1 && (empty && f.size == 0 || !empty && f.size > 0 && f.size <= publisherWireLimit)
		}
		return parent.role(f, i, empty)
	}}
}
func publisherLivePlan(plan publisherNativePlan) bool {
	r := plan.reservation
	if r == nil || r.disk == nil || r.policy == nil || r.state == nil || r.disk.uncertain || r.disk.held[7] < 0 || r.disk.files.effectiveUID() != 0 || r.state.Phase != "Busy" || len(r.state.Pending) == 0 || plan.policy != r.policy || plan.serial != r.state.PendingSerial {
		return false
	}
	h, err := r.disk.files.fstat(r.disk.held[7])
	name, e := r.disk.files.lstat(publisherNames()[7])
	if err != nil || e != nil || h != name || h != r.disk.facts[7] {
		return false
	}
	p, err := json.Marshal(plan.policy)
	if err != nil || publisherDigest(p) != r.state.Policy {
		return false
	}
	before, err := parsePublisherCatalog(r.state.Catalog)
	if err != nil {
		return false
	}
	target, err := parsePublisherCatalog(r.state.Pending)
	if err != nil {
		return false
	}
	changed, err := publisherDelta(plan.policy, before, target)
	if err != nil || changed.Name != plan.changedName {
		return false
	}
	zone, err := publisherZone(plan.policy, target, plan.serial)
	if err != nil || !bytes.Equal(zone, plan.zone) || publisherDigest(zone) != r.state.PendingZoneHash {
		return false
	}
	expected := publisherPlan(r, zone, plan.serial, changed.Name)
	if plan.attempt != expected.attempt {
		return false
	}
	for i, c := range expected.commands {
		if c.executable != plan.commands[i].executable || len(c.arguments) != len(plan.commands[i].arguments) {
			return false
		}
		for j, a := range c.arguments {
			if a != plan.commands[i].arguments[j] {
				return false
			}
		}
	}
	return true
}
func openPublisherZone(plan publisherNativePlan, f ownerFiles) (*recordStore, error) {
	s := &recordStore{files: f}
	if plan.policy != nil {
		s.layout = publisherZoneLayout(plan.policy.GID)
	}
	for i := range s.held {
		s.held[i] = -1
	}
	if f == nil || f.effectiveUID() != 0 || !publisherLivePlan(plan) {
		return s, ErrUnavailable
	}
	for i := range s.held {
		if i == 7 {
			continue
		}
		if s.openNode(i) != nil {
			return s, ErrUnavailable
		}
	}
	policy, err := s.readNode(3, 8192)
	if err != nil || publisherDigest(policy) != plan.reservation.state.Policy {
		return s, ErrUnavailable
	}
	old, err := s.readNode(8, publisherWireLimit)
	if err != nil || publisherDigest(old) != plan.reservation.state.ZoneHash || !s.consistent(false) || !s.nextAbsent() {
		return s, ErrUnavailable
	}
	return s, nil
}
func (n *publisherNativeIO) apply(plan publisherNativePlan) (out publisherNativeObservation, result error) {
	if n.admission() != nil {
		return out, ErrNativeQualification
	}
	if !n.used.CompareAndSwap(false, true) || n.root != nil && plan.reservation != n.root || !publisherLivePlan(plan) {
		return out, ErrUnavailable
	}
	s, err := openPublisherZone(plan, n.files)
	defer func() {
		if !s.closeStartup() {
			plan.reservation.disk.uncertain = true
			result = ErrUnavailable
		}
	}()
	if err != nil {
		return out, err
	}
	s.staged = bytes.Clone(plan.zone)
	s.validateCandidate = func(*recordStore) error { return n.owned.command(plan.commands[0]) }
	if s.commit() != nil {
		return out, ErrUnavailable
	}
	if !s.closeStartup() {
		plan.reservation.disk.uncertain = true
		return out, ErrUnavailable
	}
	// Bound begin/status includes the actual held durable reservation. A generic
	// reload or point DNS answer cannot replace the qualified completion barrier.
	settled, err := n.owned.settle(plan)
	if err != nil || settled == ([32]byte{}) {
		return out, ErrUnavailable
	}
	if n.owned.command(plan.commands[2]) != nil {
		return out, ErrUnavailable
	}
	out.file = bytes.Clone(s.staged)
	out.settlement = settled
	for _, direct := range []bool{true, false} {
		for _, v6 := range []bool{false, true} {
			for _, tcp := range []bool{false, true} {
				for _, soa := range []bool{true, false} {
					q, err := publisherQuestion(plan, direct, v6, tcp, soa)
					if err != nil {
						return publisherNativeObservation{}, err
					}
					answer, err := n.owned.exchange(q)
					if err != nil || len(answer) > 4098 {
						return publisherNativeObservation{}, ErrUnavailable
					}
					out.responses = append(out.responses, bytes.Clone(answer))
				}
			}
		}
	}
	return out, nil
}
func publisherQuestion(plan publisherNativePlan, direct, v6, tcp, soa bool) (publisherDNSQuestion, error) {
	p := plan.policy
	address := p.Authority4
	if v6 {
		address = p.Authority6
	}
	if !direct {
		address = p.Resolver4
		if v6 {
			address = p.Resolver6
		}
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().IsLoopback() {
		return publisherDNSQuestion{}, ErrInput
	}
	id, kind, name := uint16(0x1234), uint16(1), plan.changedName
	if soa {
		id, kind, name = 0x1235, 6, p.Zone
	}
	if !publisherDNSName(name) {
		return publisherDNSQuestion{}, ErrInput
	}
	packet := binary.BigEndian.AppendUint16(nil, id)
	flags := uint16(0)
	if !direct {
		flags = 0x0100
	}
	packet = binary.BigEndian.AppendUint16(packet, flags)
	packet = append(packet, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0)
	packet = binary.BigEndian.AppendUint16(packet, kind)
	packet = binary.BigEndian.AppendUint16(packet, 1)
	if len(packet) > 512 {
		return publisherDNSQuestion{}, ErrInput
	}
	if tcp {
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	return publisherDNSQuestion{endpoint, tcp, packet}, nil
}

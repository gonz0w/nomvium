// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"io"
	"math"
	"os"
	"slices"
	"sync"
)

// Qualification attests the complete native envelope and fixed leaf premise.
// It cannot issue runtime claims or terminal receipts. No production issuer exists.
type publisherInstalledQualification interface {
	admission(*publisherPolicy) error
	executableDigest(string) (string, error)
	resourceEnvelope() (publisherResourceEnvelope, error)
}
type publisherRoleBound struct {
	data, stack, nofile, other, entry uint64
}

// Fixed groups keep the adopted planning allocations distinct. Every value
// still needs closed native proof; no numeric value constructs qualification.
type publisherFixedResources struct {
	resolver, authority, owner uint64
}
type publisherResourceEnvelope struct {
	p publisherRoleBound
	// Authority covers ALL overlapping NSD generations. Owner covers foreground,
	// stable bootstrap/pre-limit and all parent setup/kernel/descriptor costs.
	fixed                               publisherFixedResources
	management, checkzone, nsd, unbound publisherRoleBound
}

const (
	publisherMaximumBytes          uint64 = 805306367
	publisherRoleMaximumBytes      uint64 = 100663296
	publisherResolverMaximumBytes  uint64 = 268435456
	publisherAuthorityMaximumBytes uint64 = 134217728
	publisherOwnerMaximumBytes     uint64 = 33554432
)

func (f publisherFixedResources) charge() (uint64, bool) {
	if f.resolver == 0 || f.resolver > publisherResolverMaximumBytes ||
		f.authority == 0 || f.authority > publisherAuthorityMaximumBytes ||
		f.owner == 0 || f.owner > publisherOwnerMaximumBytes {
		return 0, false
	}
	n, ok := publisherSum(f.resolver, f.authority)
	if !ok {
		return 0, false
	}
	return publisherSum(n, f.owner)
}

func publisherSum(a, b uint64) (uint64, bool) {
	if b > math.MaxUint64-a {
		return 0, false
	}
	return a + b, true
}
func (b publisherRoleBound) peak() (uint64, bool) {
	if b.data == 0 || b.stack == 0 || b.nofile < 4 || b.nofile > math.MaxInt64 || b.other == 0 || b.entry == 0 {
		return 0, false
	}
	n, ok := publisherSum(b.data, b.stack)
	if !ok {
		return 0, false
	}
	n, ok = publisherSum(n, b.other)
	if !ok {
		return 0, false
	}
	peak := max(n, b.entry)
	return peak, peak <= publisherRoleMaximumBytes
}
func (e publisherResourceEnvelope) charge() (fixed, management, helper uint64, ok bool) {
	p, good := e.p.peak()
	groups, valid := e.fixed.charge()
	if !good || !valid {
		return
	}
	fixed, good = publisherSum(p, groups)
	if !good {
		return
	}
	for j, b := range []publisherRoleBound{e.management, e.checkzone, e.nsd, e.unbound} {
		peak, valid := b.peak()
		if !valid || b.data > e.p.data || b.stack > e.p.stack || b.nofile > e.p.nofile {
			return 0, 0, 0, false
		}
		// BSD StartProcess forks P before entry exec. Fully charge inherited
		// resident mappings even if the eventual leaf uses smaller hard limits.
		peak = max(peak, p)
		if j == 0 {
			management = peak
		} else {
			helper = max(helper, peak)
		}
	}
	n, good := publisherSum(fixed, management)
	if !good {
		return 0, 0, 0, false
	}
	n, good = publisherSum(n, helper)
	return fixed, management, helper, good && n <= publisherMaximumBytes
}

// Fixed retained slots: no ordinal reuse, no replacement after uncertainty.
type publisherRoleBook struct {
	mu                 sync.Mutex
	profile            publisherInstalledProfile
	policy             *publisherPolicy
	envelope           publisherResourceEnvelope
	fixed, charged     uint64
	used               int
	counts             [5]int
	management, helper *publisherRoleReservation
	poisoned           bool
	slots              [68]publisherRoleReservation
}
type publisherReservationChild interface {
	publisherChildProcess
	reservationProof(*publisherRoleReservation, *publisherKernelReceipt) bool
}

// Only the actual OS child's successful wait/Release path creates its receipt.
// Pointer identity is checked against that retained child, not parsed status/PID.
type publisherKernelReceipt struct {
	child       publisherReservationChild
	reservation *publisherRoleReservation
	pid         int
	ordinal     int
}
type publisherRoleReservation struct {
	book                                                             *publisherRoleBook
	ordinal, kind                                                    int
	charge                                                           uint64
	spec                                                             publisherProcessSpec
	child                                                            publisherReservationChild
	channel                                                          io.ReadWriteCloser
	channelAttempted, channelClosed, launching, setupKnown, released bool
	temporary                                                        [2]*os.File
	capture                                                          [2]*os.File
	captureAttempted, captureClosed                                  [2]bool
}

func newPublisherRoleBook(p publisherInstalledProfile, policy *publisherPolicy, e publisherResourceEnvelope) (*publisherRoleBook, error) {
	fixed, _, _, ok := e.charge()
	if !ok || p == nil || policy == nil {
		return nil, ErrNativeQualification
	}
	return &publisherRoleBook{profile: p, policy: policy, envelope: e, fixed: fixed, charged: fixed}, nil
}
func (b *publisherRoleBook) claim(s publisherProcessSpec) (*publisherRoleReservation, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.poisoned || b.used == len(b.slots) || b.profile.admission(b.policy) != nil {
		return nil, ErrNativeQualification
	}
	s.arguments = slices.Clone(s.arguments)
	role := publisherEntryRole(b.policy, s)
	kind := -1
	bound := b.envelope.management
	switch role {
	case "management":
		kind = 0
	case "checkzone":
		kind = 1
		bound = b.envelope.checkzone
	case "nsd-control":
		kind = 2
		bound = b.envelope.nsd
		if s.arguments[2] == "nomvium_status" {
			kind = 3
		}
	case "unbound-control":
		kind = 4
		bound = b.envelope.unbound
	}
	if kind < 0 || s.reservation != nil || kind == 0 && b.management != nil || kind != 0 && b.helper != nil {
		return nil, ErrUnavailable
	}
	if kind == 0 {
		if f, ok := s.input.(*os.File); !ok || f == nil {
			return nil, ErrInput
		}
	}
	limits := [5]int{1, 1, 1, 64, 1}
	if b.counts[kind] >= limits[kind] {
		return nil, ErrUnavailable
	}
	peak, ok := bound.peak()
	parent, _ := b.envelope.p.peak()
	peak = max(peak, parent)
	n, added := publisherSum(b.charged, peak)
	if !ok || !added || n > publisherMaximumBytes {
		return nil, ErrNativeQualification
	}
	r := &b.slots[b.used]
	b.used++
	b.counts[kind]++
	b.charged = n
	*r = publisherRoleReservation{book: b, ordinal: b.used, kind: kind, charge: peak, spec: s}
	if kind == 0 {
		b.management = r
	} else {
		b.helper = r
	}
	return r, nil
}
func (r *publisherRoleReservation) boundSpec() publisherProcessSpec {
	r.book.mu.Lock()
	defer r.book.mu.Unlock()
	s := r.spec
	s.arguments = slices.Clone(s.arguments)
	s.reservation = r
	return s
}
func (r *publisherRoleReservation) poison() {
	if r == nil || r.book == nil {
		return
	}
	r.book.mu.Lock()
	r.book.poisoned = true
	r.book.mu.Unlock()
}
func (r *publisherRoleReservation) begin(s publisherProcessSpec) error {
	if r == nil || r.book == nil {
		return ErrNativeQualification
	}
	b := r.book
	b.mu.Lock()
	defer b.mu.Unlock()
	t := r.spec
	if b.poisoned || r.launching || r.released || s.reservation != r || t.executable != s.executable || !slices.Equal(t.arguments, s.arguments) || t.uid != s.uid || t.gid != s.gid || t.input != s.input || t.output != s.output || t.management != s.management || s.output != nil && (r.capture[0] == nil || r.capture[1] != s.output) || b.profile.admission(b.policy) != nil {
		b.poisoned = true
		return ErrNativeQualification
	}
	r.launching = true
	return nil
}
func (r *publisherRoleReservation) attach(p publisherReservationChild, ch io.ReadWriteCloser, known bool) {
	b := r.book
	b.mu.Lock()
	defer b.mu.Unlock()
	r.child = p
	r.channel = ch
	r.setupKnown = known
	r.channelClosed = ch == nil
	if p == nil || !known {
		b.poisoned = true
	}
}
func (r *publisherRoleReservation) bindCapture(read, write *os.File) error {
	b := r.book
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.launching || r.kind == 0 || read == nil || write == nil || r.spec.output != write || r.capture[0] != nil {
		b.poisoned = true
		return ErrUnavailable
	}
	r.capture = [2]*os.File{read, write}
	return nil
}
func (r *publisherRoleReservation) closeCapture(f *os.File) error {
	b := r.book
	b.mu.Lock()
	i := -1
	for j, p := range r.capture {
		if p == f && f != nil {
			i = j
		}
	}
	if i < 0 || r.captureAttempted[i] {
		b.poisoned = true
		b.mu.Unlock()
		return ErrUnavailable
	}
	r.captureAttempted[i] = true
	b.mu.Unlock()
	err := f.Close()
	b.mu.Lock()
	r.captureClosed[i] = err == nil
	if err != nil {
		b.poisoned = true
	}
	b.mu.Unlock()
	return err
}
func (r *publisherRoleReservation) closeChannel(ch io.ReadWriteCloser) error {
	b := r.book
	b.mu.Lock()
	// channel is a comparable private wrapper, never a caller-supplied interface.
	if ch == nil || r.channel != ch || r.channelAttempted {
		b.poisoned = true
		b.mu.Unlock()
		return ErrUnavailable
	}
	r.channelAttempted = true
	b.mu.Unlock()
	err := ch.Close()
	b.mu.Lock()
	r.channelClosed = err == nil
	if err != nil {
		b.poisoned = true
	}
	b.mu.Unlock()
	return err
}
func (r *publisherRoleReservation) terminal(s publisherProcessStatus) error {
	if r == nil || r.book == nil {
		return ErrUnavailable
	}
	b := r.book
	b.mu.Lock()
	defer b.mu.Unlock()
	receipt, ok := s.native.(*publisherKernelReceipt)
	valid := !b.poisoned && !r.released && r.setupKnown && r.child != nil && r.channelClosed && s.known && ok && receipt != nil && receipt.child == r.child && receipt.reservation == r && receipt.ordinal == r.ordinal && receipt.pid == s.pid
	for j, f := range r.capture {
		valid = valid && (f == nil || r.captureClosed[j])
	}
	if !valid || !r.child.reservationProof(r, receipt) || b.profile.admission(b.policy) != nil {
		b.poisoned = true
		return ErrUnavailable
	}
	r.released = true
	b.charged -= r.charge
	if r.kind != 0 {
		b.helper = nil
	} // Management is never replaced, even after release.
	return nil
}

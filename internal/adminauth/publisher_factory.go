// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"io"
	"math"
	"sync/atomic"
	"time"
)

// This is the concrete connection, not a qualification issuer. Existing private
// resource and settlement capabilities must already be genuine. There is no
// production issuer until process closure and a finite native peak are proved.
type publisherLedgerProfile struct {
	base         publisherInstalledQualification
	envelope     publisherResourceEnvelope
	roles        *publisherRoleBook
	installation *publisherInstallation
	root         *publisherStore
	pointer      *publisherPolicy
	policy       publisherPolicy
	policyHash   string
	epoch        uint64
	deadline     time.Time
}

func (p *publisherLedgerProfile) admission(policy *publisherPolicy) error {
	if p == nil || p.base == nil || p.installation == nil || !p.installation.ready || p.installation.check() != nil || p.root == nil || p.root.disk == nil || p.root.disk.uncertain || p.root.disk.held[7] < 0 || p.root.policy != p.pointer || policy != p.pointer || policy == nil || *policy != p.policy || p.root.state == nil || p.root.state.Policy != p.policyHash || p.root.state.Incarnation != p.policy.Incarnation || p.root.enrollment.Policy != p.policyHash || p.root.enrollment.Profile != p.policy.Profile {
		return ErrNativeQualification
	}
	s := p.root.state
	if !(s.Phase == "Clean" && s.Epoch == p.epoch || (s.Phase == "Busy" || s.Phase == "Observed") && s.Epoch == p.epoch+1) {
		return ErrNativeQualification
	}
	// The actual native writer identity, not a copied state object or Clean bit.
	held, err := p.root.disk.files.fstat(p.root.disk.held[7])
	named, e := p.root.disk.files.lstat(publisherNames()[7])
	if err != nil || e != nil || held != p.root.disk.facts[7] || held != named {
		p.root.disk.uncertain = true
		return ErrNativeQualification
	}
	envelope, e := p.base.resourceEnvelope()
	if e != nil || envelope != p.envelope {
		return ErrNativeQualification
	}
	return p.base.admission(policy)
}
func (p *publisherLedgerProfile) claimProcess(s publisherProcessSpec) (publisherProcessLease, error) {
	if p.admission(p.rootPolicy()) != nil || p.root.state.Phase == "Clean" || p.roles == nil || p.deadline.IsZero() || !time.Now().Before(p.deadline) {
		return nil, ErrNativeQualification
	}
	return p.roles.claim(s)
}
func (p *publisherLedgerProfile) executableDigest(name string) (string, error) {
	if p.admission(p.rootPolicy()) != nil {
		return "", ErrNativeQualification
	}
	return p.base.executableDigest(name)
}
func (p *publisherLedgerProfile) rootPolicy() *publisherPolicy {
	if p == nil || p.root == nil {
		return nil
	}
	return p.root.policy
}

type publisherInstalledInvocation struct {
	root         *publisherStore
	installation *publisherInstallation
	profile      *publisherLedgerProfile
	management   ownerFiles
	launcher     *publisherManagementLauncher
	control      *publisherOSIO
	native       *publisherNativeIO
	used         atomic.Bool
}

// wirePublisherInvocation uses the held store and existing adapters. On failure
// before any possible child the factory owns exactly one root cleanup attempt.
func wirePublisherInvocation(root *publisherStore, installation *publisherInstallation, profile publisherInstalledQualification, settlement publisherReloadSettlement, input io.Reader, until time.Time) (*publisherInstalledInvocation, error) {
	i := &publisherInstalledInvocation{root: root, installation: installation}
	fail := func() (*publisherInstalledInvocation, error) {
		i.used.Store(true)
		if root != nil && root.disk != nil {
			if !root.closeInputs() {
				root.disk.uncertain = true
			}
			root.disk.closeLock() // Unknown readers keep the native lock retained.
		}
		return i, ErrNativeQualification
	}
	if root == nil || root.disk == nil || root.policy == nil || root.state == nil || root.state.Phase != "Clean" || root.state.Epoch == math.MaxUint64 || !root.policy.validate() || installation == nil || profile == nil || settlement == nil || input == nil || until.IsZero() || !time.Now().Before(until) {
		return fail()
	}
	envelope, err := profile.resourceEnvelope()
	if err != nil {
		return fail()
	}
	i.profile = &publisherLedgerProfile{base: profile, envelope: envelope, installation: installation, root: root, pointer: root.policy, policy: *root.policy, policyHash: root.state.Policy, epoch: root.state.Epoch, deadline: until}
	i.profile.roles, err = newPublisherRoleBook(i.profile, root.policy, envelope)
	if err != nil {
		return fail()
	}
	if i.profile.admission(root.policy) != nil || settlement.admission(root.policy) != nil {
		return fail()
	}
	// Native bindings are fixed here. No caller selects executable, UID, writer,
	// query endpoint, command backend or a synthetic syscall seam.
	i.management = nativeOwnerFiles{}
	backend := publisherOSProcessBackend{entry: &publisherEntryBinding{installation: installation, profile: i.profile, policy: root.policy}, deadline: until}
	i.launcher = &publisherManagementLauncher{root: root, profile: i.profile, backend: backend, files: nativeVerifierFiles{}, policy: root.policy, input: input}
	i.control = &publisherOSIO{root: root, policy: root.policy, profile: i.profile, backend: backend, files: nativeVerifierFiles{}, settlement: settlement, deadline: until}
	i.native = &publisherNativeIO{root: root, files: nativePublisherZoneFiles{}, owned: i.control}
	return i, nil
}

func (i *publisherInstalledInvocation) run(output io.Writer) error {
	if i == nil || !i.used.CompareAndSwap(false, true) {
		return ErrNativeQualification
	}
	if output == nil {
		// No child has started. Close known root readers/lock once; keep the
		// installation lease intentionally held until actual P exit.
		if i.root != nil && i.root.disk != nil {
			if !i.root.closeInputs() {
				i.root.disk.uncertain = true
			}
			i.root.disk.closeLock()
		}
		return ErrUnavailable
	}
	outcome, err := runPublisherHeld(i.root, nil, i.management, i.launcher, i.native)
	if err != nil {
		return err
	}
	return outcome.write(output)
}

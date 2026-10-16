// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"sync"
	"time"
)

// Already authenticated issuer facts, never parsed from a child/banner or an
// absolute host timestamp. The native host issuer, bounded transfer/entry and
// durable anti-replay mechanism remain missing. This is not their authority.
type bootstrapPermitFacts struct {
	Binding                                    bootstrapAdmissionBinding
	Inventory                                  [7]bootstrapStageReservation
	HostRemaining, TransferEntry, HostTeardown time.Duration
}

// Diagnostic copy only: the receipt is not the consumable object and cannot
// authorize a new run. Projected means valid local arithmetic/binding, not native
// authentication, clock agreement, live VM control or qualification.
type bootstrapPermitReceipt struct {
	Attempted, Consumed, Projected bool
	Original                       bootstrapPermitFacts
	Entry, HostGuardDeadline       time.Time // Both in the guest Go clock domain.
}

type bootstrapRunPermit struct {
	mu    sync.Mutex
	used  bool
	facts bootstrapPermitFacts
	entry time.Time
}

// Only the trusted fixed entry may construct one object from its independently
// admitted permit and original entry epoch. Copies of these public-value facts
// do not establish a new issuance. No runtime wire/FD/CLI protocol is defined.
func newBootstrapRunPermit(facts bootstrapPermitFacts, entry time.Time) *bootstrapRunPermit {
	return &bootstrapRunPermit{facts: facts, entry: entry}
}

func (p *bootstrapRunPermit) consume(binding bootstrapAdmissionBinding, plan [7]bootstrapStageReservation, entry time.Time) (r bootstrapPermitReceipt, err error) {
	r.Attempted = true
	if p == nil {
		return r, errors.New("missing bootstrap run permit")
	}
	if !p.mu.TryLock() {
		return r, errors.New("bootstrap run permit busy")
	}
	defer p.mu.Unlock()
	r.Original, r.Entry = p.facts, p.entry
	if p.used {
		return r, errors.New("bootstrap run permit already consumed")
	}
	p.used, r.Consumed = true, true // Invalid/failed attempts cannot renew the object.
	f := r.Original
	if !binding.valid() || f.Binding != binding || f.Inventory != plan || entry.IsZero() || p.entry != entry {
		return r, errors.New("bootstrap run permit instance/candidate/entry binding")
	}
	// Check individual signed durations before subtraction; never add unchecked
	// allowances or project a host absolute timestamp into the guest clock.
	if f.HostRemaining <= 0 || f.HostRemaining > 1800*time.Second || f.TransferEntry <= 0 || f.TransferEntry > 1800*time.Second ||
		f.HostTeardown <= 0 || f.HostTeardown > 1800*time.Second || f.TransferEntry >= f.HostRemaining || f.HostTeardown >= f.HostRemaining-f.TransferEntry {
		return r, errors.New("bootstrap run permit host/transfer/teardown allowance")
	}
	remaining := f.HostRemaining - f.TransferEntry - f.HostTeardown
	if remaining < 1080*time.Second {
		return r, errors.New("bootstrap run permit lacks full guest allowance")
	}
	deadline := entry.Add(remaining)
	if !deadline.After(entry) || deadline.Sub(entry) != remaining {
		return r, errors.New("bootstrap run permit deadline overflow")
	}
	r.HostGuardDeadline, r.Projected = deadline, true
	return r, nil
}

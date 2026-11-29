// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"os"
	"time"
)

// This private qualification additionally binds operator stdin and the original
// fixed M role. No policy field, inherited fd number or parsed Hello issues it.
type filterManualInstalledQualification interface {
	filterInstalledQualification
	manualAdmission(*filterStore, *os.File) error
}

func prepareInstalledFilterManualPublisher(entry publisherEntryQualification, q filterManualInstalledQualification, native filterNative, input *os.File, until time.Time, now uint64) (*filterInstalledInvocation, error) {
	if q == nil || input == nil {
		return nil, ErrNativeQualification
	}
	i, e := prepareInstalledFilterPublisher(entry, q, native, until, now)
	if e != nil {
		return i, e
	}
	return i, i.bindManual(q, input)
}
func (i *filterInstalledInvocation) bindManual(q filterManualInstalledQualification, input *os.File) error {
	if q == nil || input == nil || q.manualAdmission(i.root, input) != nil || i.root.policy.Principal == "" || i.root.policy.ManagementUID == 0 || i.root.policy.ManagementGID == 0 || !digestText(i.root.policy.ManagementSHA256) || i.profile.envelope.management == (publisherRoleBound{}) {
		i.used.Store(true)
		return ErrNativeQualification
	}
	i.job.manualMode = true
	i.job.input = input
	return nil
}

// Fixed resolver composition constructs the adapter only AFTER opening its
// actual root owner. No adapter can prebind a different parsed/store pointer.
// nil input selects daily F; an input selects the separately qualified M role.
// Missing settlement/entry/resource authority refuses before opening anything.
func prepareInstalledResolverFilterPublisher(entry publisherEntryQualification, q filterInstalledQualification, settlement filterResolverSettlement, input *os.File, until time.Time, now uint64) (*filterInstalledInvocation, error) {
	if entry == nil || q == nil || settlement == nil || entry.admission() != nil {
		return nil, ErrNativeQualification
	}
	var manual filterManualInstalledQualification
	if input != nil {
		var ok bool
		manual, ok = q.(filterManualInstalledQualification)
		if !ok {
			return nil, ErrNativeQualification
		}
	}
	i, e := filterProcessInvocation.prepare(entry, q, nil, until, now, filterStartupSource{
		installation: func() (*publisherInstallation, error) {
			return acceptPublisherInstallation(nativePublisherInstallFiles{}, entry)
		},
		root: func() (*filterStore, error) { return openFilterStore(nativeFilterFiles{}) },
		native: func(s *filterStore) (filterNative, error) {
			return &filterResolverNative{root: s, settlement: settlement}, nil
		},
	})
	if e == nil && input != nil {
		e = i.bindManual(manual, input)
	}
	return i, e
}

// Fixed daily P composition, not a scheduler or a callable HTTP operation.
// Missing native entry/resource/resolver authority refuses before any open.
// Installation and every partially opened store stay strongly retained in the
// same one-shot cell on failure. Neither serialized metadata nor another job
// may adopt them, reset the cell or issue a positive native qualification.
func prepareInstalledFilterPublisher(entry publisherEntryQualification, q filterInstalledQualification, native filterNative, until time.Time, now uint64) (*filterInstalledInvocation, error) {
	if entry == nil || q == nil || native == nil || entry.admission() != nil {
		return nil, ErrNativeQualification
	}
	return filterProcessInvocation.prepare(entry, q, native, until, now, filterStartupSource{
		installation: func() (*publisherInstallation, error) {
			return acceptPublisherInstallation(nativePublisherInstallFiles{}, entry)
		},
		root: func() (*filterStore, error) { return openFilterStore(nativeFilterFiles{}) },
	})
}

type filterStartupSource struct {
	installation func() (*publisherInstallation, error)
	root         func() (*filterStore, error)
	native       func(*filterStore) (filterNative, error)
}

func (c *filterInvocationCell) prepare(entry publisherEntryQualification, q filterInstalledQualification, native filterNative, until time.Time, now uint64, source filterStartupSource) (*filterInstalledInvocation, error) {
	if c == nil || !c.attempted.CompareAndSwap(false, true) {
		return nil, ErrUnavailable
	}
	i := &filterInstalledInvocation{native: native, until: until, now: now, cell: c}
	c.retained.Store(i)
	if entry == nil || q == nil || native == nil && source.native == nil || entry.admission() != nil || source.installation == nil || source.root == nil || until.IsZero() || !time.Now().Before(until) || time.Until(until) > 10*time.Minute || now == 0 {
		return i, ErrNativeQualification
	}
	var e error
	i.installation, e = source.installation()
	if e != nil {
		return i, e
	}
	i.root, e = source.root()
	if e != nil {
		return i, e
	}
	if i.native == nil {
		i.native, e = source.native(i.root)
		if e != nil {
			return i, e
		}
	}
	wired, e := wireFilterInvocation(i.root, i.installation, q, i.native, until, now)
	i.profile, i.job = wired.profile, wired.job
	return i, e
}

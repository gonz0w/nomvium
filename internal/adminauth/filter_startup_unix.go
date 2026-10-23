// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import "time"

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
}

func (c *filterInvocationCell) prepare(entry publisherEntryQualification, q filterInstalledQualification, native filterNative, until time.Time, now uint64, source filterStartupSource) (*filterInstalledInvocation, error) {
	if c == nil || !c.attempted.CompareAndSwap(false, true) {
		return nil, ErrUnavailable
	}
	i := &filterInstalledInvocation{native: native, until: until, now: now, cell: c}
	c.retained.Store(i)
	if entry == nil || q == nil || native == nil || entry.admission() != nil || source.installation == nil || source.root == nil || until.IsZero() || !time.Now().Before(until) || time.Until(until) > 10*time.Minute || now == 0 {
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
	wired, e := wireFilterInvocation(i.root, i.installation, q, native, until, now)
	i.profile, i.job = wired.profile, wired.job
	return i, e
}

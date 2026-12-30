// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"errors"
	"syscall"
)

// Observe only this owner's fixed startup store. Prepared needs ten initial
// opens plus two commits each with nine reopened readers, one created next and
// one staged reader and one committed readback: 10+2*(9+1+1+1)=34. Clean needs only 19. Preserve raw lock
// conflict and partial ownership which openFilterStore otherwise reports as
// configuration failure. No retry,
// alternative writer/store or native qualification is supplied.
type resolverStoreOpen struct {
	fd                int
	attempted, closed bool
}
type resolverStoreFiles struct {
	ownerFiles
	opens                    [34]resolverStoreOpen
	count                    int
	lockErr                  error
	lockAttempted, uncertain bool
}

func (f *resolverStoreFiles) remember(fd int, err error) (int, error) {
	if fd >= 0 {
		for _, old := range f.opens[:f.count] {
			if old.fd == fd && !old.closed {
				f.uncertain = true
				return fd, ErrUnavailable
			}
		}
		f.opens[f.count] = resolverStoreOpen{fd: fd}
		f.count++
		if err != nil {
			f.uncertain = true
		}
	} else if err == nil {
		f.uncertain = true
		err = ErrUnavailable
	}
	return fd, err
}
func (f *resolverStoreFiles) open(name string, dir bool) (int, error) {
	if f.uncertain || f.count == len(f.opens) {
		return -1, ErrUnavailable
	}
	fd, err := f.ownerFiles.open(name, dir)
	return f.remember(fd, err)
}
func (f *resolverStoreFiles) openLock() (int, error) {
	if f.uncertain || f.count == len(f.opens) {
		return -1, ErrUnavailable
	}
	fd, err := f.ownerFiles.openLock()
	return f.remember(fd, err)
}
func (f *resolverStoreFiles) createNext() (int, error) {
	if f.uncertain || f.count == len(f.opens) {
		return -1, ErrUnavailable
	}
	fd, err := f.ownerFiles.createNext()
	return f.remember(fd, err) // A post-create setup error still owns this FD.
}
func (f *resolverStoreFiles) lock(fd int) error {
	if f.uncertain || f.lockAttempted {
		return ErrUnavailable
	}
	f.lockAttempted = true
	f.lockErr = f.ownerFiles.lock(fd)
	return f.lockErr
}
func (f *resolverStoreFiles) close(fd int) error {
	for i := f.count - 1; i >= 0; i-- {
		h := &f.opens[i]
		if h.fd != fd || h.attempted {
			continue
		}
		h.attempted = true
		if f.ownerFiles.close(fd) != nil {
			f.uncertain = true
			return ErrUnavailable
		}
		h.closed = true
		return nil
	}
	f.uncertain = true
	return ErrUnavailable
}
func (f *resolverStoreFiles) knownClosed() bool {
	if f == nil || f.uncertain {
		return false
	}
	for _, h := range f.opens[:f.count] {
		if !h.attempted || !h.closed {
			return false
		}
	}
	return true
}

type resolverStartupStore struct {
	store   *filterStore
	files   *resolverStoreFiles
	seed    *filterSeed
	current *filterCurrent
	err     error
}

func (o *resolverOwner) openStartupStore() *resolverStartupStore {
	var files ownerFiles = nativeFilterFiles{}
	if o.calls != nil && o.calls.storeFiles != nil {
		files = o.calls.storeFiles()
	}
	s := &resolverStartupStore{files: &resolverStoreFiles{ownerFiles: files}}
	if files == nil {
		s.err = ErrNativeQualification
		return s
	}
	s.store, s.err = openFilterStore(s.files)
	return s
}
func (s *resolverStartupStore) busy() bool {
	return s != nil && s.files != nil && s.files.lockAttempted &&
		(errors.Is(s.files.lockErr, syscall.EWOULDBLOCK) || errors.Is(s.files.lockErr, syscall.EAGAIN))
}
func (s *resolverStartupStore) prepareStartup(calls *filterCurrentCalls) error {
	if s == nil || s.err != nil || !currentFilterPhase(s.store) || s.seed != nil || s.current != nil {
		return ErrNativeQualification
	}
	if s.store.state.Phase == "Clean" {
		return s.prepareCurrent(calls)
	}
	s.seed = &filterSeed{root: s.store, initial: s.store.state.Initial, calls: calls}
	if s.seed.open() != nil {
		return ErrUnavailable
	}
	return s.seed.verify()
}
func (s *resolverStartupStore) guarded() bool {
	return s.seed != nil && s.seed.guard() == nil || s.current != nil && s.current.guard() == nil
}
func (s *resolverStartupStore) prepareCurrent(calls *filterCurrentCalls) error {
	if s == nil || s.err != nil || s.current != nil || !currentFilterPhase(s.store) || s.store.state.Phase != "Clean" {
		return ErrNativeQualification
	}
	s.current = &filterCurrent{root: s.store, calls: calls}
	if s.current.open() != nil || s.current.verify() != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *resolverStartupStore) reject() bool {
	if s == nil || s.files == nil || s.files.uncertain {
		return false
	}
	if s.seed != nil && s.seed.close() != nil {
		return false
	}
	if c := s.current; c != nil && c.opened {
		if c.closeAttempted || c.close() != nil {
			return false
		}
	}
	if d := s.store; d != nil && d.disk != nil {
		if !d.disk.closeStartup() {
			return false
		}
		d.disk.closeLock()
		if d.disk.uncertain || d.disk.held[7] >= 0 {
			return false
		}
	}
	// A tracked open may precede an error before recordStore retained its slot.
	// Contradictory partial opens are uncertain above and never reach this path.
	for i := s.files.count - 1; i >= 0; i-- {
		h := &s.files.opens[i]
		if !h.attempted && s.files.close(h.fd) != nil {
			return false
		}
	}
	return s.files.knownClosed()
}

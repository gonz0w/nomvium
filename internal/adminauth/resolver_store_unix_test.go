// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"syscall"
	"testing"
)

// Source-only raw store leaves: no actual root file, lock or credential effect.
type resolverStoreFault struct {
	*currentStoreFiles
	lockError     error
	partial       bool
	partialCreate bool
	onLock        func()
}

func (f *resolverStoreFault) lock(fd int) error {
	if f.onLock != nil {
		f.onLock()
	}
	if f.lockError != nil {
		return f.lockError
	}
	return f.currentStoreFiles.lock(fd)
}
func (f *resolverStoreFault) open(name string, dir bool) (int, error) {
	fd, err := f.currentStoreFiles.open(name, dir)
	if f.partial && fd >= 0 {
		return fd, ErrUnavailable
	}
	return fd, err
}
func (f *resolverStoreFault) createNext() (int, error) {
	fd, err := f.currentStoreFiles.createNext()
	if f.partialCreate && fd >= 0 {
		return fd, ErrUnavailable
	}
	return fd, err
}
func TestResolverObservedStoreRejectionCustody(t *testing.T) {
	for _, fault := range []string{"busy", "partial", "close"} {
		t.Run(fault, func(t *testing.T) {
			s, files, _, _ := currentFilesFixture(t, "a", false)
			s.disk.closeLock()
			base := &resolverStoreFault{currentStoreFiles: files, lockError: syscall.EWOULDBLOCK, partial: fault == "partial"}
			observed := &resolverStoreFiles{ownerFiles: base}
			root, err := openFilterStore(observed)
			opening := &resolverStartupStore{store: root, files: observed, err: err}
			if err == nil {
				t.Fatal("rejected startup opened")
			}
			if fault == "close" {
				files.failClose = observed.opens[observed.count-1].fd
			}
			known := opening.reject()
			if known != (fault == "busy") || fault == "busy" && (!opening.busy() || !observed.knownClosed()) {
				t.Fatal("raw conflict/close classification")
			}
			if fault != "busy" && !observed.uncertain {
				t.Fatal("uncertain opening/close not retained")
			}
			before := 0
			for _, n := range files.closeCalls {
				before += n
			}
			if fault != "busy" && opening.reject() {
				t.Fatal("uncertain close retried as known")
			}
			after := 0
			for _, n := range files.closeCalls {
				after += n
			}
			if after != before {
				t.Fatal("rejection issued fallback/repeated close")
			}
		})
	}
}
func TestResolverObservedStoreFiniteBoundAndPartialCreate(t *testing.T) {
	s, files, _, _ := currentFilesFixture(t, "a", false)
	s.disk.closeLock()
	base := &resolverStoreFault{currentStoreFiles: files, partialCreate: true}
	observed := &resolverStoreFiles{ownerFiles: base}
	fd, err := observed.createNext()
	if err == nil || fd < 0 || observed.count != 1 || observed.opens[0].fd != fd || !observed.uncertain || observed.knownClosed() {
		t.Fatal("post-create setup error lost owned FD")
	}
	before := files.next
	full := &resolverStoreFiles{ownerFiles: files, count: 34}
	if _, err := full.open("/", true); err == nil {
		t.Fatal("open exceeded fixed history")
	}
	if _, err := full.openLock(); err == nil {
		t.Fatal("lock open exceeded fixed history")
	}
	if _, err := full.createNext(); err == nil {
		t.Fatal("create exceeded fixed history")
	}
	if files.next != before {
		t.Fatal("capacity refusal performed another open/create")
	}
}

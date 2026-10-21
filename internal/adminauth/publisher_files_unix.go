// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import "syscall"

// Compile-only fixed native binding. No production admission currently creates
// this writer, opens its lock or invokes these privileged filesystem methods.
type nativePublisherFiles struct {
	nativeVerifierFiles
	gid uint32
}

var _ ownerFiles = nativePublisherFiles{}

func (nativePublisherFiles) openLock() (int, error) {
	return syscall.Open(publisherNames()[7], syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}
func (nativePublisherFiles) lock(fd int) error {
	return syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
}
func (f nativePublisherFiles) createNext() (int, error) {
	fd, err := syscall.Open(publisherNext, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o640)
	if err != nil {
		return -1, err
	}
	// Retain the descriptor on fchown failure: the store owns its one close.
	if err = syscall.Fchmod(fd, 0o640); err != nil {
		return fd, err
	}
	if err = syscall.Fchown(fd, 0, int(f.gid)); err != nil {
		return fd, err
	}
	return fd, nil
}
func (nativePublisherFiles) write(fd int, b []byte) (int, error) { return syscall.Write(fd, b) }
func (nativePublisherFiles) sync(fd int) error                   { return syscall.Fsync(fd) }
func (nativePublisherFiles) renameNext() error {
	return syscall.Rename(publisherNext, publisherNames()[8])
}

// Fixed zone-file writer, never request-selected. The actual root journal lock
// remains held by P; this layout never opens/duplicates that lock.
type nativePublisherZoneFiles struct{ nativeVerifierFiles }

var _ ownerFiles = nativePublisherZoneFiles{}

func (nativePublisherZoneFiles) openLock() (int, error) { return -1, ErrUnavailable }
func (nativePublisherZoneFiles) lock(int) error         { return ErrUnavailable }
func (nativePublisherZoneFiles) createNext() (int, error) {
	fd, err := syscall.Open(publisherZoneNext, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return -1, err
	}
	if err = syscall.Fchmod(fd, 0o644); err != nil {
		return fd, err
	}
	return fd, nil
}
func (nativePublisherZoneFiles) write(fd int, b []byte) (int, error) { return syscall.Write(fd, b) }
func (nativePublisherZoneFiles) sync(fd int) error                   { return syscall.Fsync(fd) }
func (nativePublisherZoneFiles) renameNext() error {
	return syscall.Rename(publisherZoneNext, publisherZoneNames()[8])
}

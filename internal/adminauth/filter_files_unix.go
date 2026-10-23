// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import "syscall"

// Same one-shot root P architecture, distinct fixed store and capability. This
// source is unreachable from the refusing installed filter entrypoint.
type nativeFilterFiles struct{ nativeVerifierFiles }

var _ ownerFiles = nativeFilterFiles{}

func (nativeFilterFiles) openLock() (int, error) {
	return syscall.Open(filterNames()[7], syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}
func (nativeFilterFiles) lock(fd int) error {
	return syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
}
func (nativeFilterFiles) createNext() (int, error) {
	fd, e := syscall.Open(filterNext, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if e != nil {
		return -1, e
	}
	if e = syscall.Fchmod(fd, 0o600); e != nil {
		return fd, e
	}
	if e = syscall.Fchown(fd, 0, 0); e != nil {
		return fd, e
	}
	return fd, nil
}
func (nativeFilterFiles) write(fd int, b []byte) (int, error) { return syscall.Write(fd, b) }
func (nativeFilterFiles) sync(fd int) error                   { return syscall.Fsync(fd) }
func (nativeFilterFiles) renameNext() error                   { return syscall.Rename(filterNext, filterNames()[8]) }

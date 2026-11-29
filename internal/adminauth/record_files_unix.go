// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import "syscall"

// Fixed source implementation (native activation unqualified): fixed full names under the independently
// protected ancestry contract, not descriptor-relative or privileged helpers.
type nativeOwnerFiles struct{ nativeVerifierFiles }

var _ ownerFiles = nativeOwnerFiles{} // Compile the fixed production source binding.

func productionOwnerFiles() ownerFiles { return nativeOwnerFiles{} }

func (nativeOwnerFiles) openLock() (int, error) {
	return syscall.Open(ownerNames()[7], syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}
func (nativeOwnerFiles) lock(fd int) error { return syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) }
func (nativeOwnerFiles) createNext() (int, error) {
	return syscall.Open(ownerNext, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
}
func (nativeOwnerFiles) write(fd int, data []byte) (int, error) { return syscall.Write(fd, data) }
func (nativeOwnerFiles) sync(fd int) error                      { return syscall.Fsync(fd) }
func (nativeOwnerFiles) renameNext() error                      { return syscall.Rename(ownerNext, ownerNames()[8]) }

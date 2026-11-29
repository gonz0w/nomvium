// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import "syscall"

// Dormant native binding, never invoked by portable fixtures. No production
// profile or complete external-owner terminal issuer exists.
type nativePublisherInstallFiles struct{ nativeVerifierFiles }

var _ publisherInstallFiles = nativePublisherInstallFiles{}

func (nativePublisherInstallFiles) installLock(fd int, exclusive bool) error {
	if !exclusive {
		return ErrNativeQualification // P inherits SH; it never reacquires it here.
	}
	return syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
}
func (nativePublisherInstallFiles) installCloexec(fd int) error {
	flags, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if err != 0 || flags&syscall.FD_CLOEXEC != 0 {
		return ErrNativeQualification // Entry must have intentionally inherited it.
	}
	_, _, err = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, flags|syscall.FD_CLOEXEC)
	actual, _, check := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if err != 0 || check != 0 || actual != flags|syscall.FD_CLOEXEC {
		return ErrUnavailable
	}
	return nil
}

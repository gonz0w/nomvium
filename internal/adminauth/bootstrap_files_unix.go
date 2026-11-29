// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"os"
	"syscall"
)

type nativeVerifierFiles struct{}

func productionVerifierFiles() verifierFiles { return nativeVerifierFiles{} }

func (nativeVerifierFiles) effectiveUID() int64 { return int64(os.Geteuid()) }

func (nativeVerifierFiles) lstat(name string) (verifierFacts, error) {
	var stat syscall.Stat_t
	err := syscall.Lstat(name, &stat)
	return nativeVerifierFacts(stat), err
}

func (nativeVerifierFiles) open(name string, directory bool) (int, error) {
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	return syscall.Open(name, flags, 0)
}

func (nativeVerifierFiles) fstat(fd int) (verifierFacts, error) {
	var stat syscall.Stat_t
	err := syscall.Fstat(fd, &stat)
	return nativeVerifierFacts(stat), err
}

func (nativeVerifierFiles) pread(fd int, data []byte, offset int64) (int, error) {
	return syscall.Pread(fd, data, offset)
}

func (nativeVerifierFiles) close(fd int) error { return syscall.Close(fd) }

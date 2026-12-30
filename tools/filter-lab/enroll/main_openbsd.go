// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab

// Separate nonroot enrollment-core experiment. Never a package service.
package main

import (
	"os"
	"syscall"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

func main() {
	const role = 27001
	if len(os.Args) != 1 || os.Args[0] != "/usr/local/libexec/nomvium-lab-enroll" ||
		os.Getuid() != role || os.Geteuid() != role || os.Getgid() != role || os.Getegid() != role {
		os.Exit(77)
	}
	groups, err := os.Getgroups()
	if err != nil {
		os.Exit(77)
	}
	for _, g := range groups {
		if g != role {
			os.Exit(77)
		}
	}
	// Reject any open descriptor beyond the three standard streams.
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) != nil || lim.Cur > 65536 {
		os.Exit(78)
	}
	for fd := 3; fd < int(lim.Cur); fd++ {
		var st syscall.Stat_t
		if e := syscall.Fstat(fd, &st); e != syscall.EBADF {
			os.Exit(78)
		}
	}
	if _, err := adminauth.StartBootstrap(); err != nil {
		os.Exit(79)
	}
	if adminauth.EnrollReviewState() != nil {
		os.Exit(80)
	}
	const status = "NOMVIUM-COMMISSION/1 PREPARED\n"
	if n, err := os.Stdout.WriteString(status); err != nil || n != len(status) {
		os.Exit(77)
	}
}

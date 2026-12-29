// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && nomvium_crash_lab && (darwin || linux || openbsd)

package main

import (
	"os/exec"
	"regexp"
	"syscall"
)

var validRunDir = regexp.MustCompile(`^service[.][A-Za-z0-9]{10}$`).MatchString

func confirmedCrash(err error, pid int) bool {
	e, ok := err.(*exec.ExitError)
	if !ok || e.ProcessState == nil || pid <= 1 || e.Pid() != pid {
		return false
	}
	st, ok := e.Sys().(syscall.WaitStatus)
	return ok && st.Signaled() && st.Signal() == syscall.SIGKILL
}

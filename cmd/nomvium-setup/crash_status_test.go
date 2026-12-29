// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && nomvium_crash_lab && (darwin || linux || openbsd)

package main

import (
	"os/exec"
	"testing"
)

func TestCrashStatus(t *testing.T) {
	for _, tc := range []struct {
		program string
		want    bool
	}{{"exit 137", false}, {"exit 0", false}, {"kill -TERM $$", false}, {"kill -KILL $$", true}} {
		cmd := exec.Command("/bin/sh", "-c", tc.program)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		err := cmd.Wait()
		if confirmedCrash(err, cmd.Process.Pid) != tc.want || confirmedCrash(err, cmd.Process.Pid+1) {
			t.Fatal(tc.program)
		}
	}
	if !validRunDir("service.AaBb123456") || validRunDir("service../service.AaBb123456") || validRunDir("service.") {
		t.Fatal("run directory")
	}
}

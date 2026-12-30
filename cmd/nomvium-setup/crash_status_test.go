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

func TestCrashGeneration(t *testing.T) {
	for _, limit := range []string{"1", "2", "4", "3", ""} {
		for _, generation := range []string{"", "0", "1", "2", "3", "4", "5", "01", "../1"} {
			want := generation == "1" || (limit != "1" && generation == "2") ||
				(limit == "4" && (generation == "3" || generation == "4"))
			if validCrashGeneration(generation, limit) != (want && limit != "3" && limit != "") {
				t.Fatalf("generation %q limit %q", generation, limit)
			}
		}
	}
}

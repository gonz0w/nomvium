// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCommandTerminalAdapters(t *testing.T) {
	// The same entire suite runs through the bridge; synthetic raw backends assert
	// every target, selector, option and signal before calling the reference model.
	commandTerminalSuite(t, commandTerminalFixtureSource(t, "command-terminal-adapter-test.c"))
}
func TestCommandTerminalAdapterBindings(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "command-terminal-adapter-test.c")
	modes := []string{"zero", "one", "negative", "int-min", "self", "owner-zero", "owner-one", "group", "session", "group-zero", "group-negative", "selector", "option-zero", "option-aggregate", "option-negative", "option-alias", "signal-zero", "signal-wide", "signal-alias", "missing-observe", "missing-reap", "missing-signal", "missing-guard", "null-binding", "mutation"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			cmd := exec.Command(binary, "adapter-"+mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			h := runTraceHelper(cmd, filepath.Join(root, "stderr"), time.Second)
			wantExit := 1
			if mode == "mutation" {
				wantExit = 0
			}
			if h.Error != "" || h.Exit != wantExit || !h.Reaped || !h.GroupAbsent || len(h.Stderr) != 0 || !metadataProducerAbsent(h.PID) {
				t.Fatalf("actual host fixture status/cleanup: %+v", h)
			}
			if mode == "mutation" {
				if string(h.Stdout) != string(commandTestLine(commandTestFields())) {
					t.Fatal("caller binding mutation retargeted/changed copied operation")
				}
				r, e := parseCommandOwner(h.Stdout, 123, commandTestABI)
				if e != nil || checkCommandOwner(r, 123, 0, commandTestABI) != nil {
					t.Fatal("synthetic original-bound agreement failed")
				}
			} else if len(h.Stdout) != 0 {
				t.Fatalf("invalid binding attempted/exported an observation: %q", h.Stdout)
			}
		})
	}
}
func TestCommandTerminalAdaptersForeignSourceRejected(t *testing.T) {
	if runtime.GOOS == "openbsd" && runtime.GOARCH == "amd64" {
		t.Skip("foreign rejection requires a foreign host; native admission is separate")
	}
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal("C compiler required:", e)
	}
	source, e := filepath.Abs("../native/command-terminal-native.c")
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	object := filepath.Join(root, "native.o")
	cmd := exec.Command(cc, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-c", source, "-o", object)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	h := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if h.Error != "" || h.Exit == 0 || !h.Reaped || !h.GroupAbsent || !metadataProducerAbsent(h.PID) || !strings.Contains(string(h.Stderr), "requires authenticated native OpenBSD amd64 inputs") {
		t.Fatalf("foreign compile admitted/cleanup unproven: %+v", h)
	}
	if _, e := os.Stat(object); !os.IsNotExist(e) {
		t.Fatal("foreign compilation produced native object")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func commandTerminalFixture(t *testing.T) string {
	return commandTerminalFixtureSource(t, "command-terminal-test.c")
}

func commandTerminalFixtureSource(t *testing.T, name string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal("C compiler required:", err)
	}
	root := t.TempDir()
	source, err := filepath.Abs(filepath.Join("../native", name))
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(root, "command-terminal")
	cmd := exec.Command(cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-Wall", "-Wextra", "-Werror", source, "-o", binary)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	h := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if h.Error != "" || h.Exit != 0 || !h.Reaped || !h.GroupAbsent || len(h.Stdout) != 0 || len(h.Stderr) != 0 || !metadataProducerAbsent(h.PID) {
		t.Fatalf("owned host compiler: %+v", h)
	}
	return binary
}

// These inner observations and all constants are synthetic. The existing host
// harness owns only the real compiler and fixture process, not a native helper.
func TestCommandTerminalEngine(t *testing.T) {
	commandTerminalSuite(t, commandTerminalFixture(t))
}

func commandTerminalSuite(t *testing.T, binary string) {
	t.Helper()
	modes := []string{"normal", "uid-max", "pid-max", "observe-echild", "observe-eintr", "observe-invalid", "pending", "foreign", "uid-drift", "signo-drift", "pid-only", "signo-only", "stopped", "continued", "negative-code", "invalid-signal", "exit17", "exit256", "exit-min", "exit-max", "signal", "core", "raw-disagree", "kill-eperm", "kill-esrch", "reap-echild", "reap-eintr", "reap-pending", "reap-foreign", "reap-not-terminal", "reap-invalid-terminal", "pid-present", "pid-eperm", "group-present", "group-eperm", "reuse-failure"}
	for i := 0; i < 10; i++ {
		modes = append(modes, fmt.Sprintf("guard-%d", i))
	}
	modes = append(modes, "null-result", "null-facts", "null-ops", "missing-guard", "missing-observe", "missing-kill", "missing-reap", "missing-pid", "missing-group", "zero-pid", "negative-pid", "aliased-codes", "zero-code", "zero-signo", "wide-signo", "zero-esrch", "nonzero-raw")
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			f := commandTestFields()
			pid := 123
			uid := uint32(0)
			engineOK := false
			syntax := true
			valueOK := false
			switch mode {
			case "normal":
				engineOK, valueOK = true, true
			case "uid-max":
				uid = math.MaxUint32
				f[7] = "4294967295"
				engineOK, valueOK = true, true
			case "pid-max":
				pid = math.MaxInt32
				f[2], f[5], f[12] = "2147483647", "2147483647", "2147483647"
				engineOK, valueOK = true, true
			case "observe-echild", "observe-eintr", "observe-invalid", "reuse-failure":
				commandTestAbsent(f, 5)
				f[3], f[4] = "-1", "10"
				if mode == "observe-eintr" {
					f[4] = "4"
				}
				if mode == "observe-invalid" {
					f[3], f[4] = "-2", "10"
					syntax = false
				}
			case "pending":
				commandTestAbsent(f, 7)
				f[5], f[6] = "0", "0"
			case "foreign":
				f[5] = "124"
				commandTestAbsent(f, 10)
			case "uid-drift":
				f[7] = "1"
				commandTestAbsent(f, 10)
			case "signo-drift":
				f[6] = "21"
				commandTestAbsent(f, 10)
			case "pid-only", "signo-only":
				commandTestAbsent(f, 7)
				syntax = false
				if mode == "pid-only" {
					f[6] = "0"
				} else {
					f[5] = "0"
				}
			case "stopped", "continued", "negative-code":
				commandTestAbsent(f, 10)
				f[8] = "5"
				if mode == "continued" {
					f[8] = "6"
				}
				if mode == "negative-code" {
					f[8] = "-1"
				}
			case "invalid-signal":
				f[8], f[9] = "2", "0"
				commandTestAbsent(f, 10)
			case "exit17":
				f[9], f[14] = "17", "4352"
			case "exit256":
				f[9] = "256"
			case "exit-min":
				f[9], f[14] = "-2147483648", "4294967295"
			case "exit-max":
				f[9], f[14] = "2147483647", "4294967295"
			case "signal":
				f[8], f[9], f[14] = "2", "9", "9"
			case "core":
				f[8], f[9], f[14] = "3", "11", "139"
			case "raw-disagree":
				f[14] = "4294967295"
			case "kill-eperm", "kill-esrch":
				f[10], f[11] = "-1", "1"
				if mode == "kill-esrch" {
					f[11] = "3"
				}
				commandTestAbsent(f, 12)
			case "reap-echild", "reap-eintr", "reap-pending", "reap-foreign", "reap-not-terminal", "reap-invalid-terminal":
				f[12], f[13], f[14] = "123", "0", "4294967295"
				commandTestAbsent(f, 15)
				if mode == "reap-echild" || mode == "reap-eintr" {
					f[12], f[13], f[14] = "-1", "10", "-"
					if mode == "reap-eintr" {
						f[13] = "4"
					}
				}
				if mode == "reap-pending" {
					f[12], f[14] = "0", "-"
				}
				if mode == "reap-foreign" {
					f[12] = "124"
				}
			case "pid-present", "pid-eperm":
				f[15], f[16] = "-1", "1"
				if mode == "pid-present" {
					f[15], f[16] = "0", "0"
				}
				commandTestAbsent(f, 17)
			case "group-present", "group-eperm":
				f[17], f[18] = "-1", "1"
				if mode == "group-present" {
					f[17], f[18] = "0", "0"
				}
			default:
				if strings.HasPrefix(mode, "guard-") {
					index := int(mode[len(mode)-1] - '0')
					cut := []int{0, 10, 10, 12, 12, 15, 15, 17, 17, 19}[index]
					if cut == 0 {
						f = nil
						syntax = false
					} else {
						commandTestAbsent(f, cut)
					}
					// A complete summary cannot attest to the last guard: the engine fails.
					valueOK = index == 9
				} else {
					f = nil
					syntax = false
				}
			}
			root := t.TempDir()
			cmd := exec.Command(binary, mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			h := runTraceHelper(cmd, filepath.Join(root, "stderr"), time.Second)
			expectedExit := 1
			if engineOK {
				expectedExit = 0
			}
			if h.Error != "" || h.Exit != expectedExit || !h.Reaped || !h.GroupAbsent || len(h.Stderr) != 0 || !metadataProducerAbsent(h.PID) || len(h.Stdout) > commandOwnerMaxBytes {
				t.Fatalf("actual host fixture exit/cleanup: %+v", h)
			}
			var want []byte
			if f != nil {
				want = commandTestLine(f)
			}
			if !bytes.Equal(h.Stdout, want) {
				t.Fatalf("lost/repaired/reordered original\nwant %q\ngot  %q", want, h.Stdout)
			}
			record, err := parseCommandOwner(h.Stdout, pid, commandTestABI)
			if (err == nil) != syntax {
				t.Fatalf("syntax: %q %+v %v", h.Stdout, record, err)
			}
			if syntax && ((checkCommandOwner(record, pid, uid, commandTestABI) == nil) != valueOK || record.Record != string(h.Stdout)) {
				t.Fatal("synthetic values disagree; summary is not native authority")
			}
			if mode == "guard-9" && (engineOK || h.Exit == 0 || !valueOK) {
				t.Fatal("late guard failure flattened into completed command")
			}
		})
	}
}

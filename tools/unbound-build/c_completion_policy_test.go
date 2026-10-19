// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Fixed synthetic prior inputs; native profile/source/clock facts stay unqualified.
func cCompletionModelCapsule(t *testing.T, job int) []byte {
	t.Helper()
	c := capsuleTestCommand(job)
	c.ExecEnd = 1001000000
	c.StageEnd = 10001000000
	if job == 11 || job == 4 || job == 12 {
		c.StageEnd = 40001000000
	}
	if job == 11 {
		c.ExecEnd = 30001000000
	}
	data, e := c.marshal()
	if e != nil {
		t.Fatal(e)
	}
	return data
}
func cCompletionModelRun(t *testing.T, binary, mode, route string, job int) []int64 {
	t.Helper()
	cmd := exec.Command(binary, mode, route)
	cmd.Stdin = bytes.NewReader(cCompletionModelCapsule(t, job))
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	owner := runTraceHelper(cmd, filepath.Join(t.TempDir(), "completion-model.log"), 3*time.Second)
	if owner.Error != "" || owner.Exit != 0 || !owner.Reaped || !owner.GroupAbsent || !metadataProducerAbsent(owner.PID) || len(owner.Stderr) != 0 {
		t.Fatalf("owned host C model failed: %+v", owner)
	}
	fields := strings.Split(strings.TrimSpace(string(owner.Stdout)), "\t")
	if len(fields) != 15 || fields[0] != "COMPLETION_MODEL" {
		t.Fatalf("bad test-only model output: %q", owner.Stdout)
	}
	values := make([]int64, 14)
	for i, s := range fields[1:] {
		n, e := strconv.ParseInt(s, 10, 64)
		if e != nil {
			t.Fatal(e)
		}
		values[i] = n
	}
	return values
}
func TestCOwnerCompletionPolicyFixedOutcomes(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "c-supervisor-completion-test.c")
	for _, job := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12} {
		for _, route := range []string{"ordinary", "diagnostic"} {
			t.Run(fmt.Sprintf("%d/%s", job, route), func(t *testing.T) {
				v := cCompletionModelRun(t, binary, "normal", route, job)
				failed := job != 1 && job != 4 && job != 8 && job != 12
				eligible := route == "ordinary" && !failed || route == "diagnostic" && job != 4 && job != 12
				writes := int64(0)
				stops := int64(0)
				if eligible {
					stops = 1
					if job < 10 || job == 12 {
						writes = 1
					}
				}
				if v[0] != 1 || v[1] != 1 || v[2] != 1 || v[3] != writes || v[4] != stops || v[7] != stops || (v[11] != 0) != failed {
					t.Fatal("wrong completion/diagnostic boundary", v)
				}
				if job == 3 && v[12] != 256 || job == 5 && v[12] != -1 || job == 6 && v[12] != -2147483648 || job == 7 && v[12] != 2147483647 {
					t.Fatal("failed full status rewritten", v)
				}
			})
		}
	}
}
func TestCOwnerCompletionPolicyFaultsAndNoRetry(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "c-supervisor-completion-test.c")
	for _, mode := range []string{"mutate-inputs", "publish-mutation", "late-mutation", "write-mutation", "publish-short", "publish-repair", "publish-empty", "publish-error", "publish-overflow", "publish-late", "publish-rollback", "guard-denied", "late-guard-denied", "clock-zero", "expired", "short-stage", "overflow-start", "missing-publisher", "write-short", "write-error", "write-late", "stop-error", "control-failed", "changed-capsule", "bad-hash", "wrong-image", "oversize-control", "bad-raw-prefix", "lost", "history-failed", "kill-failed", "bad-count", "invented-summary", "native-disagrees"} {
		t.Run(mode, func(t *testing.T) {
			v := cCompletionModelRun(t, binary, mode, "diagnostic", 3)
			stop := int64(0)
			if mode == "mutate-inputs" || mode == "stop-error" {
				stop = 1
			}
			if v[0] != 1 || v[1] != 1 || v[4] != stop || v[11] != 1 || v[12] != 256 {
				t.Fatal("failure/reentry accepted or original status changed", v)
			}
			if strings.Contains(mode, "mutation") && mode != "mutate-inputs" && v[5] != 1 {
				t.Fatal("publication buffer mutation not detected", v)
			}
			if mode == "publish-error" && (v[8] != 4 || v[9] != -1) {
				t.Fatal("original EINTR publication lost/retried", v)
			}
			if (mode == "publish-short" || mode == "publish-repair") && (v[9] != 1 || v[3] != 0) {
				t.Fatal("short publication repaired", v)
			}
			if mode == "publish-late" || mode == "publish-rollback" || mode == "clock-zero" || mode == "expired" || mode == "write-late" {
				if v[6] != 1 {
					t.Fatal("clock failure lost", v)
				}
			}
			if mode == "oversize-control" && v[13] != 4097 {
				t.Fatal("bounded original prefix lost", v)
			}
		})
	}
}

// Actual host C outer stop/Go kill/reap/absence; every inner operation, profile,
// clock and publication payload remains a model. The marker is TEST-ONLY, not a
// native wire format or complete control-report transport.
func TestCOwnerCompletionPolicyActualHostStop(t *testing.T) {
	for _, job := range []int{1, 3, 10, 11} {
		t.Run(strconv.Itoa(job), func(t *testing.T) {
			s := completionFixtureSpec(t, "unused")
			image := filepath.Join(s.Launch.Dir, "supervisor")
			s.Launch.Path = image
			s.Launch.Args = []string{image, "actual-stop", "diagnostic"}
			// Compile fixed model capsule bytes into this test-only image; actual native
			// FD11 controls, source/clock/ABI/profile and inner history remain unqualified.
			data := cCompletionModelCapsule(t, job)
			wrapper := filepath.Join(t.TempDir(), "fixture.c")
			original, e := filepath.Abs("../native/c-supervisor-completion-test.c")
			if e != nil {
				t.Fatal(e)
			}
			var literal strings.Builder
			for _, b := range data {
				fmt.Fprintf(&literal, "%d,", b)
			}
			program := fmt.Sprintf("#define NV_COMPLETION_TEST_CAPSULE {%s}\n#include %q\n", literal.String(), original)
			if e := os.WriteFile(wrapper, []byte(program), 0600); e != nil {
				t.Fatal(e)
			}
			cc, e := exec.LookPath("cc")
			if e != nil {
				t.Fatal(e)
			}
			args := append([]string{"-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-Wall", "-Wextra", "-Werror"}, portableCGuardianArgs(t)...)
			args = append(args, wrapper, "-o", image)
			cmd := exec.Command(cc, args...)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			compiled := runTraceHelper(cmd, filepath.Join(t.TempDir(), "compile.log"), 10*time.Second)
			if compiled.Error != "" || compiled.Exit != 0 || !compiled.Reaped || !compiled.GroupAbsent || len(compiled.Stdout) != 0 || len(compiled.Stderr) != 0 {
				t.Fatalf("owned host compiler exit=%d error=%q stderr=%s", compiled.Exit, compiled.Error, compiled.Stderr)
			}
			source, e := os.ReadFile(image)
			if e != nil {
				t.Fatal(e)
			}
			s.Expected = sha256.Sum256(source)
			var runner completionRunner
			out, e := runner.run(context.Background(), cOwnerKind(job), s, func(pid int, stdout, stderr []byte) error {
				prefix := []byte("PUBLICATION_MODEL\t1\n")
				if !bytes.HasPrefix(stdout, prefix) || len(stderr) != 0 {
					return fmt.Errorf("missing test publication")
				}
				summary := stdout[len(prefix):]
				if job >= 10 {
					if len(summary) != 0 {
						return fmt.Errorf("pending fabricated terminal summary")
					}
				} else if !bytes.HasPrefix(summary, []byte("NV_STOP_OWNER\t1\t123\t")) {
					return fmt.Errorf("missing original model summary")
				}
				return nil
			})
			if e != nil || !out.Outer.Stopped || !out.Outer.Reaped || !out.Outer.Absent || out.Outer.Resumed || !metadataProducerAbsent(out.Outer.PID) {
				t.Fatalf("actual C stop/model inner failed: %+v %v", out, e)
			}
		})
	}
}

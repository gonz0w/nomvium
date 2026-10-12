// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func waitABIFixture(t *testing.T) string {
	t.Helper()
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal("C compiler required:", e)
	}
	root := t.TempDir()
	source, e := filepath.Abs("../native/stop-wait-abi-test.c")
	if e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(root, "wait-abi")
	cmd := exec.Command(cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-Wall", "-Wextra", "-Werror", source, "-o", binary)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	h := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if h.Error != "" || h.Exit != 0 || !h.Reaped || !h.GroupAbsent || len(h.Stdout) != 0 || len(h.Stderr) != 0 || !metadataProducerAbsent(h.PID) {
		t.Fatalf("owned ABI fixture compile: %+v", h)
	}
	return binary
}
func TestWaitABIProducerSharedEngine(t *testing.T) {
	binary := waitABIFixture(t)
	for _, tc := range []struct {
		mode            string
		exit            int
		syntax, profile bool
	}{
		{"normal", 0, true, true}, {"distinct-layout", 0, true, true},
		{"changed-constant", 0, true, false}, {"unsigned-pid", 0, true, false}, {"overlap", 0, true, false}, {"overflow-offset", 0, true, false}, {"wide", 0, true, false}, {"zero", 0, true, false}, {"changed-raw", 0, true, false}, {"wrong-stop", 0, true, false},
		{"null-facts", 1, false, false}, {"null-writer", 1, false, false}, {"null-result", 1, false, false},
		{"write-eintr", 1, false, false}, {"write-short", 1, false, false}, {"write-zero", 1, false, false}, {"write-over", 1, false, false}, {"write-invalid", 1, false, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			root := t.TempDir()
			cmd := exec.Command(binary, tc.mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			h := runTraceHelper(cmd, filepath.Join(root, "stderr"), time.Second)
			if h.Error != "" || h.Exit != tc.exit || !h.Reaped || !h.GroupAbsent || len(h.Stderr) != 0 || h.PID < 1 || !metadataProducerAbsent(h.PID) {
				t.Fatalf("owned actual host status/absence: %+v", h)
			}
			r, e := parseWaitABI(h.Stdout)
			if (e == nil) != tc.syntax {
				t.Fatalf("syntax: %q %+v %v", h.Stdout, r, e)
			}
			if !tc.syntax {
				if tc.mode == "write-short" {
					if len(h.Stdout) == 0 || strings.HasSuffix(string(h.Stdout), "\n") {
						t.Fatal("original short prefix repaired/dropped")
					}
				} else if len(h.Stdout) != 0 {
					t.Fatal("failed input/write emitted facts")
				}
				return
			}
			f := waitABITestFacts()
			if tc.mode == "distinct-layout" {
				for i := 12; i < 27; i += 3 {
					f[i] += 16
				}
			}
			if (checkWaitABI(r, f) == nil) != tc.profile || r.Record != string(h.Stdout) {
				t.Fatal("profile/original mismatch")
			}
			if tc.profile && (r.Facts != f || string(h.Stdout) != string(waitABITestBatch(f))) {
				t.Fatal("C/Go exact field mapping/order mismatch")
			}
			if tc.mode == "wide" || tc.mode == "zero" {
				want := uint32(0)
				if tc.mode == "wide" {
					want = math.MaxUint32
				}
				for _, n := range r.Facts {
					if n != want {
						t.Fatal("diagnostic unsigned fact truncated")
					}
				}
			}
		})
	}
}

func TestWaitABIProducerForeignSourceRejected(t *testing.T) {
	if runtime.GOOS == "openbsd" && runtime.GOARCH == "amd64" {
		t.Skip("foreign-source rejection requires a foreign host; native admission is separate")
	}
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal(e)
	}
	source, e := filepath.Abs("../native/stop-wait-abi-native.c")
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
		t.Fatal("foreign compile produced native object")
	}
}

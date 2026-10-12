// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Compile the exact shared core only; no native source or fake target headers.
func metadataProducerFixture(t *testing.T) string {
	t.Helper()
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal("C compiler required:", e)
	}
	root := t.TempDir()
	source, e := filepath.Abs("../native/stop-metadata-test.c")
	if e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(root, "metadata-producer")
	cmd := exec.Command(cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-Wall", "-Wextra", "-Werror", source, "-o", binary)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	r := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if r.Error != "" || r.Exit != 0 || !r.Reaped || !r.GroupAbsent || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
		t.Fatalf("owned C metadata fixture compile: %+v", r)
	}
	return binary
}
func TestMetadataProducerSharedEngine(t *testing.T) {
	binary := metadataProducerFixture(t)
	for _, tc := range []struct {
		mode            string
		exit            int
		syntax, profile bool
	}{
		{"normal", 0, true, true}, {"distinct-ids", 0, true, false}, {"groups", 0, true, false}, {"max-groups", 0, true, false}, {"wide", 0, true, false}, {"post-trace", 0, true, true}, {"root-uid", 0, true, false},
		{"read-fail", 1, true, false}, {"bad-errno", 1, false, false}, {"bad-return", 1, false, false},
		{"zero-bytes", 1, false, false}, {"short-bytes", 1, false, false}, {"extra-bytes", 1, false, false}, {"wrong-pid", 1, false, false}, {"zero-pid", 1, false, false}, {"zero-parent", 1, false, false}, {"zero-group", 1, false, false}, {"zero-session", 1, false, false}, {"negative-count", 1, false, false}, {"over-count", 1, false, false},
		{"invalid-pid", 1, false, false}, {"invalid-capacity", 1, false, false}, {"over-capacity", 1, false, false}, {"invalid-size", 1, false, false}, {"oversize-layout", 1, false, false}, {"null-read", 1, false, false}, {"null-write", 1, false, false}, {"null-ops", 1, false, false}, {"null-result", 1, false, false},
		{"write-eintr", 1, false, false}, {"write-short", 1, false, false}, {"write-zero", 1, false, false}, {"write-over", 1, false, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			root := t.TempDir()
			cmd := exec.Command(binary, tc.mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			// Real host ownership/exits, explicitly synthetic metadata. These owners do
			// not qualify the different prospective native helper supervisor.
			h := runTraceHelper(cmd, filepath.Join(root, "stderr"), time.Second)
			if h.Error != "" || h.Exit != tc.exit || !h.Reaped || !h.GroupAbsent || len(h.Stderr) != 0 || h.PID < 1 {
				t.Fatalf("owned fixture status: %+v", h)
			}
			if !metadataProducerAbsent(h.PID) {
				t.Fatalf("host PID/group survived: %d", h.PID)
			}
			abi := metadataTestABI
			if tc.mode == "max-groups" {
				abi.GroupCapacity = stopMetadataMaxGroups
			}
			r, e := parseStopMetadata(h.Stdout, 123, abi)
			if (e == nil) != tc.syntax {
				t.Fatalf("syntax: %q %+v %v", h.Stdout, r, e)
			}
			if !tc.syntax {
				if tc.mode == "write-short" {
					if len(h.Stdout) == 0 || strings.HasSuffix(string(h.Stdout), "\n") {
						t.Fatal("short prefix repaired/dropped")
					}
				} else if len(h.Stdout) != 0 {
					t.Fatalf("invalid read/input/write emitted metadata: %q", h.Stdout)
				}
				return
			}
			p := metadataTestProfile()
			p.ABI = abi
			if tc.mode == "post-trace" {
				p.Trace = 1<<31 | 1
			}
			if (checkStopMetadata(r, p) == nil) != tc.profile {
				t.Fatalf("profile: %+v", r)
			}
			if r.Record != string(h.Stdout) {
				t.Fatal("C output changed")
			}
			switch tc.mode {
			case "read-fail":
				if r.Return != -1 || r.Errno != uint32(syscall.EIO) || r.Values != nil {
					t.Fatal("failed callback read fabricated metadata/errno")
				}
			case "normal", "post-trace":
				if r.Errno != 0 || r.Values.GroupCount != 0 || len(r.Values.Groups) != 0 || r.Values.Flags.Thread != 1<<31 {
					t.Fatal("ambient errno/count/flags changed")
				}
			case "groups":
				want := []uint32{0, math.MaxUint32, 74, 74}
				if len(r.Values.Groups) != len(want) {
					t.Fatal("group count lost")
				}
				for i, n := range want {
					if r.Values.Groups[i] != n {
						t.Fatal("group order/duplicates lost")
					}
				}
			case "max-groups":
				if len(r.Values.Groups) != 128 {
					t.Fatal("capacity lost")
				}
				for _, n := range r.Values.Groups {
					if n != math.MaxUint32 {
						t.Fatal("max group value lost")
					}
				}
			case "wide":
				v := r.Values
				if v.Identity.UIDs != [3]uint32{math.MaxUint32, math.MaxUint32, math.MaxUint32} || v.Identity.GIDs != v.Identity.UIDs || v.Flags != (stopMetadataFlags{math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint64, math.MaxUint8}) {
					t.Fatal("unsigned values truncated")
				}
			case "distinct-ids":
				i := r.Values.Identity
				if i.Parent != 121 || i.Group != 125 || i.Session != 126 || i.UIDs != [3]uint32{71, 72, 73} || i.GIDs != [3]uint32{81, 82, 83} {
					t.Fatal("observed identity fields substituted/reordered")
				}
			case "root-uid":
				if r.Values.Identity.UIDs[1] != 0 {
					t.Fatal("root diagnostic discarded")
				}
			}
		})
	}
}
func metadataProducerAbsent(pid int) bool {
	return syscall.Kill(pid, 0) == syscall.ESRCH && syscall.Kill(-pid, 0) == syscall.ESRCH
}

func TestMetadataProducerForeignSourceRejected(t *testing.T) {
	if runtime.GOOS == "openbsd" && runtime.GOARCH == "amd64" {
		t.Skip("foreign-target rejection requires a foreign host; native admission is separate")
	}
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal(e)
	}
	source, e := filepath.Abs("../native/stop-metadata-native.c")
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	object := filepath.Join(root, "native.o")
	cmd := exec.Command(cc, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-c", source, "-o", object)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	h := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if h.Error != "" || h.Exit == 0 || !h.Reaped || !h.GroupAbsent || !strings.Contains(string(h.Stderr), "requires authenticated native OpenBSD amd64 inputs") || !metadataProducerAbsent(h.PID) {
		t.Fatalf("foreign native-source compile admitted/cleanup unknown: %+v", h)
	}
	if _, e := os.Stat(object); !os.IsNotExist(e) {
		t.Fatal("foreign source produced native object")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Actual host C fstat/fcntl/pread/Exec and owned process cleanup. Expected
// provenance, capsule source closure, clocks and C digest callbacks are models.
// Never compile OpenBSD native source against foreign headers or execute it here.
func TestBootstrapControlsCHost(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "bootstrap-controls-test.c")
	modes := []string{"normal", "exec", "mutate-expected", "mutate-ops", "malformed", "oversized", "parent", "wrong-inherited-flags", "writable-capsule", "writable-image", "capsule-hardlink", "capsule-symlink", "changed-capsule", "restored-capsule", "append-capsule", "changed-image", "changed-source", "bad-digest", "guard-before", "guard-after-read", "binding-source", "binding-image", "binding-vector", "binding-vm", "binding-namespace", "binding-abi", "binding-job", "binding-deadline", "binding-stage"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			expected := capsuleTestCommand(1)
			expected.Parent = os.Getpid()
			expected.Image = sha256.Sum256([]byte("model image\n"))
			if expected.Source == sha256.Sum256([]byte("model source\n")) {
				t.Fatal("closure/file identity conflation")
			}
			input, err := expected.marshal()
			if err != nil {
				t.Fatal(err)
			}
			capsule := bytes.Clone(input)
			if strings.HasPrefix(mode, "binding-") {
				changed := expected
				switch mode {
				case "binding-source":
					changed.Source[0] ^= 1
				case "binding-image":
					changed.Image[0] ^= 1
				case "binding-vector":
					changed.Vector[0] ^= 1
				case "binding-vm":
					changed.VM[0] ^= 1
				case "binding-namespace":
					changed.Namespace[0] ^= 1
				case "binding-abi":
					changed.ABI[0] ^= 1
				case "binding-job":
					changed.Job = 2
				case "binding-deadline":
					changed.ExecEnd--
				case "binding-stage":
					changed.StageEnd++
				}
				capsule, err = changed.marshal()
				if err != nil {
					t.Fatal(err)
				}
			}

			if mode == "malformed" {
				capsule[0] = 'X'
			}
			if mode == "oversized" {
				capsule = bytes.Repeat([]byte{'x'}, bootstrapCapsuleMax+23)
			}
			names := []string{"command-input", "command-output", "command-error", "history", "fixture", "supervisor.c", "capsule", "image"}
			content := [][]byte{nil, nil, nil, nil, []byte("fixture\n"), []byte("model source\n"), capsule, []byte("model image\n")}
			// ExtraFiles[0] is deliberately closed FD3; root/inner/control map is FD4-12.
			dir, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			files := []*os.File{nil, dir}
			for i, name := range names {
				perm := os.FileMode(0600)
				if i == 4 || i == 7 {
					perm = 0700
				}
				path := filepath.Join(root, name)
				if err := os.WriteFile(path, content[i], perm); err != nil {
					t.Fatal(err)
				}
				access := os.O_RDONLY
				if i >= 1 && i <= 3 || mode == "writable-capsule" && i == 6 || mode == "writable-image" && i == 7 {
					access = os.O_RDWR
				}
				file, err := os.OpenFile(path, access, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				files = append(files, file)
			}
			if mode == "capsule-hardlink" {
				if err := os.Link(filepath.Join(root, "capsule"), filepath.Join(root, "extra")); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "capsule-symlink" {
				p := filepath.Join(root, "capsule")
				if err := os.Rename(p, p+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("capsule-old", p); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(binary, mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			cmd.Stdin = bytes.NewReader(input)
			cmd.ExtraFiles = files
			receipt := runTraceHelper(cmd, filepath.Join(t.TempDir(), "stderr"), 3*time.Second)
			want := 1
			if mode == "normal" || mode == "exec" || strings.HasPrefix(mode, "mutate-") {
				want = 0
			}
			if receipt.Error != "" || receipt.Exit != want || !receipt.Reaped || !receipt.GroupAbsent || !metadataProducerAbsent(receipt.PID) {
				t.Fatalf("owned C controls %s: %+v", mode, receipt)
			}
			if mode == "exec" {
				if string(receipt.Stdout) != "EXEC_CLOSED\t1\n" || len(receipt.Stderr) != 0 {
					t.Fatal("C control descriptor Exec closure", receipt)
				}
				return
			}
			fields := strings.Split(strings.TrimSuffix(string(receipt.Stderr), "\n"), "\t")
			if len(fields) != 13 || fields[0] != "CONTROL_TEST" || fields[1] != strconv.Itoa(want) || fields[2] != strconv.Itoa(want) {
				t.Fatal("original C control failure", string(receipt.Stderr))
			}
			haveOriginal := strings.HasPrefix(mode, "mutate-") || strings.HasPrefix(mode, "binding-") || mode == "normal" || mode == "malformed" || mode == "oversized" || mode == "parent" || mode == "changed-capsule" || mode == "restored-capsule" || mode == "append-capsule" || mode == "changed-image" || mode == "changed-source" || mode == "bad-digest" || mode == "guard-after-read"
			wanted := []byte(nil)
			if haveOriginal {
				wanted = capsule[:min(len(capsule), bootstrapCapsuleMax+1)]
			}
			if !bytes.Equal(receipt.Stdout, wanted) {
				t.Fatal("original capsule bytes changed/dropped", len(receipt.Stdout), len(wanted))
			}
			if (fields[5] == "1") != (mode == "oversized") {
				t.Fatal("oversized original not explicit", fields)
			}
			if mode == "guard-after-read" && (fields[11] != "-1" || fields[12] != strconv.Itoa(int(syscall.EACCES)) || fields[9] != strconv.Itoa(len(wanted))) {
				t.Fatal("read/guard originals confused", fields)
			}
			for _, file := range files[1:] {
				flags, err := bootstrapDescriptorFlags(file)
				if err != nil || flags != syscall.FD_CLOEXEC {
					t.Fatal("parent inheritance mutated", flags, err)
				}
				offset, err := file.Seek(0, 1)
				if err != nil || offset != 0 {
					t.Fatal("held offset moved", offset, err)
				}
			}
		})
	}
}

func TestBootstrapControlsCUIDContract(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "c-supervisor-owner-test.c")
	for _, mode := range []string{"reject-root-euid", "reject-nonroot-euid"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(binary, mode)
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			receipt := runTraceHelper(cmd, filepath.Join(t.TempDir(), "stderr"), time.Second)
			if receipt.Error != "" || receipt.Exit != 1 || !receipt.Reaped || !receipt.GroupAbsent || !metadataProducerAbsent(receipt.PID) || len(receipt.Stdout) != 0 || len(receipt.Stderr) != 0 {
				t.Fatal("invalid expected UID reached C operations/history", receipt)
			}
		})
	}
}

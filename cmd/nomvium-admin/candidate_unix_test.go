// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || linux || openbsd

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadCandidateOnlyAcceptsBoundedRegularFiles(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "candidate.json")
	link := filepath.Join(dir, "candidate-link")
	fifo := filepath.Join(dir, "not-a-file")
	data := []byte(strings.Repeat(" ", maxCandidateBytes))
	if err := os.WriteFile(regular, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{regular, link} {
		got, err := readCandidate(path)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("regular candidate rejected: %v", err)
		}
	}
	for _, path := range []string{fifo, dir, filepath.Join(dir, "missing")} {
		if got, err := readCandidate(path); err != errCandidateUnavailable || got != nil {
			t.Fatalf("non-regular candidate accepted: %v", err)
		}
	}
	for _, size := range []int{0, maxCandidateBytes + 1} {
		if err := os.WriteFile(regular, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readCandidate(regular); err != errCandidateUnavailable || got != nil {
			t.Fatalf("candidate size %d admitted: %v", size, err)
		}
	}
}

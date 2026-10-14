// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReviewKeysAreBoundedRegularFiles(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "public")
	if e := os.WriteFile(regular, []byte("public key fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	b, e := readReviewKey(regular)
	if e != nil || string(b) != "public key fixture" {
		t.Fatal(e)
	}
	for _, kind := range []string{"fifo", "symlink", "oversized", "empty"} {
		t.Run(kind, func(t *testing.T) {
			name := filepath.Join(root, kind)
			var e error
			switch kind {
			case "fifo":
				e = syscall.Mkfifo(name, 0600)
			case "symlink":
				e = os.Symlink(regular, name)
			case "oversized":
				e = os.WriteFile(name, bytes.Repeat([]byte("x"), 1025), 0600)
			case "empty":
				e = os.WriteFile(name, nil, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = readReviewKey(name); e == nil {
				t.Fatal("unbounded or nonregular review key accepted")
			}
		})
	}
}

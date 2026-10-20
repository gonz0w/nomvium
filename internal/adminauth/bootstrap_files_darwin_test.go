// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Only the connected Mac's temporary-file backend is exercised. This is not a
// real verifier path, complete protected chain, provisioning or OpenBSD result.
func TestDarwinVerifierBackendPublicTemporaryFiles(t *testing.T) {
	fixture := bootstrapLiterals(t)
	data := literalBytes(fixture.Configurations["valid"].Bytes)
	directory := t.TempDir()
	name := filepath.Join(directory, "public-pattern")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	files := nativeVerifierFiles{}
	fd, err := files.open(name, false)
	if err != nil {
		t.Fatal(err)
	}
	owned := true
	t.Cleanup(func() {
		if owned {
			owned = false
			if err := files.close(fd); err != nil {
				t.Error(err)
			}
		}
	})
	before, err := files.lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	held, err := files.fstat(fd)
	if err != nil || held != before || !validVerifierFacts(held, 4, uint32(os.Geteuid())) {
		t.Fatal("temporary file facts mismatch")
	}
	var first, second [4097]byte
	for _, buffer := range [][]byte{first[:], second[:]} {
		n, err := files.pread(fd, buffer, 0)
		if err != nil || n != len(data) || !bytes.Equal(buffer[:n], data) {
			t.Fatal("public temporary bytes mismatch")
		}
	}
	after, err := files.fstat(fd)
	if err != nil || after != before {
		t.Fatal("unexpected compared metadata change")
	}
	owned = false // Exactly one close attempt; an uncertain close is never retried.
	if err := files.close(fd); err != nil {
		t.Fatal(err)
	}
	for _, directoryLink := range []bool{false, true} {
		target := name
		link := filepath.Join(directory, "leaf-link")
		if directoryLink {
			target = directory
			link = filepath.Join(directory, "directory-link")
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		got, err := files.open(link, directoryLink)
		if err == nil {
			if closeErr := files.close(got); closeErr != nil {
				t.Error(closeErr)
			}
			t.Fatal("backend followed a final symlink")
		}
	}
}

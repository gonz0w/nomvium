// SPDX-License-Identifier: BSD-3-Clause
package filemeta

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOriginalMetadataExcludesAtimeAndIncludesRestoredMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("synthetic metadata input"), 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ChangeTime(initial); !ok {
		t.Fatal("missing actual host change time")
	}
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	read, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !Same(initial, read) {
		t.Fatal("ordinary read invalidated original metadata")
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if Same(initial, changed) {
		t.Fatal("restored permissions hid metadata change")
	}
	if Same(nil, initial) || Same(initial, nil) || Same(nil, nil) {
		t.Fatal("missing metadata accepted")
	}
	if _, ok := ChangeTime(nil); ok {
		t.Fatal("missing change time accepted")
	}
}

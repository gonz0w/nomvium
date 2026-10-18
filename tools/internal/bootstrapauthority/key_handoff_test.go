// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Public upstream verification keys, never generated fixture credentials.
// Exact bytes are checked against the independently frozen production pins.
var reviewPublicKeys = [2]string{
	"untrusted comment: openbsd 7.9 base public key\nRWTSdNN9A3yvWNn7mUjXwv9DOCOUnyfuV+mq1iGPIfD+NhN8EYnEQ1at\n",
	"untrusted comment: OpenBSD 7.9 syspatch public key\nRWTJmz/ur68S9e26/JVRr7T88lAPZIF3YgZ3w2lDnf/frAxTerC/DrZ6\n",
}

func keyHandoffFixture(t *testing.T) [2]Key {
	t.Helper()
	pins, e := PinnedInputs()
	if e != nil {
		t.Fatal(e)
	}
	keys := [2]Key{pins.Keys["base"], pins.Keys["syspatch"]}
	dir := t.TempDir()
	for n := range keys {
		if fmt.Sprintf("%x", sha256.Sum256([]byte(reviewPublicKeys[n]))) != keys[n].SHA256 {
			t.Fatal("public fixture differs from frozen upstream key")
		}
		keys[n].Path = filepath.Join(dir, fmt.Sprint(n)+".pub")
		if e := os.WriteFile(keys[n].Path, []byte(reviewPublicKeys[n]), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return keys
}

func TestReviewKeyPairPinsBoundsAndNoPartialResult(t *testing.T) {
	for _, kind := range []string{"good", "missing", "fifo", "symlink", "directory", "oversized", "empty", "wrong-key", "nil-guard", "expired"} {
		t.Run(kind, func(t *testing.T) {
			keys := keyHandoffFixture(t)
			must := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			name := keys[1].Path
			check := func() error { return nil }
			deadline := errors.New("original key-pair deadline")
			switch kind {
			case "missing", "fifo", "symlink", "directory":
				must(os.Remove(name))
				if kind == "fifo" {
					must(syscall.Mkfifo(name, 0600))
				} else if kind == "symlink" {
					must(os.Symlink(keys[0].Path, name))
				} else if kind == "directory" {
					must(os.Mkdir(name, 0700))
				}
			case "oversized":
				must(os.WriteFile(name, bytes.Repeat([]byte("x"), 1025), 0600))
			case "empty":
				must(os.WriteFile(name, nil, 0600))
			case "wrong-key":
				must(os.WriteFile(name, []byte(reviewPublicKeys[0]), 0600))
			case "nil-guard":
				check = nil
			case "expired":
				check = func() error { return deadline }
			}
			base, patch, e := ReadReviewKeys(keys[0].Path, keys[1].Path, check)
			if kind == "good" {
				if e != nil || string(base) != reviewPublicKeys[0] || string(patch) != reviewPublicKeys[1] {
					t.Fatal("pinned public pair failed", e)
				}
			} else if e == nil || base != nil || patch != nil {
				t.Fatal("failed pair returned partial key bytes", e)
			}
			if kind == "expired" && !errors.Is(e, deadline) {
				t.Fatal("original key deadline lost", e)
			}
		})
	}
}

func TestKeyPairClosesAgainstOriginalFirstKey(t *testing.T) {
	for _, kind := range []string{"inode", "mode", "bytes-restored-mtime", "missing"} {
		t.Run(kind, func(t *testing.T) {
			found := false
			// Bounded host injections exercise closure after the first read.
			// These expectations are not derived from native execution history.
			for injectAt := 1; injectAt <= 32 && !found; injectAt++ {
				keys := keyHandoffFixture(t)
				before, e := os.Stat(keys[0].Path)
				if e != nil {
					t.Fatal(e)
				}
				calls := 0
				base, patch, e := readKeyPair(keys, false, func() error {
					calls++
					if calls != injectAt {
						return nil
					}
					name := keys[0].Path
					switch kind {
					case "inode":
						if e := os.Rename(name, name+".old"); e != nil {
							return e
						}
						return os.WriteFile(name, []byte(reviewPublicKeys[0]), 0600)
					case "mode":
						return os.Chmod(name, 0400)
					case "missing":
						return os.Remove(name)
					default:
						data := []byte(reviewPublicKeys[0])
						data[0] ^= 1
						if e := os.WriteFile(name, data, 0600); e != nil {
							return e
						}
						return os.Chtimes(name, before.ModTime(), before.ModTime())
					}
				})
				if e != nil && strings.Contains(e.Error(), "key-pair final route drift") {
					found = true
					if base != nil || patch != nil {
						t.Fatal("late key drift returned partial authority")
					}
				}
			}
			if !found {
				t.Fatal("first key drift not retained at pair closure")
			}
		})
	}
}

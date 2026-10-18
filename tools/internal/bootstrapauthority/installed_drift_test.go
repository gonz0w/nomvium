// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestInstalledAuditRejectsLateRegularDrift(t *testing.T) {
	for _, mode := range []string{"bytes", "inode", "mode", "extra-link", "mtime-restored"} {
		t.Run(mode, func(t *testing.T) {
			directory := t.TempDir()
			root, e := os.OpenRoot(directory)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			index := Inventory{objects: map[string]Object{}}
			for _, name := range []string{"a", "z"} {
				if e := os.WriteFile(filepath.Join(directory, name), []byte("good"), 0600); e != nil {
					t.Fatal(e)
				}
				index.objects[name] = Object{Kind: tar.TypeReg, Mode: 0600, UID: os.Getuid(), GID: os.Getgid(), Bytes: 4, SHA256: sha256.Sum256([]byte("good"))}
			}
			before, e := root.Lstat("a")
			if e != nil {
				t.Fatal(e)
			}
			calls, changed := 0, false
			check := func() error {
				calls++
				// For two four-byte files, the sixth original guard is before z opens:
				// a's complete content/route comparison has already finished. Inject a
				// filesystem change, not an expected result learned from native history.
				if calls != 6 {
					return nil
				}
				changed = true
				name := filepath.Join(directory, "a")
				switch mode {
				case "inode":
					if e := os.Rename(name, filepath.Join(directory, "old")); e != nil {
						return e
					}
					return os.WriteFile(name, []byte("good"), 0600)
				case "mode":
					return os.Chmod(name, 0400)
				case "extra-link":
					return os.Link(name, filepath.Join(directory, "hidden"))
				default:
					if e := os.WriteFile(name, []byte("evil"), 0600); e != nil {
						return e
					}
					if mode == "mtime-restored" {
						return os.Chtimes(name, before.ModTime(), before.ModTime())
					}
				}
				return nil
			}
			e = index.CheckInstalled(root, check)
			if !changed || e == nil {
				t.Fatalf("late %s input change accepted (injected=%t)", mode, changed)
			}
		})
	}
}

func TestAuthorityMetadataDetectsRestoredMtime(t *testing.T) {
	directory := t.TempDir()
	name := filepath.Join(directory, "asset")
	if e := os.WriteFile(name, []byte("good"), 0600); e != nil {
		t.Fatal(e)
	}
	before, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(name, []byte("evil"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chtimes(name, before.ModTime(), before.ModTime()); e != nil {
		t.Fatal(e)
	}
	after, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	if !os.SameFile(before, after) || before.ModTime() != after.ModTime() || before.Size() != after.Size() {
		t.Fatal("invalid restored-mtime fixture")
	}
	if sameMetadata(before, after) {
		t.Fatal("changed content with restored mtime retains metadata admission")
	}
	// Ordinary reads may change atime; they must not be treated as content drift.
	if _, e := os.ReadFile(name); e != nil {
		t.Fatal(e)
	}
	read, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	if !sameMetadata(after, read) {
		t.Fatal("read access time incorrectly invalidated input")
	}
}

func TestFinalInstalledRoutesRetainAllOriginalKindsAndErrors(t *testing.T) {
	for _, mode := range []string{"clean", "directory", "symlink", "missing", "fifo", "cancelled", "drift-and-cancelled", "no-recapture"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			root, e := os.OpenRoot(base)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			if e = os.Mkdir(filepath.Join(base, "dir"), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(base, "regular"), []byte("good"), 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Symlink("regular", filepath.Join(base, "link")); e != nil {
				t.Fatal(e)
			}
			names := []string{"dir", "link", "regular"}
			observed := map[string]installedRouteObservation{}
			for _, name := range names {
				info, e := root.Lstat(name)
				if e != nil {
					t.Fatal(e)
				}
				link := ""
				if name == "link" {
					link = "regular"
				}
				observed[name] = installedRouteObservation{info: info, link: link}
			}
			original := observed["regular"].info
			switch mode {
			case "directory":
				e = os.Chmod(filepath.Join(base, "dir"), 0755)
			case "symlink":
				if e = os.Remove(filepath.Join(base, "link")); e == nil {
					e = os.Symlink("dir", filepath.Join(base, "link"))
				}
			case "missing":
				e = os.Remove(filepath.Join(base, "regular"))
			case "fifo":
				if e = os.Remove(filepath.Join(base, "regular")); e == nil {
					e = syscall.Mkfifo(filepath.Join(base, "regular"), 0600)
				}
			case "drift-and-cancelled", "no-recapture":
				e = os.Chmod(filepath.Join(base, "regular"), 0400)
			}
			if e != nil {
				t.Fatal(e)
			}
			expiry := errors.New("original audit expired")
			calls := 0
			check := func() error {
				calls++
				if mode == "cancelled" || mode == "drift-and-cancelled" {
					// Last route's post-read guard. The original error must survive drift.
					if calls == 6 {
						return expiry
					}
				}
				return nil
			}
			e = checkInstalledRoutes(root, names, observed, check)
			if mode == "clean" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("changed original routes accepted")
			}
			if strings.Contains(mode, "cancelled") && !errors.Is(e, expiry) {
				t.Fatal("original deadline error lost", e)
			}
			if mode == "drift-and-cancelled" && !strings.Contains(e.Error(), "route drift") {
				t.Fatal("drift original lost", e)
			}
			if observed["regular"].info != original {
				t.Fatal("final guard recaptured changed expectation")
			}
		})
	}
}

func TestFinalInstalledRouteObservationBounds(t *testing.T) {
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	check := func() error { return nil }
	for _, names := range [][]string{nil, {"missing"}, make([]string, 20001)} {
		if checkInstalledRoutes(root, names, map[string]installedRouteObservation{}, check) == nil {
			t.Fatal("missing/oversized observations accepted")
		}
	}
	if checkInstalledRoutes(root, []string{"missing"}, map[string]installedRouteObservation{"missing": {}}, check) == nil {
		t.Fatal("nil original accepted")
	}
	if (Inventory{objects: make(map[string]Object)}).CheckInstalled(root, check) == nil {
		t.Fatal("empty inventory accepted")
	}
}

func TestGeneratedObservationFinalRoutesRemainUnqualifiedAndStable(t *testing.T) {
	for _, target := range []string{"usr/lib/libc.so.103.0", "usr/lib/libcrypto.so.57.2", "usr/libexec/ld.so"} {
		t.Run(target, func(t *testing.T) {
			i, root, base := constructionFixture(t)
			// A later direct-input hash provides the deterministic point after each
			// generated candidate read. We first inject at every original guard in this
			// bounded small fixture and require a final-route rejection to be observed.
			found := false
			for point := 1; point <= 256 && !found; point++ {
				if e := os.Chmod(filepath.Join(base, target), 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(base, target), []byte("signed"), 0444); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(filepath.Join(base, target), 0444); e != nil {
					t.Fatal(e)
				}
				calls := 0
				changed := false
				result, e := i.ObserveConstructionInputs(root, func() error {
					calls++
					if calls == point {
						changed = true
						if e := os.Chmod(filepath.Join(base, target), 0644); e != nil {
							return e
						}
						return os.WriteFile(filepath.Join(base, target), []byte("forged"), 0644)
					}
					return nil
				})
				if e != nil && strings.Contains(e.Error(), target+": installed route drift after comparison") {
					found = true
					if !changed || result.DirectInputsCompared || result.WriterApproved || result.NativeAdmission || len(result.Generated) != 3 {
						t.Fatal("late generated drift invented authority or lost original observations", result, e)
					}
				}
			}
			if !found {
				t.Fatal("no late generated-output mutation was rejected at final comparison")
			}
		})
	}
}

func TestAuthenticatedBundleRouteRejectsRestoredAssetMtime(t *testing.T) {
	b, _ := mediaFixture(t)
	check := func() error { return nil }
	if e := b.CheckRoutes(check); e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(b.path, "base79.tgz")
	before, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	data[0] ^= 1
	if e = os.WriteFile(name, data, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chtimes(name, before.ModTime(), before.ModTime()); e != nil {
		t.Fatal(e)
	}
	if e = b.CheckRoutes(check); e == nil {
		t.Fatal("held authenticated asset drift hidden by restored mtime")
	}
}

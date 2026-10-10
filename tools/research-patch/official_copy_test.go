// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// Independent host reconstruction of checksum-pinned public source and official
// patch supplies these reviewed identities. Native signify authentication and
// full preparation inventory remain separate mandatory admission gates.
func officialHash(text string) [32]byte {
	b, e := hex.DecodeString(text)
	if e != nil || len(b) != 32 {
		panic("invalid compiled fixture hash")
	}
	return [32]byte(b)
}

var officialBefore = TreeIdentity{Files: 413, Bytes: 9589459, SHA256: officialHash("5c578ca91b18994d2793b2acb5c310d01ff28cdd5b3a7b36c0b0500d7f7b0d47"), ModeSHA256: officialHash("86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7")}
var officialAfter = TreeIdentity{Files: 413, Bytes: 9589843, SHA256: officialHash("b1c97169c21aaff11ca3f1dc8369b25c560c3071438ad2ea90da135b719e7d79"), ModeSHA256: officialHash("86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7")}

const officialComment = "/* Nomvium owned-copy integration fixture; no runtime probe. */\n"

func officialMaterial() ([]byte, Plan) {
	var text strings.Builder
	plan := Plan{PatchSHA256: officialHash("5914d89afd24d137ea2531f2b98d567332b70560de1efbb07d5524724b8ee660"), Files: map[string]Identity{
		"services/outside_network.c": {Before: officialHash("2beea5f6b6d951d27db4a3e39e77e37923677ee89be3ffd0f3e62fa5cb3e86b2"), After: officialHash("4f737c55521ebc873733d08f2025408c3061a00addc0c5177df74334a124accc")},
		"services/outside_network.h": {Before: officialHash("998398413aac7ba7c73d004b911243ce431da479d7f069e5810f327ee9ace0a0"), After: officialHash("261571d51318eb67d4ff343b192f602a8b5a27726253185c310c6011b5d3d5f1")},
		"util/netevent.c":            {Before: officialHash("5740792d1f019b678584641228e8c2b37e6ba4b7611d4ba6aa0436941ec3f486"), After: officialHash("7a7f6792d20993f205e0037073b6eb0ef43ab6b0888a82631276380d77fdfd9c")},
		"util/netevent.h":            {Before: officialHash("bfa8d9f19c6959bb2dcebbf2be6dfa0d16b5c023131d1ee0a2df07ac9c277875"), After: officialHash("8889558825d776d2bfd86e498ec7efd6ce8ae4695de33d5b7ae6e638e760bfab")},
		"daemon/worker.c":            {Before: officialHash("dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30"), After: officialHash("eedcd1e2eec14dc6670ad1a3a5da978440927773bfd2c29fa7b9ed8daca13b95")},
		"daemon/unbound.c":           {Before: officialHash("25024f8fdd8d01dc2337542cb233621fca14fc429df99069f9be44abc71ef65e"), After: officialHash("70972fa35a83ecb88ccf8a63047b7a522b1e46aa203bbe76457d0f69eb79102c")},
	}}
	for _, n := range Targets() {
		fmt.Fprintf(&text, "--- a/%s\n+++ b/%s\n@@ -0,0 +1 @@\n+%s", n, n, officialComment)
	}
	return []byte(text.String()), plan
}

// WalkDir and independently sorted public bytes/modes are deliberately separate
// from Prepare's descriptor/namespace enumeration. This oracle reads only the
// exclusively owned admitted tree; no arbitrary supplied root is permitted.
func officialSnapshot(t *testing.T, directory string) TreeIdentity {
	t.Helper()
	files := map[string][]byte{}
	modes := map[string]string{}
	entries := 0
	err := filepath.WalkDir(directory, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		entries++
		if entries > MaxTreeEntries {
			return errors.New("oracle member bound")
		}
		if p == directory {
			return nil
		}
		n, e := filepath.Rel(directory, p)
		if e != nil {
			return e
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		kind := "d"
		if !d.IsDir() {
			kind = "f"
			if !st.Mode().IsRegular() || st.Size() > MaxTreeFileBytes {
				return errors.New("oracle type/size")
			}
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			files[n] = b
		}
		modes[n] = fmt.Sprintf("%s\t%s\t%04o\n", n, kind, st.Mode().Perm())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(modes))
	for n := range modes {
		names = append(names, n)
	}
	sort.Strings(names)
	var content, mode strings.Builder
	id := TreeIdentity{Files: len(files)}
	for _, n := range names {
		mode.WriteString(modes[n])
		if b, ok := files[n]; ok {
			id.Bytes += int64(len(b))
			if id.Bytes > MaxTreeBytes {
				t.Fatal("oracle byte bound")
			}
			fmt.Fprintf(&content, "%s\t%x\n", n, sha256.Sum256(b))
		}
	}
	id.SHA256 = sha256.Sum256([]byte(content.String()))
	id.ModeSHA256 = sha256.Sum256([]byte(mode.String()))
	return id
}

func TestOfficialCommentPlan(t *testing.T) {
	patch, plan := officialMaterial()
	if sha256.Sum256(patch) != plan.PatchSHA256 || len(plan.Files) != 6 || officialBefore.Files != officialAfter.Files || officialBefore.ModeSHA256 != officialAfter.ModeSHA256 || officialAfter.Bytes != officialBefore.Bytes+int64(6*len(officialComment)) {
		t.Fatal("compiled comment-only fixture plan")
	}
}

func TestOfficialSourceCopy(t *testing.T) {
	lab := os.Getenv("NOMVIUM_OFFICIAL_COPY_LAB")
	if lab == "" {
		t.Skip("native authenticated source/build admission not selected")
	}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || !regexp.MustCompile(`^/var/dns-lab-source\.[a-zA-Z0-9]{8}$`).MatchString(lab) {
		t.Fatal("invalid native admitted root")
	}
	var limit syscall.Rlimit
	if e := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); e != nil || limit.Cur != 32<<20 {
		t.Fatal("native per-file fixture bound", limit, e)
	}
	fmt.Printf("OFFICIALPROCESS\t%d\t%d\t%d\t%d\t%s\t%d\n", os.Getpid(), os.Getppid(), os.Geteuid(), os.Getegid(), lab, limit.Cur)
	r, e := os.OpenRoot(lab)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	source := "patched/usr.sbin/unbound"
	original := filepath.Join(lab, source)
	for _, ancestor := range []string{"patched", "patched/usr.sbin"} {
		st, err := r.Lstat(ancestor)
		if err != nil {
			t.Fatal(err)
		}
		if err := owned(st, true, 0755); err != nil {
			t.Fatal("source ancestor admission", ancestor, err)
		}
	}
	if officialSnapshot(t, original) != officialBefore {
		t.Fatal("official source oracle mismatch")
	}
	patch, plan := officialMaterial()
	t.Run("accepted", func(t *testing.T) {
		result, e := Prepare(r, source, "copy-candidate", patch, plan, officialBefore)
		if e != nil || !result.Complete || !result.OriginalUnchanged || result.Tree != officialAfter || officialSnapshot(t, filepath.Join(lab, "copy-candidate")) != officialAfter {
			t.Fatalf("complete independent candidate: %+v %v", result, e)
		}
		a, e := os.Stat(filepath.Join(original, Targets()[0]))
		if e != nil {
			t.Fatal(e)
		}
		b, e := os.Stat(filepath.Join(lab, "copy-candidate", Targets()[0]))
		if e != nil {
			t.Fatal(e)
		}
		if os.SameFile(a, b) {
			t.Fatal("shared candidate inode")
		}
		receipt, _ := json.Marshal(result)
		fmt.Printf("OFFICIALCOPY\taccepted\t%s\n", receipt)
	})
	// Rejection sources are independent clones. Never mutate the authenticated
	// original or unchanged-build control; their full postconditions run afterward.
	for _, name := range []string{"patch-tamper", "link", "mode", "drift", "entry-budget", "file-budget", "tree-budget", "before-create", "after-four-writes", "candidate-drift"} {
		t.Run(name, func(t *testing.T) {
			temp := t.TempDir()
			if e := os.Chmod(temp, 0700); e != nil {
				t.Fatal(e)
			}
			sourceCopy := filepath.Join(temp, "source")
			e := filepath.WalkDir(original, func(p string, d fs.DirEntry, e error) error {
				if e != nil {
					return e
				}
				n, e := filepath.Rel(original, p)
				if e != nil {
					return e
				}
				out := filepath.Join(sourceCopy, n)
				st, e := d.Info()
				if e != nil {
					return e
				}
				if d.IsDir() {
					if e = os.Mkdir(out, 0755); e != nil {
						return e
					}
					return os.Chmod(out, 0755)
				}
				b, e := os.ReadFile(p)
				if e != nil {
					return e
				}
				if e = os.WriteFile(out, b, st.Mode().Perm()); e != nil {
					return e
				}
				return os.Chmod(out, st.Mode().Perm())
			})
			if e != nil {
				t.Fatal(e)
			}
			if officialSnapshot(t, sourceCopy) != officialBefore {
				t.Fatal("rejection clone mismatch")
			}
			root, e := os.OpenRoot(temp)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			material := append([]byte(nil), patch...)
			expected := officialBefore
			var hook func(string, string) error
			switch name {
			case "patch-tamper":
				material[0] = '!'
			case "link":
				p := filepath.Join(sourceCopy, "util/ub_event.c")
				if e = os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(filepath.Join(original, "util/ub_event.c"), p); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e = os.Chmod(filepath.Join(sourceCopy, "util/ub_event.c"), 0600); e != nil {
					t.Fatal(e)
				}
			case "drift":
				if e = os.WriteFile(filepath.Join(sourceCopy, "util/ub_event.c"), []byte("drift\n"), 0644); e != nil {
					t.Fatal(e)
				}
			case "entry-budget":
				for i := 0; i < MaxTreeEntries; i++ {
					if e = os.Mkdir(filepath.Join(sourceCopy, fmt.Sprintf("extra-%04d", i)), 0755); e != nil {
						t.Fatal(e)
					}
					if e = os.Chmod(filepath.Join(sourceCopy, fmt.Sprintf("extra-%04d", i)), 0755); e != nil {
						t.Fatal(e)
					}
				}
			case "file-budget":
				if e = os.Truncate(filepath.Join(sourceCopy, "util/ub_event.c"), MaxTreeFileBytes+1); e != nil {
					t.Fatal(e)
				}
			case "tree-budget":
				for _, n := range []string{"extra-a", "extra-b"} {
					p := filepath.Join(sourceCopy, n)
					f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
					if e != nil {
						t.Fatal(e)
					}
					if e = f.Truncate(12 << 20); e != nil {
						t.Fatal(e)
					}
					if e = f.Chmod(0644); e != nil {
						t.Fatal(e)
					}
					if e = f.Close(); e != nil {
						t.Fatal(e)
					}
				}
			case "before-create":
				hook = func(stage, _ string) error {
					if stage == "validated" {
						return errors.New("declared interruption")
					}
					return nil
				}
			case "after-four-writes":
				count := 0
				hook = func(stage, _ string) error {
					if stage == "write" {
						count++
						if count == 5 {
							return errors.New("declared interruption")
						}
					}
					return nil
				}
			case "candidate-drift":
				hook = func(stage, _ string) error {
					if stage == "copied" {
						return os.WriteFile(filepath.Join(temp, "rejected", "util/ub_event.c"), []byte("drift\n"), 0644)
					}
					return nil
				}
			}
			result, e := prepare(root, "source", "rejected", material, plan, expected, hook)
			if e == nil || result.Complete || result.Tree != (TreeIdentity{}) {
				t.Fatalf("rejection: %+v %v", result, e)
			}
			if strings.HasSuffix(name, "-budget") && !strings.Contains(e.Error(), "bound") {
				t.Fatal("resource mutation missed intended bound", e)
			}
			if name == "after-four-writes" && (!result.Created || result.FilesWritten != 4) {
				t.Fatal("partial write receipt")
			}
			if name == "before-create" && result.Created {
				t.Fatal("pre-creation interruption created output")
			}
			if name == "candidate-drift" && !result.Created {
				t.Fatal("post-copy drift missed")
			}
			created := name == "after-four-writes" || name == "candidate-drift"
			postchecked := name == "patch-tamper" || name == "before-create" || created
			if result.Created != created || result.OriginalUnchanged != postchecked {
				t.Fatal("dishonest rejected postcondition", result)
			}
			_, statErr := os.Lstat(filepath.Join(temp, "rejected"))
			if created && statErr != nil || !created && !os.IsNotExist(statErr) {
				t.Fatal("candidate creation disagrees with observation", statErr)
			}
			if name == "after-four-writes" {
				partial := officialSnapshot(t, filepath.Join(temp, "rejected"))
				if partial.Files != 4 || partial.Bytes != result.BytesWritten {
					t.Fatal("retained partial files disagree with receipt", partial, result)
				}
			}
			if name == "candidate-drift" && officialSnapshot(t, filepath.Join(temp, "rejected")) == officialAfter {
				t.Fatal("candidate drift did not change independent oracle")
			}
			if officialSnapshot(t, original) != officialBefore {
				t.Fatal("protected original changed")
			}
			receipt, _ := json.Marshal(result)
			fmt.Printf("OFFICIALCOPY\t%s\t%s\n", name, receipt)
		})
	}
	if officialSnapshot(t, original) != officialBefore {
		t.Fatal("final protected original changed")
	}
}

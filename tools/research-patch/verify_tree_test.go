// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import "testing"

func TestVerifyTreeSourceCandidateAndDrift(t *testing.T) {
	f := copyExample(t)
	if err := VerifyTree(f.root, "original", f.expected(false)); err != nil {
		t.Fatal(err)
	}
	patch, plan := f.material()
	result, err := Prepare(f.root, "original", "candidate", patch, plan, f.expected(false))
	if err != nil || !result.Complete {
		t.Fatal(result, err)
	}
	if err := VerifyTree(f.root, "candidate", f.expected(true)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTree(f.root, "candidate", f.expected(false)); err == nil {
		t.Fatal("original receipt admitted as candidate")
	}
	if err := f.root.WriteFile("candidate/unused/nested/README", []byte("untargeted drift\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTree(f.root, "candidate", f.expected(true)); err == nil {
		t.Fatal("untargeted drift accepted")
	}
	if err := VerifyTree(f.root, "original", f.expected(false)); err != nil {
		t.Fatal("candidate drift altered original", err)
	}
}

func TestVerifyTreeBoundaryAndModes(t *testing.T) {
	for _, kind := range []string{"receipt", "escape", "link", "mode", "boundary", "missing", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			f := copyExample(t)
			name, want := "original", f.expected(false)
			var err error
			switch kind {
			case "receipt":
				want.Bytes++
			case "escape":
				name = "../original"
			case "link":
				err = f.root.Symlink("original", "alias")
				name = "alias"
			case "mode":
				err = f.root.Chmod("original/configure", 0644)
			case "boundary":
				err = f.root.Chmod(".", 0755)
			case "missing":
				err = f.root.Remove("original/configure")
			case "hardlink":
				err = f.root.Link("original/configure", "original/shared")
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyTree(f.root, name, want); err == nil {
				t.Fatal("invalid tree admitted", kind)
			}
		})
	}
	if err := VerifyTree(nil, "original", TreeIdentity{}); err == nil {
		t.Fatal("nil root admitted")
	}
}

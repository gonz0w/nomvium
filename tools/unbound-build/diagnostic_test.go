// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestDiagnosticLayoutDoesNotReuseOriginalObjects(t *testing.T) {
	a, b := layout("/var/dns-lab-source.abcdefgh", false), layout("/var/dns-lab-source.abcdefgh", true)
	if a.source == b.source || a.objects == b.objects || a.temp == b.temp || b.prefix != "diagnostic-" {
		t.Fatal("layout aliases control")
	}
	cmd, hold, err := commandWithTemp(b.source, b.objects, "/var/dns-lab-source.abcdefgh", b.temp, "/usr/bin/make", "-f", "Makefile.bsd-wrapper", "all")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	defer cmd.Stdin.(*os.File).Close()
	if cmd.Dir != b.source || cmd.Env[len(cmd.Env)-1] != "TMPDIR="+b.temp {
		t.Fatal("actual command borrowed control temp/source")
	}
	if diagnosticOriginal.Files != 413 || diagnosticCandidate.Files != 413 || diagnosticOriginal.ModeSHA256 != diagnosticCandidate.ModeSHA256 || diagnosticCandidate.Bytes != diagnosticOriginal.Bytes+35362 {
		t.Fatal("compiled independent identity drift")
	}
}

func TestDiagnosticPreparePinnedSources(t *testing.T) {
	source := os.Getenv("NOMVIUM_DIAGNOSTIC_SOURCE")
	if source == "" {
		t.Skip("explicit read-only public source fixture not selected")
	}
	lab := t.TempDir()
	if err := os.Chmod(lab, 0700); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(lab, "patched/usr.sbin/unbound")
	if err := os.MkdirAll(destination, 0755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(lab, "patched"), filepath.Join(lab, "patched/usr.sbin"), destination} {
		if err := os.Chmod(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	err := filepath.WalkDir(source, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		name, e := filepath.Rel(source, p)
		if e != nil {
			return e
		}
		out := filepath.Join(destination, name)
		st, e := d.Info()
		if e != nil {
			return e
		}
		if d.IsDir() {
			if name != "." {
				if e = os.Mkdir(out, 0755); e != nil {
					return e
				}
			}
			return os.Chmod(out, 0755)
		}
		if !st.Mode().IsRegular() || st.Size() > 16<<20 {
			return fs.ErrInvalid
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
	if err != nil {
		t.Fatal(err)
	}
	check, err := prepareDiagnostic(lab)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"util/ub_event.c", "services/outside_network.c", "Makefile.bsd-wrapper"} {
		a, err := os.Stat(filepath.Join(destination, name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.Stat(filepath.Join(lab, "diagnostic", name))
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(a, b) {
			t.Fatal("candidate inode aliases original", name)
		}
	}
	if err := os.WriteFile(filepath.Join(lab, "diagnostic/util/ub_event.c"), []byte("untargeted drift\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("full-tree postcheck accepted untargeted drift")
	}
	if _, err := prepareDiagnostic(lab); err == nil {
		t.Fatal("existing candidate replaced")
	}
}

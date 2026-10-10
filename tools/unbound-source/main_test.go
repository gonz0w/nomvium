// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func archive(t testing.TB, headers ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	for _, h := range headers {
		if e := w.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
		if h.Typeflag == tar.TypeReg {
			if _, e := w.Write(bytes.Repeat([]byte("x"), int(h.Size))); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if e := g.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func regular(name string) *tar.Header {
	return &tar.Header{Name: name, Mode: 0644, Size: 1, Typeflag: tar.TypeReg}
}
func TestExtractionPreservesBytesModesAndNeverOverwrites(t *testing.T) {
	d := filepath.Join(t.TempDir(), "sources")
	data := archive(t, regular("usr.sbin/unbound/a"))
	if e := extract(bytes.NewReader(data), d); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "usr.sbin/unbound/a")
	b, e := os.ReadFile(p)
	if e != nil || string(b) != "x" {
		t.Fatal(e, string(b))
	}
	if e := extract(bytes.NewReader(data), d); e == nil {
		t.Fatal("overwrote existing tree")
	}
}
func TestUnsafeNamesAndSelectedTypesRejected(t *testing.T) {
	for _, name := range []string{"/outside", "../outside", "usr.sbin/unbound/../escape", "usr.sbin//unbound/a", "usr.sbin/unbound/a\n", "usr.sbin/unbound\\a"} {
		t.Run(name, func(t *testing.T) {
			d := filepath.Join(t.TempDir(), "sources")
			if e := extract(bytes.NewReader(archive(t, regular(name))), d); e == nil {
				t.Fatal("unsafe name accepted")
			}
		})
	}
	for _, kind := range []byte{tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo} {
		h := regular("usr.sbin/unbound/a")
		h.Typeflag = kind
		h.Size = 0
		h.Linkname = "/outside"
		if e := extract(bytes.NewReader(archive(t, h)), filepath.Join(t.TempDir(), "tree")); e == nil {
			t.Fatal("special member accepted", kind)
		}
	}
}
func TestDuplicateParentConflictsModesAndOwnersRejected(t *testing.T) {
	a := regular("usr.sbin/unbound/a")
	cases := [][]*tar.Header{{a, a}, {regular("usr.sbin/unbound/a"), regular("usr.sbin/unbound/a/b")}}
	for _, mode := range []int64{0600, 0666, 04755, 0100640} {
		h := regular("usr.sbin/unbound/a")
		h.Mode = mode
		cases = append(cases, []*tar.Header{h})
	}
	h := regular("usr.sbin/unbound/a")
	h.Uid = 501
	cases = append(cases, []*tar.Header{h})
	h = regular("usr.sbin/unbound/a")
	h.Gid = 123
	cases = append(cases, []*tar.Header{h})
	for _, hs := range cases {
		if e := extract(bytes.NewReader(archive(t, hs...)), filepath.Join(t.TempDir(), "tree")); e == nil {
			t.Fatal("invalid archive accepted", hs)
		}
	}
}
func TestTruncatedAndOversizedArchivesRejected(t *testing.T) {
	data := archive(t, regular("usr.sbin/unbound/a"))
	for _, cut := range []int{0, 10, len(data) - 5} {
		if e := extract(bytes.NewReader(data[:cut]), filepath.Join(t.TempDir(), "tree")); e == nil {
			t.Fatal("truncation accepted", cut)
		}
	}
	h := regular("usr.sbin/unbound/a")
	h.Size = maxFile + 1
	if e := extract(bytes.NewReader(archive(t, h)), filepath.Join(t.TempDir(), "tree")); e == nil {
		t.Fatal("oversize accepted")
	}
}
func TestAssetAndTreeTamperingRejected(t *testing.T) {
	d := filepath.Join(t.TempDir(), "tree")
	if e := extract(bytes.NewReader(archive(t, regular("usr.sbin/unbound/a"))), d); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "usr.sbin/unbound/a")
	n, h, e := checksum(p)
	if e != nil {
		t.Fatal(e)
	}
	a := asset{n, h}
	if e := verifyAsset(p, a); e != nil {
		t.Fatal(e)
	}
	s, e := inventory(d)
	if e != nil {
		t.Fatal(e)
	}
	pins := pins{}
	pins.Preparation.ReleaseFiles = s.Files
	pins.Preparation.ReleaseBytes = s.Bytes
	pins.Preparation.ReleaseSHA = s.SHA256
	pins.Preparation.ModeSHA = s.ModeSHA256
	if e := checkSnapshot(s, pins, "release"); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(){func() { os.WriteFile(p, []byte("changed"), 0644) }, func() { os.Chmod(p, 0755) }, func() { os.Remove(p) }, func() { os.WriteFile(filepath.Join(d, "usr.sbin/unbound/extra"), []byte("x"), 0644) }} {
		change()
		s, e := inventory(d)
		if e == nil && checkSnapshot(s, pins, "release") == nil {
			t.Fatal("tree drift accepted")
		}
	}
	if e := verifyAsset(p, a); e == nil {
		t.Fatal("tampered asset accepted")
	}
}
func TestPatchTargetValidationAndSymlinkAncestor(t *testing.T) {
	d := filepath.Join(t.TempDir(), "tree")
	if e := extract(bytes.NewReader(archive(t, regular("usr.sbin/unbound/a"))), d); e != nil {
		t.Fatal(e)
	}
	valid := "Index: usr.sbin/unbound/a\n--- usr.sbin/unbound/a\tdate\n+++ usr.sbin/unbound/a\tdate\n@@ -1 +1 @@\n-x\n+y\n"
	if e := validatePatch([]byte(valid), d, 1); e != nil {
		t.Fatal(e)
	}
	for _, data := range []string{valid + valid, strings.ReplaceAll(valid, "unbound/a", "unbound/missing"), strings.Replace(valid, "+++ usr.sbin/unbound/a", "+++ usr.sbin/unbound/b", 1), strings.ReplaceAll(valid, "usr.sbin/unbound/a", "../../escape"), "Index: /outside\n", strings.Replace(valid, "+++", "garbage", 1)} {
		if e := validatePatch([]byte(data), d, 1); e == nil {
			t.Fatal("bad patch accepted", data)
		}
	}
	os.Rename(filepath.Join(d, "usr.sbin/unbound"), filepath.Join(d, "usr.sbin/real"))
	os.Symlink("real", filepath.Join(d, "usr.sbin/unbound"))
	if e := validatePatch([]byte(valid), d, 1); e == nil {
		t.Fatal("symlink ancestor accepted")
	}
}
func TestInventoryRejectsLinksAndForeignDirectories(t *testing.T) {
	for _, kind := range []string{"link", "directory"} {
		d := filepath.Join(t.TempDir(), "tree")
		os.Mkdir(d, 0700)
		if kind == "link" {
			os.Symlink("/tmp", filepath.Join(d, "link"))
		} else {
			os.Mkdir(filepath.Join(d, "foreign"), 0755)
		}
		if _, e := inventory(d); e == nil {
			t.Fatal("foreign member accepted", kind)
		}
	}
}
func FuzzArchive(f *testing.F) {
	f.Add(archive(f, regular("usr.sbin/unbound/a")))
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		_ = extractWithin(bytes.NewReader(b), filepath.Join(t.TempDir(), "sources"), budgets{65536, 131072, 262144, 256})
	})
}
func FuzzPatch(f *testing.F) {
	f.Add([]byte("Index: usr.sbin/unbound/a\n--- usr.sbin/unbound/a\tdate\n+++ usr.sbin/unbound/a\tdate\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "usr.sbin/unbound"), 0755)
		os.WriteFile(filepath.Join(d, "usr.sbin/unbound/a"), []byte("x"), 0644)
		_ = validatePatch(b, d, 1)
	})
}
func TestArchiveBudgetsAndTrailingData(t *testing.T) {
	data := archive(t, regular("usr.sbin/unbound/a"), regular("usr.sbin/unbound/b"))
	for _, b := range []budgets{{0, 100, 10000, 100}, {100, 1, 10000, 100}, {100, 100, 100, 100}, {100, 100, 10000, 1}} {
		if e := extractWithin(bytes.NewReader(data), filepath.Join(t.TempDir(), "tree"), b); e == nil {
			t.Fatal("budget accepted", b)
		}
	}
	var raw bytes.Buffer
	g := gzip.NewWriter(&raw)
	g.Write(append(make([]byte, 1024), []byte("hidden")...))
	g.Close()
	if e := extract(bytes.NewReader(raw.Bytes()), filepath.Join(t.TempDir(), "tree")); e == nil {
		t.Fatal("trailing data accepted")
	}
}
func TestModeDriftWithoutContentChange(t *testing.T) {
	d := filepath.Join(t.TempDir(), "tree")
	if e := extract(bytes.NewReader(archive(t, regular("usr.sbin/unbound/a"))), d); e != nil {
		t.Fatal(e)
	}
	s, e := inventory(d)
	if e != nil {
		t.Fatal(e)
	}
	p := pins{}
	p.Preparation.ReleaseFiles = s.Files
	p.Preparation.ReleaseBytes = s.Bytes
	p.Preparation.ReleaseSHA = s.SHA256
	p.Preparation.ModeSHA = s.ModeSHA256
	if e := os.Chmod(filepath.Join(d, "usr.sbin/unbound/a"), 0755); e != nil {
		t.Fatal(e)
	}
	s, e = inventory(d)
	if e != nil {
		t.Fatal(e)
	}
	if e := checkSnapshot(s, p, "release"); e == nil {
		t.Fatal("mode drift accepted")
	}
}
func TestReviewedPaxTimesAllowedButOverridesRejected(t *testing.T) {
	good := regular("usr.sbin/unbound/a")
	good.Format = tar.FormatPAX
	good.PAXRecords = map[string]string{"atime": "1778062717.625356885", "mtime": "1776363894.185356872"}
	if e := extract(bytes.NewReader(archive(t, good)), filepath.Join(t.TempDir(), "tree")); e != nil {
		t.Fatal(e)
	}
	for _, extra := range []map[string]string{{"SCHILY.xattr.user.foo": "bar"}, {"unknown.extension": "bar"}} {
		h := regular("usr.sbin/unbound/a")
		h.Format = tar.FormatPAX
		h.PAXRecords = extra
		if e := extract(bytes.NewReader(archive(t, h)), filepath.Join(t.TempDir(), "tree")); e == nil {
			t.Fatal("unreviewed metadata accepted", extra)
		}
	}
}
func TestBoundedFileReadsRejectSizeAndLinks(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "input")
	if e := os.WriteFile(p, []byte("public"), 0644); e != nil {
		t.Fatal(e)
	}
	if b, e := readSmallFile(p, 6); e != nil || string(b) != "public" {
		t.Fatal(e)
	}
	if _, e := readSmallFile(p, 5); e == nil {
		t.Fatal("oversize accepted")
	}
	link := filepath.Join(d, "link")
	if e := os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readSmallFile(link, 6); e == nil {
		t.Fatal("symlink accepted")
	}
}

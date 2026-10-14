// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func testArchive(t *testing.T, headers []*tar.Header, bodies [][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for n, h := range headers {
		if e := w.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
		if _, e := w.Write(bodies[n]); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func TestInstalledArchiveFactsAndMalformedInputs(t *testing.T) {
	headers := []*tar.Header{{Name: "./usr/bin/c++", Typeflag: tar.TypeReg, Mode: 0555, Uid: 0, Gid: 7, Size: 4}, {Name: "./usr/bin/cc", Typeflag: tar.TypeLink, Mode: 0555, Uid: 0, Gid: 7, Linkname: "./usr/bin/c++"}, {Name: "./usr/include/machine", Typeflag: tar.TypeSymlink, Mode: 0755, Uid: 0, Gid: 7, Linkname: "amd64"}, {Name: "./usr/include/llvm/CodeGen/GenVT.inc", Typeflag: tar.TypeReg, Mode: 0444, Uid: 21, Gid: 7, Size: 1}}
	bodies := [][]byte{[]byte("tool"), nil, nil, []byte("h")}
	seed := testArchive(t, headers, bodies)
	check := func() error { return nil }
	inventory, e := scanInstalled(bytes.NewReader(seed), "signed-test-archive", check)
	if e != nil {
		t.Fatal(e)
	}
	o, ok := inventory.Lookup("usr/bin/c++")
	if !ok || o.SHA256 != sha256.Sum256([]byte("tool")) || o.GID != 7 {
		t.Fatal("signed compiler facts changed")
	}
	o, ok = inventory.Lookup("usr/include/llvm/CodeGen/GenVT.inc")
	if !ok || o.UID != 21 {
		t.Fatal("signed header owner changed")
	}
	for _, kind := range []byte{tar.TypeFifo, tar.TypeChar, tar.TypeBlock} {
		h := &tar.Header{Name: "usr/bin/cc", Typeflag: kind, Mode: 0555}
		if _, e := scanInstalled(bytes.NewReader(testArchive(t, []*tar.Header{h}, [][]byte{nil})), "test", check); e == nil {
			t.Fatal("selected special file")
		}
	}
	for _, name := range []string{"/usr/bin/cc", "../usr/bin/cc", "usr//bin/cc", "usr/bin/../cc", "usr\\bin/cc", "usr/bin/cc\t"} {
		h := *headers[0]
		h.Name = name
		if _, e := scanInstalled(bytes.NewReader(testArchive(t, []*tar.Header{&h}, [][]byte{[]byte("tool")})), "test", check); e == nil {
			t.Fatal("unsafe archive path", name)
		}
	}
	for _, change := range []func(*tar.Header){func(h *tar.Header) { h.Uid = 21 }, func(h *tar.Header) { h.Mode = 0777 }, func(h *tar.Header) { h.Gid = 7; h.Typeflag = tar.TypeSymlink; h.Size = 0; h.Linkname = "../../etc" }} {
		h := *headers[0]
		change(&h)
		body := []byte("tool")
		if h.Size == 0 {
			body = nil
		}
		if _, e := scanInstalled(bytes.NewReader(testArchive(t, []*tar.Header{&h}, [][]byte{body})), "test", check); e == nil {
			t.Fatal("unadmitted compiler profile")
		}
	}
	dup := testArchive(t, []*tar.Header{headers[0], headers[0]}, [][]byte{[]byte("tool"), []byte("tool")})
	if _, e := scanInstalled(bytes.NewReader(dup), "test", check); e == nil {
		t.Fatal("duplicate")
	}
	for n := 1; n <= 8; n++ {
		if _, e := scanInstalled(bytes.NewReader(seed[:len(seed)-n]), "test", check); e == nil {
			t.Fatal("truncated gzip tail accepted")
		}
	}
	if _, e := scanInstalled(bytes.NewReader(seed), "test", func() error { return errors.New("original deadline") }); e == nil {
		t.Fatal("archive continued after deadline")
	}
}
func TestInstalledComparisonDetectsContentAndAliasDrift(t *testing.T) {
	rootPath := t.TempDir()
	name := filepath.Join(rootPath, "compiler")
	if e := os.WriteFile(name, []byte("tool"), 0500); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(rootPath, "cc")
	if e := os.Link(name, alias); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(rootPath)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	// These host-owned files model only the read-only byte/inode comparison.
	object := Object{Kind: tar.TypeReg, Mode: 0500, UID: os.Getuid(), GID: os.Getgid(), Bytes: 4, SHA256: sha256.Sum256([]byte("tool"))}
	index := Inventory{objects: map[string]Object{"compiler": object, "cc": {Kind: tar.TypeLink, Mode: 0500, UID: os.Getuid(), GID: os.Getgid(), Target: "compiler"}}}
	check := func() error { return nil }
	if e = index.CheckInstalled(root, check); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(name, 0600); e != nil {
		t.Fatal(e)
	}
	if e = index.CheckInstalled(root, check); e == nil {
		t.Fatal("mode drift")
	}
	if e = os.Chmod(name, 0500); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(alias, []byte("tool"), 0500); e != nil {
		t.Fatal(e)
	}
	if e = index.CheckInstalled(root, check); e == nil {
		t.Fatal("copied alias accepted")
	}
	if e = os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(name, alias); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(name, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(name, []byte("evil"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(name, 0500); e != nil {
		t.Fatal(e)
	}
	if e = index.CheckInstalled(root, check); e == nil {
		t.Fatal("same-size changed compiler")
	}
}
func FuzzInstalledArchive(f *testing.F) {
	f.Add([]byte("not gzip"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		calls := 0
		_, _ = scanInstalled(io.LimitReader(bytes.NewReader(data), 1<<20), "fuzz", func() error {
			calls++
			if calls > 128 {
				return errors.New("bounded parser work")
			}
			return nil
		})
	})
}

func TestInstalledHeaderNamespaceRejectsExtraAndSymlinkDirectories(t *testing.T) {
	name := t.TempDir()
	must := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(filepath.Join(name, "usr/include"), 0755))
	must(os.WriteFile(filepath.Join(name, "usr/include/known.h"), []byte("h"), 0444))
	root, e := os.OpenRoot(name)
	must(e)
	defer root.Close()
	index := Inventory{objects: map[string]Object{"usr/include": {Kind: tar.TypeDir}, "usr/include/known.h": {Kind: tar.TypeReg}}}
	check := func() error { return nil }
	if e = index.checkHeaderNamespace(root, check); e != nil {
		t.Fatal(e)
	}
	extra := filepath.Join(name, "usr/include/foreign.h")
	must(os.WriteFile(extra, []byte("foreign"), 0444))
	if e = index.checkHeaderNamespace(root, check); e == nil {
		t.Fatal("unknown header can enter compilation")
	}
	must(os.Remove(extra))
	must(os.Symlink(t.TempDir(), filepath.Join(name, "usr/include/extra")))
	if e = index.checkHeaderNamespace(root, check); e == nil {
		t.Fatal("foreign header directory")
	}
	if (&Bundle{}).CheckRoutes(check) == nil {
		t.Fatal("zero bundle adopted as authority")
	}
}

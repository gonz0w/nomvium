// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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
	var failure *InstalledComparisonFailure
	if !errors.As(e, &failure) || failure.Path != "compiler" || failure.ExpectedSHA256 == failure.ObservedSHA256 || !failure.HeldStable || !failure.RouteStable || failure.ExpectedBytes != 4 || failure.ObservedBytes != 4 {
		t.Fatal("stable content mismatch was conflated with changing routes", e, failure)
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
	if e = index.checkInputNamespace(root, check); e != nil {
		t.Fatal(e)
	}
	extra := filepath.Join(name, "usr/include/foreign.h")
	must(os.WriteFile(extra, []byte("foreign"), 0444))
	if e = index.checkInputNamespace(root, check); e == nil {
		t.Fatal("unknown header can enter compilation")
	}
	must(os.Remove(extra))
	must(os.Symlink(t.TempDir(), filepath.Join(name, "usr/include/extra")))
	if e = index.checkInputNamespace(root, check); e == nil {
		t.Fatal("foreign header directory")
	}
	if (&Bundle{}).CheckRoutes(check) == nil {
		t.Fatal("zero bundle adopted as authority")
	}
}

// Signed relink inputs are independently compared. A relink-generated output
// still differs from the signed release image and must not become accepted merely
// because its object archive or generation script authenticates.
func TestRelinkAndCompilerLinkInputsRemainClosed(t *testing.T) {
	names := []string{"usr/lib/crt0.o", "usr/lib/crtbegin.o", "usr/lib/crtend.o", "usr/lib/libcompiler_rt.a", "usr/share/relink/usr/lib/libc.so.103.0.a", "usr/share/relink/usr/lib/libcrypto.so.57.2.a", "usr/share/relink/usr/libexec/ld.so.a", "etc/rc", "usr/libexec/reorder_kernel", "usr/bin/ar"}
	var headers []*tar.Header
	var bodies [][]byte
	for _, name := range names {
		headers = append(headers, &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0444, Gid: 7, Size: 4})
		bodies = append(bodies, []byte("data"))
	}
	check := func() error { return nil }
	index, e := scanInstalled(bytes.NewReader(testArchive(t, headers, bodies)), "signed-test-archive", check)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range names {
		if _, ok := index.Lookup(name); !ok {
			t.Fatal("missing link/relink input", name)
		}
	}
	rootPath := t.TempDir()
	if e = os.MkdirAll(filepath.Join(rootPath, "usr/lib"), 0755); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(rootPath)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	namespace := Inventory{objects: map[string]Object{"usr/lib": {Kind: tar.TypeDir}}}
	for _, foreign := range []string{"libc.so.999.0", "libc.so", "libcompiler_rt.a", "crt0.o"} {
		name := filepath.Join(rootPath, "usr/lib", foreign)
		if e = os.WriteFile(name, []byte("foreign"), 0444); e != nil {
			t.Fatal(e)
		}
		if namespace.checkInputNamespace(root, check) == nil {
			t.Fatal("unregistered linker input accepted", foreign)
		}
		if e = os.Remove(name); e != nil {
			t.Fatal(e)
		}
	}
	output := filepath.Join(rootPath, "library")
	if e = os.WriteFile(output, []byte("relinked"), 0444); e != nil {
		t.Fatal(e)
	}
	installed := Inventory{objects: map[string]Object{"library": {Kind: tar.TypeReg, Mode: 0444, UID: os.Getuid(), GID: os.Getgid(), Bytes: 4, SHA256: sha256.Sum256([]byte("data"))}}}
	if e = installed.CheckInstalled(root, check); e == nil || !strings.Contains(e.Error(), "size=8 expected=4") {
		t.Fatal("generated library did not fail closed with exact size facts", e)
	}
}

func TestSignedRelinkDirectoryFactDoesNotRelaxOtherWriters(t *testing.T) {
	check := func() error { return nil }
	h := &tar.Header{Name: "usr/share/relink/usr", Typeflag: tar.TypeDir, Mode: 0770, Uid: 21, Gid: 0}
	index, e := scanInstalled(bytes.NewReader(testArchive(t, []*tar.Header{h}, [][]byte{nil})), "signed-test-archive", check)
	if e != nil {
		t.Fatal(e)
	}
	if o, ok := index.Lookup(h.Name); !ok || o.UID != 21 || o.GID != 0 || o.Mode != 0770 {
		t.Fatal("signed build directory fact changed", o)
	}
	for _, change := range []func(*tar.Header){func(h *tar.Header) { h.Uid = 22 }, func(h *tar.Header) { h.Mode = 0777 }, func(h *tar.Header) { h.Name = "usr/share/relink/usr/lib" }, func(h *tar.Header) { h.Typeflag = tar.TypeReg }} {
		changed := *h
		change(&changed)
		if _, e = scanInstalled(bytes.NewReader(testArchive(t, []*tar.Header{&changed}, [][]byte{nil})), "signed-test-archive", check); e == nil {
			t.Fatal("unreviewed writable route/owner admitted", changed)
		}
	}
}

func TestInstalledOpenRejectsReplacementFIFOAndSymlink(t *testing.T) {
	directory := t.TempDir()
	root, e := os.OpenRoot(directory)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	name := filepath.Join(directory, "input")
	for _, replace := range []string{"fifo", "symlink", "hardlink"} {
		if e = os.WriteFile(name, []byte("data"), 0600); e != nil {
			t.Fatal(e)
		}
		before, e := root.Lstat("input")
		if e != nil {
			t.Fatal(e)
		}
		if replace == "hardlink" {
			if e = os.Link(name, filepath.Join(directory, "alias")); e != nil {
				t.Fatal(e)
			}
		} else {
			if e = os.Remove(name); e != nil {
				t.Fatal(e)
			}
			if replace == "fifo" {
				e = syscall.Mkfifo(name, 0600)
			} else {
				e = os.Symlink("other", name)
			}
			if e != nil {
				t.Fatal(e)
			}
		}
		f, e := openInstalledRoute(root, "input", before)
		if e == nil {
			f.Close()
			t.Fatal("route replacement accepted", replace)
		}
		if e = os.Remove(name); e != nil {
			t.Fatal(e)
		}
	}
}

func TestComparisonFailureSeparatesRouteDriftFromContent(t *testing.T) {
	for _, mode := range []string{"held-mode", "path-inode"} {
		t.Run(mode, func(t *testing.T) {
			directory := t.TempDir()
			name := filepath.Join(directory, "compiler")
			if e := os.WriteFile(name, []byte("tool"), 0500); e != nil {
				t.Fatal(e)
			}
			root, e := os.OpenRoot(directory)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			index := Inventory{objects: map[string]Object{"compiler": {Kind: tar.TypeReg, Mode: 0500, UID: os.Getuid(), GID: os.Getgid(), Bytes: 4, SHA256: sha256.Sum256([]byte("tool"))}}}
			calls := 0
			check := func() error {
				calls++
				if calls == 3 { // Namespace and before-open checks completed; descriptor is held.
					if mode == "held-mode" {
						return os.Chmod(name, 0600)
					}
					if e := os.Rename(name, filepath.Join(directory, "original")); e != nil {
						return e
					}
					return os.WriteFile(name, []byte("tool"), 0500)
				}
				return nil
			}
			e = index.CheckInstalled(root, check)
			var failure *InstalledComparisonFailure
			if !errors.As(e, &failure) || failure.ExpectedSHA256 != failure.ObservedSHA256 || failure.ExpectedBytes != failure.ObservedBytes {
				t.Fatal("route drift was conflated with different bytes", e, failure)
			}
			if mode == "held-mode" && failure.HeldStable || mode == "path-inode" && failure.RouteStable {
				t.Fatal("drift lost", failure)
			}
		})
	}
}

// Whole-parser allocation behavior is a bounded resource regression, independent
// of the private hashing implementation. The old fixed scratch per tiny member
// allocated over 250 MiB for this input, adding avoidable native GC pressure.
func TestTinyInstalledMembersKeepAggregateAllocationsBounded(t *testing.T) {
	var headers []*tar.Header
	var bodies [][]byte
	for n := 0; n < 2000; n++ {
		headers = append(headers, &tar.Header{Name: fmt.Sprintf("usr/include/synthetic-%04d.h", n), Typeflag: tar.TypeReg, Mode: 0444, Size: 1})
		bodies = append(bodies, []byte("h"))
	}
	data := testArchive(t, headers, bodies)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	index, e := scanInstalled(bytes.NewReader(data), "synthetic-small-header-set", func() error { return nil })
	runtime.ReadMemStats(&after)
	if e != nil || index.ObjectsCount() != 2000 {
		t.Fatal(index.ObjectsCount(), e)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Fatalf("small-member audit allocated %d bytes", allocated)
	}
}

type countedArchiveInput struct {
	input   io.Reader
	calls   int
	largest int
}

func (c *countedArchiveInput) Read(p []byte) (int, error) {
	c.calls++
	if len(p) > c.largest {
		c.largest = len(p)
	}
	return c.input.Read(p)
}
func TestInstalledArchiveBoundsCompressedReads(t *testing.T) {
	// Deterministic incompressible data makes this a whole gzip/tar input test,
	// independent of codec internals or timing. No ByteReader shortcut exists.
	body := make([]byte, 4<<20)
	random := rand.New(rand.NewSource(1))
	if _, e := random.Read(body); e != nil {
		t.Fatal(e)
	}
	data := testArchive(t, []*tar.Header{{Name: "usr/include/synthetic-bulk.h", Typeflag: tar.TypeReg, Mode: 0444, Size: int64(len(body))}}, [][]byte{body})
	input := &countedArchiveInput{input: bytes.NewReader(data)}
	index, e := scanInstalled(input, "synthetic-read-count", func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	object, ok := index.Lookup("usr/include/synthetic-bulk.h")
	if !ok || object.SHA256 != sha256.Sum256(body) {
		t.Fatal("incomplete large-member verification")
	}
	if input.calls > 128 || input.largest > 128<<10 {
		t.Fatalf("compressed reads=%d largest=%d", input.calls, input.largest)
	}
	t.Logf("compressed reads=%d largest request=%d", input.calls, input.largest)
}

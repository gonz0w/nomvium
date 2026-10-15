// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sourcePatchFixture(name string) string {
	return "Signed instructions are inert.\nIndex: " + name + "\n===\nRCS file: inert\ndiff -u inert\n--- " + name + "\told\n+++ " + name + "\tnew\n@@ -1 +1 @@\n-old\n+new\n"
}

var sourceCheck = func() error { return nil }

func TestSourceDeltaExactContextAndCoordinates(t *testing.T) {
	patch := sourcePatchFixture("sys/kern/fixture.c")
	d, e := parseSourcePatch([]byte(patch), sourceCheck)
	if e != nil {
		t.Fatal(e)
	}
	got, e := applySourceDelta([]byte("old\ntail\n"), d[0], sourceCheck)
	if e != nil || string(got) != "new\ntail\n" {
		t.Fatalf("%q %v", got, e)
	}
	for _, input := range []string{"different\ntail\n", "prefix\nold\ntail\n", "new\ntail\n", "old", "old\n\x00"} {
		if _, e := applySourceDelta([]byte(input), d[0], sourceCheck); e == nil {
			t.Fatalf("accepted changed/offset/already-applied source %q", input)
		}
	}
	late := func() error { return context.DeadlineExceeded }
	if _, e := parseSourcePatch([]byte(patch), late); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if _, e := applySourceDelta([]byte("old\n"), d[0], late); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	// Independent multi-hunk insertion/deletion output exercises both coordinate
	// spaces. New-coordinate drift is rejected even if old bytes still match.
	body := "Index: lib/a.c\n--- lib/a.c\tx\n+++ lib/a.c\ty\n@@ -1,2 +1,3 @@\n a\n+b\n c\n@@ -4,2 +5 @@\n e\n-f\n"
	d, e = parseSourcePatch([]byte(body), sourceCheck)
	if e != nil {
		t.Fatal(e)
	}
	got, e = applySourceDelta([]byte("a\nc\nd\ne\nf\nz\n"), d[0], sourceCheck)
	if e != nil || string(got) != "a\nb\nc\nd\ne\nz\n" {
		t.Fatalf("multi-hunk %q %v", got, e)
	}
	d[0].hunks[1].newStart--
	if _, e = applySourceDelta([]byte("a\nc\nd\ne\nf\nz\n"), d[0], sourceCheck); e == nil {
		t.Fatal("new coordinate drift accepted")
	}
}

func TestSourcePatchRejectsMalformedAndAmbiguousFraming(t *testing.T) {
	patch := sourcePatchFixture("sys/kern/fixture.c")
	cases := []string{"", patch[:len(patch)-1], patch + "trailing\n", patch + patch, strings.Replace(patch, "@@ -1 +1 @@", "@@ -0,0 +1 @@", 1), strings.Replace(patch, "@@ -1 +1 @@", "@@ -1,2 +1 @@", 1), strings.Replace(patch, "@@ -1 +1 @@", "@@ -01 +1 @@", 1), strings.Replace(patch, "@@ -1 +1 @@", "@@ -99999999999999999999 +1 @@", 1), strings.Replace(patch, "+++ sys/kern/fixture.c", "+++ other/path", 1), strings.Replace(patch, "-old\n", "?old\n", 1), strings.Replace(patch, "-old\n", "\\ No newline at end of file\n", 1), patch + "@@ -1 +1 @@\n-new\n+other\n"}
	for _, name := range []string{"../escape", "/absolute/path", "sys/../escape", "sys//x", "sys/a\tb", "sys/a b"} {
		cases = append(cases, sourcePatchFixture(name))
	}
	for _, c := range cases {
		if _, e := parseSourcePatch([]byte(c), sourceCheck); e == nil {
			t.Fatalf("accepted malformed patch %q", c)
		}
	}
}

func TestSourceArchiveRejectsNamespaceTypeCompletenessAndTrailer(t *testing.T) {
	selected := map[string]bool{"sys/kern/a.c": true}
	header := &tar.Header{Name: "sys/kern/a.c", Mode: 0644, Typeflag: tar.TypeReg, Size: 4}
	good := testArchive(t, []*tar.Header{header}, [][]byte{[]byte("old\n")})
	r, e := scanSources(bytes.NewReader(good), "sys.tar.gz", selected, sourceCheck)
	if e != nil || string(r[header.Name].data) != "old\n" {
		t.Fatal(e)
	}
	for _, h := range []*tar.Header{{Name: "../escape", Mode: 0644, Size: 4, Typeflag: tar.TypeReg}, {Name: header.Name, Mode: 0666, Size: 4, Typeflag: tar.TypeReg}, {Name: header.Name, Mode: 0644, Typeflag: tar.TypeSymlink, Linkname: "other"}, {Name: header.Name, Mode: 0644, Typeflag: tar.TypeLink, Linkname: "other"}, {Name: "sys/kern/other.c", Mode: 0644, Size: 4, Typeflag: tar.TypeReg}} {
		data := []byte(nil)
		if h.Typeflag == tar.TypeReg {
			data = []byte("old\n")
		}
		if _, e := scanSources(bytes.NewReader(testArchive(t, []*tar.Header{h}, [][]byte{data})), "sys.tar.gz", selected, sourceCheck); e == nil {
			t.Fatalf("accepted %+v", h)
		}
	}
	if _, e := scanSources(bytes.NewReader(good), "src.tar.gz", selected, sourceCheck); e == nil {
		t.Fatal("wrong archive family accepted")
	}
	dup := testArchive(t, []*tar.Header{header, header}, [][]byte{[]byte("old\n"), []byte("old\n")})
	if _, e := scanSources(bytes.NewReader(dup), "sys.tar.gz", selected, sourceCheck); e == nil {
		t.Fatal("duplicate source accepted")
	}
	for _, bad := range [][]byte{good[:len(good)-1], append(bytes.Clone(good), []byte("foreign")...)} {
		if _, e := scanSources(bytes.NewReader(bad), "sys.tar.gz", selected, sourceCheck); e == nil {
			t.Fatal("source trailer corruption accepted")
		}
	}
	if _, e := scanSources(bytes.NewReader(good), "sys.tar.gz", selected, func() error { return context.DeadlineExceeded }); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
}

func TestSourceBundleReconstructionAndHeaderAgreement(t *testing.T) {
	dir, base, patch, pins := syntheticBundle(t, true)
	b, r, e := verifyBundleProfile(dir, base, patch, sourceCheck, pins, true)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	s := r.SourceLineage
	if s == nil || s.Patches != 31 || s.Hunks != 31 || s.Files != 49 || s.Bytes != 196 || s.SignedHeadersCompared != 8 || s.NativeAdmission || len(s.Reviewed) != 18 || len(s.SHA256) != 64 || len(s.Excluded) != 3 {
		t.Fatalf("%+v", s)
	}
	if !r.SignatureVerified || r.NativeAdmission {
		t.Fatal("promoted source result")
	}
	// Repeated reconstruction starts from authenticated originals, not its last
	// output; caller-visible report maps do not become source authority.
	again, e := b.reconstructSources(sourceCheck)
	if e != nil || again.SHA256 != s.SHA256 {
		t.Fatal(e)
	}
	s.Reviewed["sys/sys/event.h"] = "caller data"
	again, e = b.reconstructSources(sourceCheck)
	if e != nil || again.Reviewed["sys/sys/event.h"] == "caller data" {
		t.Fatal("report modified owned inputs")
	}
	f := b.sources["sys/sys/event.h"]
	old := f
	f.data = []byte("bad\n")
	b.sources["sys/sys/event.h"] = f
	if _, e = b.reconstructSources(sourceCheck); e == nil {
		t.Fatal("source/binary header disagreement accepted")
	}
	b.sources["sys/sys/event.h"] = old
	name := filepath.Join(dir, "src.tar.gz")
	data, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(name, append(data, 'x'), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = b.reconstructSources(sourceCheck); e == nil {
		t.Fatal("held source drift accepted")
	}
}

func TestSourceBundleRefusesChangedCompressedBytesAndMissingPlan(t *testing.T) {
	dir, base, patch, pins := syntheticBundle(t, true)
	name := filepath.Join(dir, "sys.tar.gz")
	data, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	data[len(data)/2] ^= 1
	if e = os.WriteFile(name, data, 0600); e != nil {
		t.Fatal(e)
	}
	b, report, e := verifyBundleProfile(dir, base, patch, sourceCheck, pins, true)
	if b != nil || e == nil || report.SignatureVerified || report.SourceLineage != nil || report.NativeAdmission {
		t.Fatal("changed signed source accepted")
	}
	failed := false
	for _, w := range report.Work {
		if w.Asset == "sys.tar.gz" && w.Error != "" && w.CompressedReads > 0 {
			failed = true
		}
	}
	if !failed {
		t.Fatal("failed read lost its diagnostic work accounting")
	}
	dir, base, patch, pins = syntheticBundle(t)
	if b, _, e := verifyBundleProfile(dir, base, patch, sourceCheck, pins, true); e == nil {
		b.Close()
		t.Fatal("unparsed source patch plan accepted")
	}
}

func TestSourceReconstructionPreservesPatchOrderAndCompleteFootprint(t *testing.T) {
	dir, base, patch, pins := syntheticBundle(t, true)
	b, _, e := verifyBundleProfile(dir, base, patch, sourceCheck, pins, true)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	first := b.sourcePatches[0]
	second, e := parseSourcePatch([]byte(strings.ReplaceAll(sourcePatchFixture(first.deltas[0].name), "-old\n+new\n", "-new\n+last\n")), sourceCheck)
	if e != nil {
		t.Fatal(e)
	}
	original := b.sourcePatches[1]
	b.sourcePatches[1].deltas = second
	if _, e = b.reconstructSources(sourceCheck); e != nil {
		t.Fatal(e)
	}
	b.sourcePatches[0], b.sourcePatches[1] = b.sourcePatches[1], b.sourcePatches[0]
	if _, e = b.reconstructSources(sourceCheck); e == nil {
		t.Fatal("reversed source patch chain accepted")
	}
	b.sourcePatches[0] = first
	b.sourcePatches[1] = original
	delete(b.sources, first.deltas[0].name)
	if _, e = b.reconstructSources(sourceCheck); e == nil {
		t.Fatal("partial source footprint accepted")
	}
}

func FuzzSourcePatch(f *testing.F) {
	f.Add([]byte(sourcePatchFixture("sys/kern/a.c")), []byte("old\n"))
	f.Add([]byte("Index: ../escape\n"), []byte("anything\n"))
	f.Fuzz(func(t *testing.T, patch, source []byte) {
		if len(patch) > 65536 || len(source) > 65536 {
			return
		}
		d, e := parseSourcePatch(patch, sourceCheck)
		if e != nil {
			return
		}
		before := sha256.Sum256(source)
		for _, delta := range d {
			_, _ = applySourceDelta(source, delta, sourceCheck)
		}
		if sha256.Sum256(source) != before {
			t.Fatal("source mutated")
		}
	})
}

func FuzzSourceArchive(f *testing.F) {
	f.Add([]byte("not gzip"))
	var seed bytes.Buffer
	z := gzip.NewWriter(&seed)
	w := tar.NewWriter(z)
	if e := w.WriteHeader(&tar.Header{Name: "sys/kern/a.c", Mode: 0644, Typeflag: tar.TypeReg, Size: 4}); e != nil {
		f.Fatal(e)
	}
	if _, e := w.Write([]byte("old\n")); e != nil {
		f.Fatal(e)
	}
	if e := w.Close(); e != nil {
		f.Fatal(e)
	}
	if e := z.Close(); e != nil {
		f.Fatal(e)
	}
	f.Add(seed.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		_, _ = scanSources(bytes.NewReader(data), "sys.tar.gz", map[string]bool{"sys/kern/a.c": true}, ctx.Err)
	})
}

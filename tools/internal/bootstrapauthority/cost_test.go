// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// Measure complete parser behavior after fixture construction. These ceilings
// leave room for codec/tar/maps while rejecting per-member scratch/growth costs;
// they are resource regressions, never native timing or admission evidence.
func TestInstalledBulkMembersKeepAggregateAllocationsBounded(t *testing.T) {
	var headers []*tar.Header
	var bodies [][]byte
	for n := range 1024 {
		body := bytes.Repeat([]byte{byte(n), byte(n >> 8)}, 16<<10)
		headers = append(headers, &tar.Header{Name: fmt.Sprintf("usr/include/bulk-%04d.h", n), Typeflag: tar.TypeReg, Mode: 0444, Size: int64(len(body))})
		bodies = append(bodies, body)
	}
	data := testArchive(t, headers, bodies)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	index, e := scanInstalled(bytes.NewReader(data), "synthetic-bulk-members", sourceCheck)
	runtime.ReadMemStats(&after)
	if e != nil || index.ObjectsCount() != len(headers) {
		t.Fatal(index.ObjectsCount(), e)
	}
	for n, h := range headers {
		o, ok := index.Lookup(h.Name)
		if !ok || o.Bytes != h.Size || o.SHA256 != sha256.Sum256(bodies[n]) {
			t.Fatalf("incomplete/aliased member %s", h.Name)
		}
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16<<20 {
		t.Fatalf("bulk installed audit allocated %d bytes", allocated)
	}
}

func TestSelectedSourceMembersKeepAggregateAllocationsBounded(t *testing.T) {
	var headers []*tar.Header
	var bodies [][]byte
	selected := map[string]bool{}
	for n := range 192 {
		body := bytes.Repeat([]byte{byte(n), '\n'}, 32<<10)
		h := &tar.Header{Name: fmt.Sprintf("sys/kern/bulk-%04d.c", n), Typeflag: tar.TypeReg, Mode: 0444, Size: int64(len(body))}
		headers = append(headers, h)
		bodies = append(bodies, body)
		selected[h.Name] = true
	}
	data := testArchive(t, headers, bodies)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	files, e := scanSources(bytes.NewReader(data), "sys.tar.gz", selected, sourceCheck)
	runtime.ReadMemStats(&after)
	if e != nil || len(files) != len(headers) {
		t.Fatal(len(files), e)
	}
	for n, h := range headers {
		f, ok := files[h.Name]
		if !ok || !bytes.Equal(f.data, bodies[n]) || f.base != sha256.Sum256(bodies[n]) {
			t.Fatalf("incomplete/aliased source %s", h.Name)
		}
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 24<<20 {
		t.Fatalf("selected source audit allocated %d bytes", allocated)
	}
}

func TestSourceWorkReportIsBoundedSortedAndInert(t *testing.T) {
	dir, base, patch, pins := syntheticBundle(t, true)
	b, report, e := verifyBundleProfile(dir, base, patch, sourceCheck, pins, true)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if len(report.Work) != len(pins.Assets) || report.NativeAdmission || !report.SignatureVerified {
		t.Fatal("missing work accounting or unjustified authority")
	}
	for n, w := range report.Work {
		pin, ok := pins.Assets[w.Asset]
		if !ok || w.Bytes != pin.Bytes || w.ElapsedNS < 0 || w.Error != "" || n > 0 && report.Work[n-1].Asset >= w.Asset {
			t.Fatalf("invalid work row %+v", w)
		}
		if strings.HasSuffix(w.Asset, ".tgz") || strings.HasSuffix(w.Asset, ".tar.gz") {
			if w.CompressedReads < 1 || int64(w.CompressedReads) > w.Bytes+1 {
				t.Fatalf("invalid compressed read accounting %+v", w)
			}
		} else if w.CompressedReads != 0 {
			t.Fatal("uncompressed asset reported as compressed")
		}
	}
	encoded, e := json.Marshal(report)
	if e != nil || len(encoded) >= 32<<10 {
		t.Fatal("work diagnostics exhausted bounded native output", len(encoded), e)
	}
	want := report.SourceLineage.SHA256
	report.Work[0] = AssetWork{Asset: "untrusted report", Error: "caller mutation"}
	again, e := b.reconstructSources(sourceCheck)
	if e != nil || again.SHA256 != want || again.NativeAdmission {
		t.Fatal("diagnostic report became input authority", e)
	}
}

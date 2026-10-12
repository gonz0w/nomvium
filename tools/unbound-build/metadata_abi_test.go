// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// Explicit synthetic selectors/layout; never host or installed OpenBSD facts.
func metadataABITestFacts() metadataABIFacts {
	f := metadataABIFacts{8, 32, 32, 1, 32, 0, 32, 0, 111, 222, 333, 512, 16, 4}
	sizes := [18]uint32{4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 64, 4, 4, 4, 4, 8, 1}
	signs := [18]uint32{1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1}
	for i := 0; i < 18; i++ {
		offset := uint32(8 * i)
		if i == 11 {
			offset = 88
		} else if i > 11 {
			offset = uint32(160 + 8*(i-12))
		}
		f[14+3*i], f[15+3*i], f[16+3*i] = offset, sizes[i], signs[i]
	}
	return f
}
func metadataABITestBatch(f metadataABIFacts) []byte {
	var b strings.Builder
	for i, key := range metadataABIKeys() {
		fmt.Fprintf(&b, "NV_STOP_META_ABI\t1\t%s\t%d\n", key, f[i])
	}
	return []byte(b.String())
}
func TestMetadataABICompleteDiagnosticsAndBinding(t *testing.T) {
	f := metadataABITestFacts()
	data := metadataABITestBatch(f)
	original := bytes.Clone(data)
	r, e := parseMetadataABI(data)
	if e != nil || checkMetadataABI(r, f) != nil || r.Facts != f || r.Record != string(data) {
		t.Fatalf("complete synthetic ABI: %+v %v", r, e)
	}
	data[0] = 'X'
	if r.Record != string(original) || checkMetadataABI(r, f) != nil {
		t.Fatal("input aliases original")
	}
	for name, edit := range map[string]func(*metadataABIRecord){
		"unparsed": func(r *metadataABIRecord) { r.parsed = false }, "line": func(r *metadataABIRecord) { r.Record += "\n" },
		"fact":                 func(r *metadataABIRecord) { r.Facts[9]++ },
		"coordinated-selector": func(r *metadataABIRecord) { r.Facts[9]++; r.Record = string(metadataABITestBatch(r.Facts)) },
		"coordinated-layout":   func(r *metadataABIRecord) { r.Facts[14]++; r.Record = string(metadataABITestBatch(r.Facts)) },
	} {
		t.Run(name, func(t *testing.T) {
			x := r
			edit(&x)
			if checkMetadataABI(x, x.Facts) == nil {
				t.Fatal("unparsed/decoded/original substitution accepted")
			}
		})
	}
	// Every complete expected fact is independently compared, not just shape.
	for i := range f {
		changed := f
		changed[i]++
		if checkMetadataABI(r, changed) == nil {
			t.Fatalf("expected fact %d rebound", i)
		}
	}
	for _, fill := range []uint32{0, math.MaxUint32} {
		d := metadataABIFacts{}
		for i := range d {
			d[i] = fill
		}
		x, e := parseMetadataABI(metadataABITestBatch(d))
		if e != nil || x.Facts != d || checkMetadataABI(x, d) == nil {
			t.Fatal("diagnostic unsigned facts lost/promoted")
		}
	}
}

func TestMetadataABISupportedGeometryAndTypes(t *testing.T) {
	good := metadataABITestFacts()
	for name, change := range map[string]func(*metadataABIFacts){
		"byte-bits": func(f *metadataABIFacts) { f[0] = 16 }, "int-bits": func(f *metadataABIFacts) { f[1] = 64 },
		"pid-bits": func(f *metadataABIFacts) { f[2] = 64 }, "pid-unsigned": func(f *metadataABIFacts) { f[3] = 0 },
		"uid-bits": func(f *metadataABIFacts) { f[4] = 64 }, "uid-signed": func(f *metadataABIFacts) { f[5] = 1 },
		"gid-bits": func(f *metadataABIFacts) { f[6] = 16 }, "gid-signed": func(f *metadataABIFacts) { f[7] = 1 },
		"missing-selector": func(f *metadataABIFacts) { f[8] = 0 }, "selector-overflow": func(f *metadataABIFacts) { f[9] = math.MaxUint32 },
		"size-zero": func(f *metadataABIFacts) { f[11] = 0 }, "size-policy": func(f *metadataABIFacts) { f[11] = 65537 },
		"groups-zero": func(f *metadataABIFacts) { f[12] = 0 }, "groups-policy": func(f *metadataABIFacts) { f[12] = 129 }, "stride": func(f *metadataABIFacts) { f[13] = 8 },
		"same-interval": func(f *metadataABIFacts) { f[17] = f[14] }, "partial-overlap": func(f *metadataABIFacts) { f[17] = f[14] + 3 },
		"outer-overlap": func(f *metadataABIFacts) { f[14] = 90 }, "outside": func(f *metadataABIFacts) { f[14] = 512 },
		"add-overflow": func(f *metadataABIFacts) { f[14] = math.MaxUint32 }, "array-bytes": func(f *metadataABIFacts) { f[48]++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := good
			change(&f)
			r, e := parseMetadataABI(metadataABITestBatch(f))
			if e != nil || checkMetadataABI(r, f) == nil {
				t.Fatal("unsupported geometry/type promoted or diagnostic discarded")
			}
		})
	}
	for i := 0; i < 18; i++ {
		for _, at := range []int{15 + 3*i, 16 + 3*i} {
			f := good
			f[at]++
			r, e := parseMetadataABI(metadataABITestBatch(f))
			if e != nil || checkMetadataABI(r, f) == nil {
				t.Fatalf("field %d width/sign unsupported", i)
			}
		}
	}
	// Neither source-order nor conventional offsets are guessed from the names.
	reordered := good
	reordered[14], reordered[17] = reordered[17], reordered[14]
	r, e := parseMetadataABI(metadataABITestBatch(reordered))
	if e != nil || checkMetadataABI(r, reordered) != nil || checkMetadataABI(r, good) == nil {
		t.Fatal("independent disjoint reordered layout not honored")
	}
	// Adjacent fields and a last byte at the exact struct bound are valid.
	f := good
	f[17] = 4
	f[65] = 511
	r, e = parseMetadataABI(metadataABITestBatch(f))
	if e != nil || checkMetadataABI(r, f) != nil {
		t.Fatal("adjacent/exact-end fields rejected")
	}
	f[65]++
	r, e = parseMetadataABI(metadataABITestBatch(f))
	if e != nil || checkMetadataABI(r, f) == nil {
		t.Fatal("one-byte boundary escape admitted")
	}
	f = good
	f[11] = 65536
	f[65] = 65535
	r, e = parseMetadataABI(metadataABITestBatch(f))
	if e != nil || checkMetadataABI(r, f) != nil {
		t.Fatal("maximum struct policy boundary rejected")
	}
	// MIB levels are independent domains: their selectors need not be distinct.
	f = good
	f[8], f[9], f[10] = 1, 1, 1
	r, e = parseMetadataABI(metadataABITestBatch(f))
	if e != nil || checkMetadataABI(r, f) != nil {
		t.Fatal("invented distinct-selector restriction")
	}
}

func TestMetadataABIRejectFramingKeysAndNumbers(t *testing.T) {
	good := string(metadataABITestBatch(metadataABITestFacts()))
	lines := strings.Split(strings.TrimSuffix(good, "\n"), "\n")
	for name, data := range map[string]string{
		"empty": "", "partial": strings.TrimSuffix(good, "\n"), "duplicate-batch": good + good,
		"blank": "\n" + good, "extra-line": good + lines[0] + "\n", "missing-line": strings.Join(lines[:67], "\n") + "\n",
		"crlf": strings.ReplaceAll(good, "\n", "\r\n"), "nul": strings.Replace(good, "CHAR_BITS", "CHAR\x00BITS", 1),
		"nonascii": strings.Replace(good, "CHAR_BITS", "CHAR_ＢITS", 1), "control": strings.Replace(good, "CHAR_BITS", "CHAR\x01BITS", 1),
		"batch-cap": strings.Repeat("x", 8192) + "\n", "line-cap": strings.Repeat("x", 129) + "\n" + strings.Join(lines[1:], "\n") + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			b := []byte(data)
			before := bytes.Clone(b)
			r, e := parseMetadataABI(b)
			if e == nil || !reflect.DeepEqual(r, metadataABIRecord{}) || !bytes.Equal(before, b) {
				t.Fatal("bad frame returned result/changed input")
			}
		})
	}
	for i := 0; i < 68; i++ {
		for _, value := range []string{"", "00", "-1", "+1", " 1", "1 ", "1.0", "1e2", "0x1", "4294967296", "18446744073709551615"} {
			changed := append([]string(nil), lines...)
			f := strings.Split(changed[i], "\t")
			f[3] = value
			changed[i] = strings.Join(f, "\t")
			if _, e := parseMetadataABI([]byte(strings.Join(changed, "\n") + "\n")); e == nil {
				t.Fatalf("fact %d accepted %q", i, value)
			}
		}
		for _, mode := range []string{"key", "tag", "version", "extra", "missing", "duplicate", "reorder"} {
			changed := append([]string(nil), lines...)
			f := strings.Split(changed[i], "\t")
			switch mode {
			case "key":
				f[2] = "UNKNOWN"
			case "tag":
				f[0] = "OTHER"
			case "version":
				f[1] = "2"
			case "extra":
				f = append(f, "0")
			case "missing":
				f = f[:3]
			case "duplicate":
				changed[i] = changed[(i+1)%68]
			case "reorder":
				changed[i], changed[(i+1)%68] = changed[(i+1)%68], changed[i]
			}
			if mode != "duplicate" && mode != "reorder" {
				changed[i] = strings.Join(f, "\t")
			}
			if _, e := parseMetadataABI([]byte(strings.Join(changed, "\n") + "\n")); e == nil {
				t.Fatalf("fact %d accepted %s", i, mode)
			}
		}
	}
}

func TestMetadataABIIsolationAndConcurrency(t *testing.T) {
	seen := map[string]bool{}
	for _, key := range metadataABIKeys() {
		if seen[key] {
			t.Fatalf("ambiguous ABI fact name %q", key)
		}
		seen[key] = true
	}
	f := metadataABITestFacts()
	d := metadataABITestBatch(f)
	a, e := parseMetadataABI(d)
	if e != nil {
		t.Fatal(e)
	}
	b, e := parseMetadataABI(d)
	if e != nil {
		t.Fatal(e)
	}
	a.Facts[9]++
	if checkMetadataABI(a, f) == nil || checkMetadataABI(b, f) != nil {
		t.Fatal("facts shared/modified data admitted")
	}
	keys := metadataABIKeys()
	keys[0] = "REPLACED"
	if metadataABIKeys()[0] != "CHAR_BITS" {
		t.Fatal("mutable key table escaped")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				r, e := parseMetadataABI(d)
				if e != nil || checkMetadataABI(r, f) != nil {
					t.Error("concurrent read/check failed")
					return
				}
			}
		}()
	}
	wg.Wait()
	if !bytes.Equal(d, metadataABITestBatch(f)) {
		t.Fatal("shared original mutated")
	}
}

func FuzzMetadataABI(f *testing.F) {
	f.Add(metadataABITestBatch(metadataABITestFacts()))
	f.Add([]byte("NV_STOP_META_ABI\t1\tCHAR_BITS\t8\n"))
	for _, fill := range []uint32{0, math.MaxUint32} {
		var values metadataABIFacts
		for i := range values {
			values[i] = fill
		}
		f.Add(metadataABITestBatch(values))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		before := bytes.Clone(data)
		r, e := parseMetadataABI(data)
		if !bytes.Equal(before, data) {
			t.Fatal("input mutated")
		}
		if e != nil {
			if !reflect.DeepEqual(r, metadataABIRecord{}) {
				t.Fatal("invalid input returned result")
			}
			return
		}
		if r.Record != string(data) {
			t.Fatal("original lost")
		}
		a, e := parseMetadataABI([]byte(r.Record))
		if e != nil || !reflect.DeepEqual(r, a) {
			t.Fatal("reparse changed facts")
		}
		if (checkMetadataABI(r, r.Facts) == nil) != validMetadataABIFacts(r.Facts) {
			t.Fatal("unsupported profile promoted/supported profile lost")
		}
		r.Facts[9]++
		if checkMetadataABI(r, r.Facts) == nil {
			t.Fatal("changed decoded facts accepted")
		}
	})
}

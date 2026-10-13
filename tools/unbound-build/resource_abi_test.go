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

// Synthetic type/layout/selector/sentinels; never installed resource facts.
func resourceABITestFacts() resourceABIFacts {
	return resourceABIFacts{8, 32, 1, 64, 0, 112, 128, 18446744073709551615, 18446744073709551614, 18446744073709551613, 24, 8, 0, 48, 8, 0}
}
func resourceABITestBatch(f resourceABIFacts) []byte {
	var b strings.Builder
	for i, key := range resourceABIKeys() {
		fmt.Fprintf(&b, "NV_STOP_RESOURCE_ABI\t1\t%s\t%d\n", key, f[i])
	}
	return []byte(b.String())
}
func TestResourceABICompleteDiagnosticsAndBinding(t *testing.T) {
	f := resourceABITestFacts()
	data := resourceABITestBatch(f)
	original := bytes.Clone(data)
	r, e := parseResourceABI(data)
	if e != nil || checkResourceABI(r, f) != nil || r.Facts != f || r.Record != string(data) {
		t.Fatalf("complete synthetic ABI: %+v %v", r, e)
	}
	data[0] = 'X'
	if r.Record != string(original) || checkResourceABI(r, f) != nil {
		t.Fatal("input aliases original")
	}
	for name, edit := range map[string]func(*resourceABIRecord){
		"unparsed": func(r *resourceABIRecord) { r.parsed = false }, "line": func(r *resourceABIRecord) { r.Record += "\n" },
		"fact":                 func(r *resourceABIRecord) { r.Facts[9]++ },
		"coordinated-selector": func(r *resourceABIRecord) { r.Facts[9]++; r.Record = string(resourceABITestBatch(r.Facts)) },
		"coordinated-layout":   func(r *resourceABIRecord) { r.Facts[10]++; r.Record = string(resourceABITestBatch(r.Facts)) },
	} {
		t.Run(name, func(t *testing.T) {
			x := r
			edit(&x)
			if checkResourceABI(x, x.Facts) == nil {
				t.Fatal("unparsed/decoded/original substitution accepted")
			}
		})
	}
	// Every complete expected fact is independently compared, not just shape.
	for i := range f {
		changed := f
		changed[i]++
		if checkResourceABI(r, changed) == nil {
			t.Fatalf("expected fact %d rebound", i)
		}
	}
	for _, fill := range []uint64{0, math.MaxUint64} {
		d := resourceABIFacts{}
		for i := range d {
			d[i] = fill
		}
		x, e := parseResourceABI(resourceABITestBatch(d))
		if e != nil || x.Facts != d || checkResourceABI(x, d) == nil {
			t.Fatal("diagnostic unsigned facts lost/promoted")
		}
	}
}

func TestResourceABISupportedGeometryTypesAndSentinels(t *testing.T) {
	good := resourceABITestFacts()
	for name, change := range map[string]func(*resourceABIFacts){
		"byte-bits": func(f *resourceABIFacts) { f[0] = 16 }, "int-bits": func(f *resourceABIFacts) { f[1] = 64 }, "int-unsigned": func(f *resourceABIFacts) { f[2] = 0 }, "limit-bits": func(f *resourceABIFacts) { f[3] = 32 }, "limit-signed": func(f *resourceABIFacts) { f[4] = 1 },
		"selector-overflow": func(f *resourceABIFacts) { f[5] = math.MaxUint64 }, "size-zero": func(f *resourceABIFacts) { f[6] = 0 }, "size-policy": func(f *resourceABIFacts) { f[6] = 65537 }, "size-overflow": func(f *resourceABIFacts) { f[6] = math.MaxUint64 },
		"infinity-absent": func(f *resourceABIFacts) { f[7] = 0 }, "saved-cur-absent": func(f *resourceABIFacts) { f[8] = 0 }, "saved-max-absent": func(f *resourceABIFacts) { f[9] = 0 },
		"same-interval": func(f *resourceABIFacts) { f[13] = f[10] }, "partial-overlap": func(f *resourceABIFacts) { f[13] = f[10] + 7 }, "outer-overlap": func(f *resourceABIFacts) { f[10] = f[13] + 1 }, "outside": func(f *resourceABIFacts) { f[10] = 128 }, "add-overflow": func(f *resourceABIFacts) { f[10] = math.MaxUint64 },
		"cur-width": func(f *resourceABIFacts) { f[11] = 4 }, "max-width": func(f *resourceABIFacts) { f[14] = 4 }, "width-overflow": func(f *resourceABIFacts) { f[11] = math.MaxUint64 }, "cur-sign": func(f *resourceABIFacts) { f[12] = 1 }, "max-sign": func(f *resourceABIFacts) { f[15] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := good
			change(&f)
			r, e := parseResourceABI(resourceABITestBatch(f))
			if e != nil || r.Facts != f || checkResourceABI(r, f) == nil {
				t.Fatal("unsupported facts promoted/lost")
			}
		})
	}
	for _, mode := range []string{"reordered", "adjacent-minimum", "last-byte", "maximum", "zero-selector", "maximum-selector", "all-aliased", "saved-aliased", "precision-boundary", "signed-boundary", "full-range"} {
		t.Run(mode, func(t *testing.T) {
			f := good
			switch mode {
			case "reordered":
				f[10], f[13] = f[13], f[10]
			case "adjacent-minimum":
				f[6], f[10], f[13] = 16, 0, 8
			case "last-byte":
				f[13] = 120
			case "maximum":
				f[6], f[13] = 65536, 65528
			case "zero-selector":
				f[5] = 0
			case "maximum-selector":
				f[5] = math.MaxInt32
			case "all-aliased":
				f[8], f[9] = f[7], f[7]
			case "saved-aliased":
				f[8] = f[9]
			case "precision-boundary":
				f[7], f[8], f[9] = 9007199254740991, 9007199254740992, 9007199254740993
			case "signed-boundary":
				f[7], f[8], f[9] = 9223372036854775807, 9223372036854775808, 9223372036854775809
			case "full-range":
				f[7], f[8], f[9] = 1, 4294967296, math.MaxUint64
			}
			r, e := parseResourceABI(resourceABITestBatch(f))
			if e != nil || r.Facts != f || checkResourceABI(r, f) != nil || checkResourceABI(r, good) == nil {
				t.Fatal("independent layout/selector/sentinel facts narrowed or ignored")
			}
			if mode == "last-byte" || mode == "maximum" {
				f[13]++
				r, e = parseResourceABI(resourceABITestBatch(f))
				if e != nil || checkResourceABI(r, f) == nil {
					t.Fatal("one-byte bound escape")
				}
			}
		})
	}
}

func TestResourceABIRejectFramingKeysAndNumbers(t *testing.T) {
	good := string(resourceABITestBatch(resourceABITestFacts()))
	lines := strings.Split(strings.TrimSuffix(good, "\n"), "\n")
	for name, data := range map[string]string{
		"empty": "", "partial": strings.TrimSuffix(good, "\n"), "duplicate-batch": good + good,
		"blank": "\n" + good, "extra-line": good + lines[0] + "\n", "missing-line": strings.Join(lines[:15], "\n") + "\n",
		"crlf": strings.ReplaceAll(good, "\n", "\r\n"), "nul": strings.Replace(good, "CHAR_BITS", "CHAR\x00BITS", 1),
		"nonascii": strings.Replace(good, "CHAR_BITS", "CHAR_ＢITS", 1), "control": strings.Replace(good, "CHAR_BITS", "CHAR\x01BITS", 1),
		"batch-cap": strings.Repeat("x", 2048) + "\n", "line-cap": strings.Repeat("x", 129) + "\n" + strings.Join(lines[1:], "\n") + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			b := []byte(data)
			before := bytes.Clone(b)
			r, e := parseResourceABI(b)
			if e == nil || !reflect.DeepEqual(r, resourceABIRecord{}) || !bytes.Equal(before, b) {
				t.Fatal("bad frame returned result/changed input")
			}
		})
	}
	for i := 0; i < 16; i++ {
		for _, value := range []string{"", "00", "-1", "+1", " 1", "1 ", "1.0", "1e2", "0x1", "18446744073709551616", "99999999999999999999", "184467440737095516150"} {
			changed := append([]string(nil), lines...)
			f := strings.Split(changed[i], "\t")
			f[3] = value
			changed[i] = strings.Join(f, "\t")
			if _, e := parseResourceABI([]byte(strings.Join(changed, "\n") + "\n")); e == nil {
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
				changed[i] = changed[(i+1)%16]
			case "reorder":
				changed[i], changed[(i+1)%16] = changed[(i+1)%16], changed[i]
			}
			if mode != "duplicate" && mode != "reorder" {
				changed[i] = strings.Join(f, "\t")
			}
			if _, e := parseResourceABI([]byte(strings.Join(changed, "\n") + "\n")); e == nil {
				t.Fatalf("fact %d accepted %s", i, mode)
			}
		}
	}
}

func TestResourceABIIsolationAndConcurrency(t *testing.T) {
	seen := map[string]bool{}
	for _, key := range resourceABIKeys() {
		if seen[key] {
			t.Fatalf("ambiguous ABI fact name %q", key)
		}
		seen[key] = true
	}
	f := resourceABITestFacts()
	d := resourceABITestBatch(f)
	a, e := parseResourceABI(d)
	if e != nil {
		t.Fatal(e)
	}
	b, e := parseResourceABI(d)
	if e != nil {
		t.Fatal(e)
	}
	a.Facts[9]++
	if checkResourceABI(a, f) == nil || checkResourceABI(b, f) != nil {
		t.Fatal("facts shared/modified data admitted")
	}
	keys := resourceABIKeys()
	keys[0] = "REPLACED"
	if resourceABIKeys()[0] != "CHAR_BITS" {
		t.Fatal("mutable key table escaped")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				r, e := parseResourceABI(d)
				if e != nil || checkResourceABI(r, f) != nil {
					t.Error("concurrent read/check failed")
					return
				}
			}
		}()
	}
	wg.Wait()
	if !bytes.Equal(d, resourceABITestBatch(f)) {
		t.Fatal("shared original mutated")
	}
}

func FuzzResourceABI(f *testing.F) {
	f.Add(resourceABITestBatch(resourceABITestFacts()))
	f.Add([]byte("NV_STOP_RESOURCE_ABI\t1\tCHAR_BITS\t8\n"))
	for _, fill := range []uint64{0, math.MaxUint64} {
		var values resourceABIFacts
		for i := range values {
			values[i] = fill
		}
		f.Add(resourceABITestBatch(values))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		before := bytes.Clone(data)
		r, e := parseResourceABI(data)
		if !bytes.Equal(before, data) {
			t.Fatal("input mutated")
		}
		if e != nil {
			if !reflect.DeepEqual(r, resourceABIRecord{}) {
				t.Fatal("invalid input returned result")
			}
			return
		}
		if r.Record != string(data) {
			t.Fatal("original lost")
		}
		a, e := parseResourceABI([]byte(r.Record))
		if e != nil || !reflect.DeepEqual(r, a) {
			t.Fatal("reparse changed facts")
		}
		if (checkResourceABI(r, r.Facts) == nil) != validResourceABIFacts(r.Facts) {
			t.Fatal("unsupported profile promoted/supported profile lost")
		}
		r.Facts[9]++
		if checkResourceABI(r, r.Facts) == nil {
			t.Fatal("changed decoded facts accepted")
		}
	})
}

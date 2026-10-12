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

// Explicit synthetic types/layout/constants/status results; never an installed ABI.
func waitABITestFacts() waitABIFacts {
	return waitABIFacts{8, 32, 1, 32, 1, 32, 0, 32, 0, 32, 0, 256, 0, 4, 1, 8, 4, 1, 16, 4, 0, 24, 4, 1, 32, 4, 1, 7, 11, 12, 13, 14, 15, 16, 51, 52, 53, 54, 1, 2, 4, 8, 16, 2, 32, 61, 62, 63, 123456, 1, 51, 0, 51, 0, 127, 0, 0, 222, 0, 0, 1, 0, 0, 0, 0, 0, 333, 0, 17, 1, 17, 0, 0, 0, 0, 444, 0, 0, 0, 0, 1, 53, 0, 0}
}
func waitABITestBatch(f waitABIFacts) []byte {
	var b strings.Builder
	for i, key := range waitABIKeys() {
		fmt.Fprintf(&b, "NV_STOP_WAIT_ABI\t1\t%s\t%d\n", key, f[i])
	}
	return []byte(b.String())
}
func TestWaitABICompleteDiagnosticsAndBinding(t *testing.T) {
	f := waitABITestFacts()
	data := waitABITestBatch(f)
	original := bytes.Clone(data)
	r, e := parseWaitABI(data)
	if e != nil || checkWaitABI(r, f) != nil || r.Facts != f || r.Record != string(data) {
		t.Fatalf("complete synthetic ABI: %+v %v", r, e)
	}
	data[0] = 'X'
	if r.Record != string(original) || checkWaitABI(r, f) != nil {
		t.Fatal("input aliases original")
	}
	for name, edit := range map[string]func(*waitABIRecord){
		"unparsed": func(r *waitABIRecord) { r.parsed = false }, "line": func(r *waitABIRecord) { r.Record += "\n" },
		"fact":                 func(r *waitABIRecord) { r.Facts[9]++ },
		"coordinated-selector": func(r *waitABIRecord) { r.Facts[9]++; r.Record = string(waitABITestBatch(r.Facts)) },
		"coordinated-layout":   func(r *waitABIRecord) { r.Facts[14]++; r.Record = string(waitABITestBatch(r.Facts)) },
	} {
		t.Run(name, func(t *testing.T) {
			x := r
			edit(&x)
			if checkWaitABI(x, x.Facts) == nil {
				t.Fatal("unparsed/decoded/original substitution accepted")
			}
		})
	}
	// Every complete expected fact is independently compared, not just shape.
	for i := range f {
		changed := f
		changed[i]++
		if checkWaitABI(r, changed) == nil {
			t.Fatalf("expected fact %d rebound", i)
		}
	}
	for _, fill := range []uint32{0, math.MaxUint32} {
		d := waitABIFacts{}
		for i := range d {
			d[i] = fill
		}
		x, e := parseWaitABI(waitABITestBatch(d))
		if e != nil || x.Facts != d || checkWaitABI(x, d) == nil {
			t.Fatal("diagnostic unsigned facts lost/promoted")
		}
	}
}

func TestWaitABISupportedGeometryTypesConstantsAndStatus(t *testing.T) {
	good := waitABITestFacts()
	bad := map[string]func(*waitABIFacts){
		"byte-bits": func(f *waitABIFacts) { f[0] = 16 }, "int-bits": func(f *waitABIFacts) { f[1] = 64 }, "int-sign": func(f *waitABIFacts) { f[2] = 0 },
		"pid-bits": func(f *waitABIFacts) { f[3] = 64 }, "pid-sign": func(f *waitABIFacts) { f[4] = 0 }, "uid-bits": func(f *waitABIFacts) { f[5] = 64 }, "uid-sign": func(f *waitABIFacts) { f[6] = 1 },
		"id-bits": func(f *waitABIFacts) { f[7] = 64 }, "id-sign": func(f *waitABIFacts) { f[8] = 2 }, "enum-bits": func(f *waitABIFacts) { f[9] = 16 }, "enum-sign": func(f *waitABIFacts) { f[10] = 2 },
		"size-zero": func(f *waitABIFacts) { f[11] = 0 }, "size-policy": func(f *waitABIFacts) { f[11] = 65537 },
		"same-interval": func(f *waitABIFacts) { f[15] = f[12] }, "partial-overlap": func(f *waitABIFacts) { f[15] = f[12] + 3 }, "outer-overlap": func(f *waitABIFacts) { f[12] = f[15] + 1 },
		"outside": func(f *waitABIFacts) { f[12] = 256 }, "add-overflow": func(f *waitABIFacts) { f[12] = math.MaxUint32 },
		"pid-selector-overflow": func(f *waitABIFacts) { f[27] = math.MaxUint32 }, "cld-duplicate": func(f *waitABIFacts) { f[28] = f[29] }, "signal-duplicate": func(f *waitABIFacts) { f[34] = f[35] },
		"signal-width": func(f *waitABIFacts) { f[34] = 256 }, "option-duplicate": func(f *waitABIFacts) { f[38] = f[39] }, "option-nonbit": func(f *waitABIFacts) { f[38] = 3 },
		"option-stop-alias": func(f *waitABIFacts) { f[43] = 64 }, "errno-duplicate": func(f *waitABIFacts) { f[45] = f[46] },
		"wrong-stop": func(f *waitABIFacts) { f[50] = f[35] }, "wrong-exit-zero": func(f *waitABIFacts) { f[61] = 256 }, "wrong-exit-seventeen": func(f *waitABIFacts) { f[70] = 0 }, "wrong-kill": func(f *waitABIFacts) { f[81] = f[34] },
	}
	for name, change := range bad {
		t.Run(name, func(t *testing.T) {
			f := good
			change(&f)
			r, e := parseWaitABI(waitABITestBatch(f))
			if e != nil || checkWaitABI(r, f) == nil {
				t.Fatal("unsupported facts promoted or diagnostic discarded")
			}
		})
	}
	for i := 0; i < 5; i++ {
		for _, at := range []int{13 + 3*i, 14 + 3*i} {
			f := good
			f[at]++
			r, e := parseWaitABI(waitABITestBatch(f))
			if e != nil || checkWaitABI(r, f) == nil {
				t.Fatalf("member %d unsupported width/sign", i)
			}
		}
	}
	for i := 28; i < 48; i++ {
		for _, v := range []uint32{0, math.MaxUint32} {
			f := good
			f[i] = v
			r, e := parseWaitABI(waitABITestBatch(f))
			if e != nil || checkWaitABI(r, f) == nil {
				t.Fatalf("constant %d unbounded/absent", i)
			}
		}
	}
	for i := 0; i < 4; i++ {
		for _, offset := range []int{1, 3, 5, 7, 8} {
			f := good
			f[48+9*i+offset] ^= 1
			r, e := parseWaitABI(waitABITestBatch(f))
			if e != nil || checkWaitABI(r, f) == nil {
				t.Fatalf("sample %d false state/core", i)
			}
			f[48+9*i+offset] = 2
			r, e = parseWaitABI(waitABITestBatch(f))
			if e != nil || checkWaitABI(r, f) == nil {
				t.Fatal("nonboolean state")
			}
		}
	}
	// Physical offsets and representable enums are independently supplied.
	for _, mode := range []string{"reordered", "adjacent", "last-byte", "maximum", "signed-id-enum", "zero-selector", "domain-equality", "changed-raw", "irrelevant-decoder"} {
		t.Run(mode, func(t *testing.T) {
			f := good
			switch mode {
			case "reordered":
				f[12], f[15] = f[15], f[12]
			case "adjacent":
				f[15] = 4
			case "last-byte":
				f[24] = 252
			case "maximum":
				f[11] = 65536
				f[24] = 65532
			case "signed-id-enum":
				f[8], f[10] = 1, 1
			case "zero-selector":
				f[27] = 0
			case "domain-equality":
				f[27] = f[28]
				f[45] = f[34]
			case "changed-raw":
				f[48] = math.MaxUint32
			case "irrelevant-decoder":
				f[52] = math.MaxUint32
			}
			r, e := parseWaitABI(waitABITestBatch(f))
			if e != nil || checkWaitABI(r, f) != nil || checkWaitABI(r, good) == nil {
				t.Fatal("independent complete facts ignored/invented host restriction")
			}
			if mode == "last-byte" || mode == "maximum" {
				f[24]++
				r, e = parseWaitABI(waitABITestBatch(f))
				if e != nil || checkWaitABI(r, f) == nil {
					t.Fatal("one-byte escape admitted")
				}
			}
		})
	}
}

func TestWaitABIRejectFramingKeysAndNumbers(t *testing.T) {
	good := string(waitABITestBatch(waitABITestFacts()))
	lines := strings.Split(strings.TrimSuffix(good, "\n"), "\n")
	for name, data := range map[string]string{
		"empty": "", "partial": strings.TrimSuffix(good, "\n"), "duplicate-batch": good + good,
		"blank": "\n" + good, "extra-line": good + lines[0] + "\n", "missing-line": strings.Join(lines[:83], "\n") + "\n",
		"crlf": strings.ReplaceAll(good, "\n", "\r\n"), "nul": strings.Replace(good, "CHAR_BITS", "CHAR\x00BITS", 1),
		"nonascii": strings.Replace(good, "CHAR_BITS", "CHAR_ＢITS", 1), "control": strings.Replace(good, "CHAR_BITS", "CHAR\x01BITS", 1),
		"batch-cap": strings.Repeat("x", 8192) + "\n", "line-cap": strings.Repeat("x", 129) + "\n" + strings.Join(lines[1:], "\n") + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			b := []byte(data)
			before := bytes.Clone(b)
			r, e := parseWaitABI(b)
			if e == nil || !reflect.DeepEqual(r, waitABIRecord{}) || !bytes.Equal(before, b) {
				t.Fatal("bad frame returned result/changed input")
			}
		})
	}
	for i := 0; i < 84; i++ {
		for _, value := range []string{"", "00", "-1", "+1", " 1", "1 ", "1.0", "1e2", "0x1", "4294967296", "18446744073709551615"} {
			changed := append([]string(nil), lines...)
			f := strings.Split(changed[i], "\t")
			f[3] = value
			changed[i] = strings.Join(f, "\t")
			if _, e := parseWaitABI([]byte(strings.Join(changed, "\n") + "\n")); e == nil {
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
				changed[i] = changed[(i+1)%84]
			case "reorder":
				changed[i], changed[(i+1)%84] = changed[(i+1)%84], changed[i]
			}
			if mode != "duplicate" && mode != "reorder" {
				changed[i] = strings.Join(f, "\t")
			}
			if _, e := parseWaitABI([]byte(strings.Join(changed, "\n") + "\n")); e == nil {
				t.Fatalf("fact %d accepted %s", i, mode)
			}
		}
	}
}

func TestWaitABIIsolationAndConcurrency(t *testing.T) {
	seen := map[string]bool{}
	for _, key := range waitABIKeys() {
		if seen[key] {
			t.Fatalf("ambiguous ABI fact name %q", key)
		}
		seen[key] = true
	}
	f := waitABITestFacts()
	d := waitABITestBatch(f)
	a, e := parseWaitABI(d)
	if e != nil {
		t.Fatal(e)
	}
	b, e := parseWaitABI(d)
	if e != nil {
		t.Fatal(e)
	}
	a.Facts[9]++
	if checkWaitABI(a, f) == nil || checkWaitABI(b, f) != nil {
		t.Fatal("facts shared/modified data admitted")
	}
	keys := waitABIKeys()
	keys[0] = "REPLACED"
	if waitABIKeys()[0] != "CHAR_BITS" {
		t.Fatal("mutable key table escaped")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				r, e := parseWaitABI(d)
				if e != nil || checkWaitABI(r, f) != nil {
					t.Error("concurrent read/check failed")
					return
				}
			}
		}()
	}
	wg.Wait()
	if !bytes.Equal(d, waitABITestBatch(f)) {
		t.Fatal("shared original mutated")
	}
}

func FuzzWaitABI(f *testing.F) {
	f.Add(waitABITestBatch(waitABITestFacts()))
	f.Add([]byte("NV_STOP_WAIT_ABI\t1\tCHAR_BITS\t8\n"))
	for _, fill := range []uint32{0, math.MaxUint32} {
		var values waitABIFacts
		for i := range values {
			values[i] = fill
		}
		f.Add(waitABITestBatch(values))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		before := bytes.Clone(data)
		r, e := parseWaitABI(data)
		if !bytes.Equal(before, data) {
			t.Fatal("input mutated")
		}
		if e != nil {
			if !reflect.DeepEqual(r, waitABIRecord{}) {
				t.Fatal("invalid input returned result")
			}
			return
		}
		if r.Record != string(data) {
			t.Fatal("original lost")
		}
		a, e := parseWaitABI([]byte(r.Record))
		if e != nil || !reflect.DeepEqual(r, a) {
			t.Fatal("reparse changed facts")
		}
		if (checkWaitABI(r, r.Facts) == nil) != validWaitABIFacts(r.Facts) {
			t.Fatal("unsupported profile promoted/supported profile lost")
		}
		r.Facts[9]++
		if checkWaitABI(r, r.Facts) == nil {
			t.Fatal("changed decoded facts accepted")
		}
	})
}

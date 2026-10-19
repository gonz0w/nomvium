// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"unsafe"
)

func TestCOwnerHistoryRowComparisonNoConcat(t *testing.T) {
	data, summary := coTestSeed()
	b := coTestBinding()
	h, err := parseCOwnerHistory(data, b)
	if err != nil || !cOwnerRowsMatchOriginal(h) {
		t.Fatal("seed", err)
	}
	if n := testing.AllocsPerRun(20, func() {
		if !cOwnerRowsMatchOriginal(h) {
			panic("valid row differs")
		}
	}); n != 0 {
		t.Fatal("comparison allocated reconstruction scratch", n)
	}
	for row := range h.Steps {
		for field := range h.Steps[row].Fields {
			old := h.Steps[row].Fields[field]
			h.Steps[row].Fields[field] = old + "X"
			if cOwnerRowsMatchOriginal(h) || checkCOwnerHistory(h, summary, b, coTestABI) == nil {
				t.Fatal("mutated field accepted", row, field)
			}
			h.Steps[row].Fields[field] = old
		}
	}
	old := h.Steps[0].Fields[0]
	h.Steps[0].Fields[0] = strings.Repeat("x", cOwnerHistoryMax+1)
	if n := testing.AllocsPerRun(20, func() {
		if cOwnerRowsMatchOriginal(h) {
			panic("oversized modeled field accepted")
		}
	}); n != 0 {
		t.Fatal("oversized field allocated concatenation scratch", n)
	}
	h.Steps[0].Fields[0] = old
	t.Log("row comparison:0 allocations/run for valid and oversized modeled field; scoped helper measurement, not total parser/heap bound")
}

func TestCOwnerHistoryRowComparisonFramingAndLifetime(t *testing.T) {
	data, summary := coTestSeed()
	b := coTestBinding()
	h, err := parseCOwnerHistory(data, b)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(h.original)
	data[0] = 'X'
	if !bytes.Equal(h.original, original) || !cOwnerRowsMatchOriginal(h) || checkCOwnerHistory(h, summary, b, coTestABI) != nil {
		t.Fatal("parser retained caller backing")
	}
	for _, mode := range []string{"missing-step", "extra-step", "missing-newline", "extra-newline", "tab", "begin", "end"} {
		copy := h
		copy.Steps = append([]cOwnerStep(nil), h.Steps...)
		copy.original = bytes.Clone(h.original)
		switch mode {
		case "missing-step":
			copy.Steps = copy.Steps[:len(copy.Steps)-1]
		case "extra-step":
			copy.Steps = append(copy.Steps, copy.Steps[0])
		case "missing-newline":
			copy.original = copy.original[:len(copy.original)-1]
		case "extra-newline":
			copy.original = append(copy.original, '\n')
		case "tab":
			copy.original[bytes.IndexByte(copy.original, '\n')+len("NV_C_OWNER_STEP")] = ' '
		case "begin":
			copy.original[0] = 'X'
		case "end":
			copy.original[bytes.LastIndex(copy.original, []byte("NV_C_OWNER_END"))] = 'X'
		}
		if checkCOwnerHistory(copy, summary, b, coTestABI) == nil {
			t.Fatal("framing/header/end mutation accepted", mode)
		}
	}
	// Mutating the retained original cannot mutate the independently owned
	// immutable backing of parsed field strings, or silently become accepted.
	at := bytes.Index(h.original, []byte("NV_C_OWNER_STEP"))
	h.original[at] = 'X'
	if h.Steps[0].Fields[0] != "NV_C_OWNER_STEP" || cOwnerRowsMatchOriginal(h) {
		t.Fatal("field backing aliases mutable original")
	}
}

func coHistoryCapacityFixture(rows int) []byte {
	b := coTestBinding()
	var out strings.Builder
	fmt.Fprintf(&out, "%s\t1000000\t1001000000\n", b.header())
	for i := 1; i <= rows; i++ {
		fmt.Fprintf(&out, "NV_C_OWNER_STEP\t1\t%d\t1\t0", i)
		for j := 5; j < 28; j++ {
			out.WriteString("\t-")
		}
		out.WriteByte('\n')
	}
	fmt.Fprintf(&out, "NV_C_OWNER_END\t1\t%d\t%d\t%d\t0\t%d\t-\t0\t1\t1\t0\n", b.Outer, b.Ordinal, rows, rows)
	return []byte(out.String())
}

func TestCOwnerHistoryExactRowCapacityAndFailure(t *testing.T) {
	data := coHistoryCapacityFixture(cOwnerRowsMax)
	h, err := parseCOwnerHistory(data, coTestBinding())
	if err != nil || len(h.Steps) != cOwnerRowsMax || cap(h.Steps) != cOwnerRowsMax || !cOwnerRowsMatchOriginal(h) {
		t.Fatal("exact row cap", len(h.Steps), cap(h.Steps), err)
	}
	if len(data) > cOwnerHistoryMax {
		t.Fatal("fixture exceeded byte bound")
	}
	t.Logf("step_capacity=%d step_value_bytes=%d logical_step_storage=%d original_bytes=%d; allocation size classes/GC/other objects excluded", cap(h.Steps), unsafe.Sizeof(cOwnerStep{}), uintptr(cap(h.Steps))*unsafe.Sizeof(cOwnerStep{}), len(h.original))
	if _, err := parseCOwnerHistory(coHistoryCapacityFixture(cOwnerRowsMax+1), coTestBinding()); err == nil {
		t.Fatal("row overflow accepted")
	}
	// A valid header and maximum row count reserve full step capacity before
	// this early invalid row is discovered. Failure exposes no partial history;
	// do not claim preallocation lowers memory for every malformed input.
	bad := bytes.Clone(data)
	bad[bytes.Index(bad, []byte("NV_C_OWNER_STEP"))] = 'X'
	failed, err := parseCOwnerHistory(bad, coTestBinding())
	if err == nil || failed.original != nil || failed.Steps != nil {
		t.Fatal("malformed input exposed partial parsed state", err)
	}
}

func TestCOwnerHistoryFixedFieldShapes(t *testing.T) {
	for _, n := range []int{12, 28} {
		base := strings.Repeat("x\t", n-1) + "x"
		for _, line := range []string{base, "\t" + base, base + "\t", strings.Replace(base, "\t", "", 1), strings.Repeat("\t", n-1)} {
			fields := make([]string, n)
			want := strings.Split(line, "\t")
			ok := splitCOwnerFields(line, fields)
			if ok != (len(want) == n) || ok && !equalCOwnerFields(fields, want) {
				t.Fatal("fixed grammar token shape changed", n, line)
			}
		}
	}
}

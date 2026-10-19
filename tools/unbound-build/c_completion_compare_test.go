// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"testing"
)

// This independently specified Go model uses the existing hand-authored history
// seed, not the C encoder or a parsed packet, to state expected report values.
// File lengths, source/ABI/clock facts are synthetic; no native admission follows.
func cCompletionComparisonModel(t *testing.T) (cCompletionPacket, cOwnerCompletionSpec, cOwnerBinding, cOwnerHistory, []byte, cOwnerQualificationFacts) {
	t.Helper()
	s := coInventoryModelSpecs(t)[0]
	s.ABI.Killed, s.ABI.Dumped, s.ABI.ECHILD = 2, 3, 10
	b := s.Binding
	b.Outer = 456
	history, summary := coQualificationSeed(b)
	h, err := parseCOwnerHistory(history, b)
	if err != nil {
		t.Fatal(err)
	}
	q := coQualificationTestFacts()
	q.Owner = s.ABI
	if _, err := checkCOwnerQualification(h, summary, b, q); err != nil {
		t.Fatal(err)
	}
	c := s.Bootstrap.Expected
	original, err := c.marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := cCompletionPacket{OriginalLength: len(original), LastLength: len(original), SummaryLength: len(summary)}
	copy(p.Original[:], original)
	copy(p.Last[:], original)
	copy(p.Summary[:], summary)
	p.Numbers[0] = [29]uint64{1, 0, uint64(len(original)), uint64(len(original)), 0, uint64(len(summary))}
	p.Numbers[1] = [29]uint64{456, 1, 1, 1, 0, 2, 1001000000, 1000000, 20, 1, 2, 3, 19, 4, 35, 10, 3, cCompletionSigned(-5), 16384, 3, 0, 0, 1, 2}
	p.Numbers[2] = [29]uint64{3, 1, 1, uint64(c.Parent), 0, 1, 1, 0, c.ExecEnd, c.StageEnd}
	p.Digests = [13][65]byte{cCompletionDigest(b.Artifact), cCompletionDigest(b.Vector), cCompletionDigest(b.Input),
		cCompletionDigest(c.Image), cCompletionDigest(c.Source), cCompletionDigest(c.Vector), cCompletionDigest(c.Inputs),
		cCompletionDigest(c.Namespace), cCompletionDigest(c.ABI), cCompletionDigest(c.VM), cCompletionDigest(s.Bootstrap.SourceFile),
		cCompletionDigest(c.Image), cCompletionDigest(s.Bootstrap.SourceFile)}
	p.Numbers[3] = [29]uint64{123, 0, 0, 1, 1, 0, 1, 5, 13, 13, 13, uint64(len(history)), 29000000, 2025000000, 1, 1, 1, 1, 1}
	p.Numbers[4] = [29]uint64{1, 0, 99, 0, 0, 1, 123, 20, 1, 0, 0, 0}
	p.Numbers[5] = [29]uint64{1, 0, 99}
	p.Numbers[6] = [29]uint64{1, 123, 99, 1, 1}
	p.Numbers[7] = [29]uint64{1, cCompletionSigned(-1), 3}
	p.Numbers[8] = [29]uint64{1, cCompletionSigned(-1), 3}
	// One initial verification plus two guards for each of operations 1..9.
	// Each cycle hashes source17 bytes and image131073 bytes in 128KiB chunks.
	p.Numbers[9] = [29]uint64{1, 1, 0, 0, 1, 1, 99, 1, 0, 99, 1, 12, 99, 1, 1, 12, 0, 99, 131072, 1, 1, 57, 19 * (17 + 131073),
		uint64(len(original)), uint64(len(original)), uint64(len(original)), uint64(len(original)), uint64(len(original))}
	return p, s, b, h, original, q
}

func TestCCompletionIndependentSnapshotComparison(t *testing.T) {
	p, s, b, h, original, q := cCompletionComparisonModel(t)
	check := func(p cCompletionPacket, s cOwnerCompletionSpec, h cOwnerHistory) error {
		return compareCCompletionPacket(p, s, b, h, original, original, 17, 131073, &q)
	}
	if err := check(p, s, h); err != nil {
		t.Fatal(err)
	}
	encoded, err := p.marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := parseCCompletionPacket(encoded)
	if err != nil || decoded != p || check(decoded, s, h) != nil {
		t.Fatal("checked snapshot changed in transport", err)
	}
	for row, indices := range map[int][]int{
		0: {0, 1, 2, 3, 4, 5}, 1: {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23},
		2: {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, 3: {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18},
		4: {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28},
		5: {0, 1, 2}, 6: {0, 1, 2, 3, 4}, 7: {0, 1, 2}, 8: {0, 1, 2},
		9: {0, 1, 2, 3, 4, 5, 7, 8, 10, 11, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27},
	} {
		for _, column := range indices {
			changed := p
			changed.Numbers[row][column] ^= 1
			if check(changed, s, h) == nil {
				t.Fatalf("changed row=%d field=%d accepted", row, column)
			}
		}
	}
	for i := range p.Digests {
		changed := p
		changed.Digests[i][64] ^= 1
		if check(changed, s, h) == nil {
			t.Fatal("fixed-array tail ignored", i)
		}
	}
	for _, which := range []string{"original", "last", "summary", "deadline"} {
		changed := p
		switch which {
		case "original":
			changed.Original[0] ^= 1
		case "last":
			changed.Last[0] ^= 1
		case "summary":
			changed.Summary[0] ^= 1
		case "deadline":
			changed.Numbers[3][13] = 0
		}
		if check(changed, s, h) == nil {
			t.Fatal("changed independent bytes/bound accepted", which)
		}
	}
	for _, field := range []int{6, 9, 12, 17} {
		changed := p
		changed.Numbers[9][field] = cCompletionSigned(-1)
		if check(changed, s, h) != nil {
			t.Fatal("success errno was interpreted as failure")
		}
	}
	missing := s
	missing.ABI.Killed = 0
	if check(p, missing, h) == nil {
		t.Fatal("missing independent native constant learned from packet")
	}
	changedHistory := h
	changedHistory.original = bytes.Clone(h.original)
	changedHistory.original[0] = 'X'
	if check(p, s, changedHistory) == nil {
		t.Fatal("mutated original history trusted")
	}
}

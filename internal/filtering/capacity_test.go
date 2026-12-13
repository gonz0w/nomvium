// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestFeedChunkDeclarations(t *testing.T) {
	p := Policy{Sources: []Source{{"one", "domains"}, {"two", "domains"}}}
	for _, tc := range []struct {
		name        string
		names, rows uint64
		size        int64
	}{
		{"names", 250001, 2, 14},
		{"single-row", 131073, 1, 64},
		{"full-bytes", 40001, 40000, 8 << 20},
		{"six-spare-bytes", 40001, 40000, 8<<20 - 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			single := Policy{Sources: p.Sources[:1]}
			m := Manifest{
				Sources: []Receipt{{single.Sources[0], MaxSourceBytes, strings.Repeat("1", 64), tc.names - 1}},
				Runs:    []RunReceipt{{tc.size, strings.Repeat("3", 64), tc.rows}},
			}
			if err := single.ValidateManifest(m); err != nil {
				t.Fatal("exact capacity declaration refused", err)
			}
			m.Sources[0].Names++
			var catalog, rpz bytes.Buffer
			unread := unexpectedFilterRead{t}
			if c, err := Compile(single, m, []io.Reader{unread}, unread, &catalog, &rpz, 1); err == nil ||
				c != (Candidate{}) || catalog.Len()+rpz.Len() != 0 {
				t.Fatal("impossible chunk reached compilation")
			}
		})
	}
	receipts := []Receipt{
		{p.Sources[0], MaxSourceBytes, strings.Repeat("1", 64), 1000000},
		{p.Sources[1], MaxSourceBytes, strings.Repeat("2", 64), 1000000},
	}
	if err := p.ValidateReceipts(receipts); err != nil {
		t.Fatal("exact eight-chunk receipt refused", err)
	}
	receipts[1].Names++
	if p.ValidateReceipts(receipts) == nil {
		t.Fatal("accepted more than eight chunks of raw names")
	}
}

func TestFeedChunkDuplicates(t *testing.T) {
	// This row takes exactly 64 bytes before compaction. One run holds
	// 131072 copies. A second source cannot lend its run to the first.
	long := strings.Repeat("a", 58) + ".b"
	const copies = 131072
	p := Policy{Sources: []Source{{"one", "domains"}, {"two", "domains"}}}
	for _, tc := range []struct {
		name   string
		extra  uint64
		second string
		valid  bool
	}{
		{"exact", 0, "z.b.\t1\n", true},
		{"overflow", 1, "z.b.\t1\n", false},
		{"cross-run", 1, long + ".\t0\nz.b.\t1\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Manifest{Sources: []Receipt{
				{p.Sources[0], MaxSourceBytes, strings.Repeat("1", 64), copies + tc.extra},
				{p.Sources[1], 3, strings.Repeat("2", 64), 1},
			}}
			var readers []io.Reader
			for _, wire := range []string{long + ".\t0\n", tc.second} {
				a := testArtifact(wire)
				m.Runs = append(m.Runs, RunReceipt{a.Bytes, a.SHA256, uint64(strings.Count(wire, "\n"))})
				readers = append(readers, strings.NewReader(wire))
			}
			c, err := Compile(p, m, readers, strings.NewReader(""), io.Discard, io.Discard, 1)
			if tc.valid {
				if err != nil || c.Records != 2 {
					t.Fatalf("valid duplicate count rejected: %+v %v", c, err)
				}
			} else if err == nil || c != (Candidate{}) {
				t.Fatal("impossible duplicates borrowed a different source's chunk")
			}
		})
	}
}

func TestFeedChunkSharedCapacity(t *testing.T) {
	// Both sources fit individually, but all copies share the same run.
	name := strings.Repeat("a", 58) + ".b."
	wire := name + "\t0\n" + name + "\t1\n"
	a := testArtifact(wire)
	p := Policy{Sources: []Source{{"one", "domains"}, {"two", "domains"}}}
	m := Manifest{
		Sources: []Receipt{
			{p.Sources[0], MaxSourceBytes, strings.Repeat("1", 64), 65536},
			{p.Sources[1], MaxSourceBytes, strings.Repeat("2", 64), 65536},
		},
		Runs: []RunReceipt{{a.Bytes, a.SHA256, 2}},
	}
	compile := func() (Candidate, error) {
		return Compile(p, m, []io.Reader{strings.NewReader(wire)}, strings.NewReader(""), io.Discard, io.Discard, 1)
	}
	if c, err := compile(); err != nil || c.Records != 1 {
		t.Fatalf("exact shared capacity refused: %+v %v", c, err)
	}
	m.Sources[1].Names++
	if c, err := compile(); err == nil || c != (Candidate{}) {
		t.Fatal("both sources claimed the same free space")
	}
}

func TestRetainedChunkCapacity(t *testing.T) {
	long := strings.Repeat("a", 58) + ".b"
	catalog := CatalogHeader + long + ".\tff\tfeed\n"
	var p Policy
	var receipts []Receipt
	for i := range 8 {
		source := Source{string(rune('a' + i)), "domains"}
		p.Sources = append(p.Sources, source)
		receipts = append(receipts, Receipt{source, 8 << 20, strings.Repeat("1", 64), 131072})
	}
	compile := func() (Candidate, error) {
		return CompileRetained(p, receipts, testArtifact(catalog), strings.NewReader(catalog),
			strings.NewReader(""), io.Discard, io.Discard, 1)
	}
	if c, err := compile(); err != nil || c.Records != 1 {
		t.Fatalf("exact retained chunk budget refused: %+v %v", c, err)
	}
	receipts[7].Names++
	if c, err := compile(); err == nil || c != (Candidate{}) {
		t.Fatal("retained duplicates exceeded all eight chunks")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Construct the expected catalog independently of the row encoder. Mask
// zero belongs to a manual-only row. Every other combination comes from
// the actual sorted merge across eight enrolled sources.
func TestPolicyRowProvenance(t *testing.T) {
	var raw [MaxSources]strings.Builder
	var want, triggers strings.Builder
	want.WriteString(CatalogHeader)
	const manual = "n000.example.\tblock\n"
	want.WriteString("n000.example.\t00\tmanual\n")
	triggers.WriteString(filterTestRPZHeader + "n000.example CNAME .\n")
	for mask := 1; mask <= 255; mask++ {
		name := fmt.Sprintf("n%03d.example", mask)
		for i := range raw {
			if mask&(1<<i) != 0 {
				raw[i].WriteString(name + "\n")
			}
		}
		fmt.Fprintf(&want, "%s.\t%02x\tfeed\n", name, mask)
		triggers.WriteString(name + " CNAME .\n")
	}
	var p Policy
	var inputs []Input
	for i := range raw {
		s := Source{fmt.Sprintf("source-%d", i), "domains"}
		p.Sources = append(p.Sources, s)
		inputs = append(inputs, Input{s, strings.NewReader(raw[i].String())})
	}
	m, runs := prepareTest(t, inputs)
	var catalog, rpz bytes.Buffer
	c, err := Compile(p, m, runs, strings.NewReader(manual), &catalog, &rpz, 123)
	if err != nil || c.Records != 256 || catalog.String() != want.String() || rpz.String() != triggers.String() {
		t.Fatalf("unexpected fresh policy: %+v %v", c, err)
	}
	replay := func(current string) (Candidate, error) {
		return CompileRetained(p, m.Sources, testArtifact(current), strings.NewReader(current),
			strings.NewReader(manual), io.Discard, io.Discard, 123)
	}
	if got, err := replay(want.String()); err != nil || got != c {
		t.Fatalf("retained provenance changed: %+v %v", got, err)
	}
	for _, bad := range []string{"", "f", "0ff", "FF", "fF", "Ff", "fg", "gf", "-1", "+f", "f ", "ff\tfeed", "00"} {
		current := strings.Replace(want.String(), "\tff\t", "\t"+bad+"\t", 1)
		if got, err := replay(current); err != ErrInput || got != (Candidate{}) {
			t.Errorf("accepted invalid feed mask %q: %+v %v", bad, got, err)
		}
	}
}

func TestPolicyRowLimits(t *testing.T) {
	const row = "ads.example.\taf\tprotected\n"
	for split := 1; split < len(row); split++ {
		var dst bytes.Buffer
		w := newArtifact(&dst)
		prefix := strings.Repeat("p", fileBlockBytes-split)
		if err := w.put(prefix); err != nil {
			t.Fatal(err)
		}
		// Simulate earlier full blocks at the byte limit. The first
		// field may fit while the final LF exceeds the remaining space.
		before := int64(MaxArtifactBytes - len(row) + 1)
		w.size = before
		if err := w.catalogRow("ads.example.", 0xaf, "protected"); err != ErrLimit ||
			w.size != before || dst.Len() != 0 || w.writer.Buffered() != len(prefix) {
			t.Fatalf("partial oversized row at split %d: %v", split, err)
		}
		w.size--
		if err := w.catalogRow("ads.example.", 0xaf, "protected"); err != nil {
			t.Fatal(err)
		}
		a, err := w.finish()
		if err != nil || a.Bytes != MaxArtifactBytes || dst.String() != prefix+row || a.SHA256 != testArtifact(prefix+row).SHA256 {
			t.Fatalf("exact fit at split %d: %+v %v", split, a, err)
		}
	}
}

func TestPolicyRowAllocations(t *testing.T) {
	const rows = 1024
	p := Policy{Sources: []Source{{"one", "domains"}}}
	var run, catalog bytes.Buffer
	m, err := Prepare([]Input{{p.Sources[0], &generatedNames{end: rows}}}, [MaxSources]io.Writer{&run})
	if err != nil {
		t.Fatal(err)
	}
	fresh := func(out io.Writer) (Candidate, error) {
		return Compile(p, m, []io.Reader{bytes.NewReader(run.Bytes())}, strings.NewReader(""), out, io.Discard, 123)
	}
	want, err := fresh(&catalog)
	if err != nil || want.Records != rows {
		t.Fatalf("invalid fixture: %+v %v", want, err)
	}
	for _, mode := range []string{"fresh", "retained"} {
		cost := testing.AllocsPerRun(3, func() {
			var got Candidate
			var err error
			if mode == "fresh" {
				got, err = fresh(io.Discard)
			} else {
				got, err = CompileRetained(p, m.Sources, want.Catalog, bytes.NewReader(catalog.Bytes()),
					strings.NewReader(""), io.Discard, io.Discard, 123)
			}
			if err != nil || got != want {
				t.Fatalf("%s policy changed: %+v %v", mode, got, err)
			}
		})
		t.Logf("%s: %.0f allocations for %d rows", mode, cost, rows)
		// Allow input line ownership, validation and fixed stream setup,
		// without paying for formatted output strings on every row.
		if cost > 4*rows {
			t.Errorf("%s policy exceeded allocation budget", mode)
		}
	}
}

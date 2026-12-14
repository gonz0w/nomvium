// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestHostsPreambleProvenance(t *testing.T) {
	const alias = "localhost.localdomain."
	const hosts = ":: LOCALHOST.Localdomain. x.localhost.localdomain\n"
	const domains = "localhost.localdomain\n"
	p := Policy{Sources: []Source{{"one", "domains"}, {"two", "hosts"}}}
	m, runs := prepareTest(t, []Input{
		{p.Sources[0], strings.NewReader(domains)},
		{p.Sources[1], strings.NewReader(hosts)},
	})
	if m.Sources[1] != retainedReceipt(p.Sources[1], hosts, 1) {
		t.Fatal("preamble must contribute raw bytes but no name")
	}
	const valid = CatalogHeader + "localhost.localdomain.\t01\tfeed\nx.localhost.localdomain.\t02\tfeed\n"
	var catalog bytes.Buffer
	c, err := Compile(p, m, runs, strings.NewReader(""), &catalog, io.Discard, 1)
	if err != nil || c.Records != 2 || catalog.String() != valid {
		t.Fatalf("wrong exact alias or descendant provenance: %q %v", catalog.String(), err)
	}
	if got, err := CompileRetained(p, m.Sources, c.Catalog, strings.NewReader(valid), strings.NewReader(""), io.Discard, io.Discard, 1); err != nil || got != c {
		t.Fatalf("valid replay changed: %+v %v", got, err)
	}

	// Both sources now claim the same alias. Counts, byte allowances and
	// hashes fit, but a hosts source cannot have emitted the second row.
	const wire = "localhost.localdomain.\t0\nlocalhost.localdomain.\t1\n"
	a := testArtifact(wire)
	m.Runs = []RunReceipt{{a.Bytes, a.SHA256, 2}}
	if err := p.ValidateManifest(m); err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"feed", "manual", "except", "protected"} {
		t.Run(reason, func(t *testing.T) {
			policy := p
			manual := ""
			switch reason {
			case "manual":
				manual = alias + "\tblock\n"
			case "except":
				manual = alias + "\texcept\n"
			case "protected":
				policy.ProtectedNames = []string{alias}
			}
			if got, err := Compile(policy, m, []io.Reader{strings.NewReader(wire)}, strings.NewReader(manual), io.Discard, io.Discard, 1); err != ErrInput || got != (Candidate{}) {
				t.Error("accepted reserved hosts alias from run")
			}
			current := CatalogHeader + alias + "\t03\t" + reason + "\n"
			if got, err := CompileRetained(policy, m.Sources, testArtifact(current), strings.NewReader(current), strings.NewReader(manual), io.Discard, io.Discard, 1); err != ErrInput || got != (Candidate{}) {
				t.Error("accepted reserved hosts bit on replay")
			}
		})
	}

	// A trusted manual-only block remains independent of hosts preambles.
	p.Sources = p.Sources[1:]
	m, runs = prepareTest(t, []Input{{p.Sources[0], strings.NewReader(hosts)}})
	catalog.Reset()
	manual := alias + "\tblock\n"
	c, err = Compile(p, m, runs, strings.NewReader(manual), &catalog, io.Discard, 1)
	if err != nil || c.Records != 2 || catalog.String() != CatalogHeader+alias+"\t00\tmanual\nx.localhost.localdomain.\t01\tfeed\n" {
		t.Fatalf("manual-only name changed: %q %v", catalog.String(), err)
	}
	if got, err := CompileRetained(p, m.Sources, c.Catalog, &catalog, strings.NewReader(""), io.Discard, io.Discard, 2); err != nil || got.Records != 1 {
		t.Fatalf("manual removal failed: %+v %v", got, err)
	}
}

func TestFeedLineReuse(t *testing.T) {
	// A full CRLF line followed by shorter, empty and reserved-only
	// lines must not leak earlier names into the next line or source.
	full := "::" + strings.Repeat(" a.b", 254) + " C.D\r\n"
	if len(full) != MaxLine {
		t.Fatal("fixture does not fill the physical line")
	}
	hosts := full + "::1 LOCALHOST.\tIP6-LOOPBACK\n# heading\n \t\n127.0.0.1\tx.y.\ta.b"
	domains := "X.Y\r\n##\n9.8.7.256\n1.2.3.example."
	p := Policy{Sources: []Source{{"one", "hosts"}, {"two", "domains"}}}
	m, runs := prepareTest(t, []Input{
		{p.Sources[0], strings.NewReader(hosts)},
		{p.Sources[1], strings.NewReader(domains)},
	})
	const wire = "1.2.3.example.\t1\n9.8.7.256.\t1\na.b.\t0\nc.d.\t0\nx.y.\t0\nx.y.\t1\n"
	a := testArtifact(wire)
	if len(m.Sources) != 2 || m.Sources[0] != retainedReceipt(p.Sources[0], hosts, 257) ||
		m.Sources[1] != retainedReceipt(p.Sources[1], domains, 3) ||
		len(m.Runs) != 1 || m.Runs[0] != (RunReceipt{a.Bytes, a.SHA256, 6}) {
		t.Fatalf("wrong source or run receipts: %+v", m)
	}
	var catalog bytes.Buffer
	c, err := Compile(p, m, runs, strings.NewReader(""), &catalog, io.Discard, 1)
	if err != nil || c.Records != 5 || !strings.HasSuffix(catalog.String(), "x.y.\t03\tfeed\n") {
		t.Fatalf("lost shared name: %+v %v", c, err)
	}
}

func TestFeedLineAddressBoundaries(t *testing.T) {
	for _, raw := range []string{"0.0.0.0", "255.255.255.255.", "192.0.2.1", "::1", "::ffff:192.0.2.1"} {
		if _, err := Name(raw); err != ErrInput {
			t.Errorf("accepted address %q", raw)
		}
	}
	for _, raw := range []string{"1.2.3", "1.2.3.4.example", "a.2.3.4", "1.2.3.256", "1.2.3.4a"} {
		if name, err := Name(raw); err != nil || name != raw+"." {
			t.Errorf("changed ordinary name %q: %q %v", raw, name, err)
		}
	}
}

func TestFeedLineBeforeChunkFlush(t *testing.T) {
	// The first alias would force a flush if we queued each field
	// before checking the rest of the line.
	prefix := strings.Repeat("::"+strings.Repeat(" a.b", 250)+"\n", chunkRecords/250)
	for _, last := range []string{":: c.d e.f bad..name", ":: c.d e.f 192.0.2.1.", ":: c.d e.f ::1", "::"} {
		var out bytes.Buffer
		m, err := Prepare([]Input{{Source{"one", "hosts"}, io.MultiReader(strings.NewReader(prefix), strings.NewReader(last))}},
			[MaxSources]io.Writer{&out})
		if err != ErrInput || out.Len() != 0 || len(m.Sources)+len(m.Runs) != 0 {
			t.Fatalf("invalid line %q advanced the sort: writes=%d err=%v", last, out.Len(), err)
		}
	}
}

func feedLineFixture(format string, count int) string {
	var raw strings.Builder
	for i := range count {
		if format == "hosts" {
			raw.WriteString("0.0.0.0\t")
		}
		fmt.Fprintf(&raw, "ads-%06d.example.test\n", i)
	}
	return raw.String()
}

func TestFeedLineAllocations(t *testing.T) {
	const count = 1024
	for _, format := range []string{"domains", "hosts"} {
		source := Source{"one", format}
		raw := feedLineFixture(format, count)
		want := retainedReceipt(source, raw, count)
		cost := testing.AllocsPerRun(3, func() {
			m, err := Prepare([]Input{{source, strings.NewReader(raw)}}, [MaxSources]io.Writer{io.Discard})
			if err != nil || len(m.Sources) != 1 || m.Sources[0] != want || len(m.Runs) != 1 || m.Runs[0].Rows != count {
				t.Fatalf("invalid %s preparation: %+v %v", format, m, err)
			}
		})
		t.Logf("%s: %.0f allocations for %d names", format, cost, count)
		// Allow the line, absolute name and sort row, plus fixed setup.
		if cost > 3*count+128 {
			t.Errorf("%s allocated extra temporary objects per line", format)
		}
	}
}

func BenchmarkFeedLines(b *testing.B) {
	const count = 4096
	for _, format := range []string{"domains", "hosts"} {
		b.Run(format, func(b *testing.B) {
			source := Source{"one", format}
			raw := feedLineFixture(format, count)
			b.ReportAllocs()
			for b.Loop() {
				m, err := Prepare([]Input{{source, strings.NewReader(raw)}}, [MaxSources]io.Writer{io.Discard})
				if err != nil || len(m.Runs) != 1 || m.Runs[0].Rows != count {
					b.Fatal("invalid preparation", err)
				}
			}
		})
	}
}

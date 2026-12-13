// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestFilterProtectionBoundaries(t *testing.T) {
	p := Policy{
		Sources:           []Source{{"one", "domains"}, {"two", "domains"}},
		ProtectedSuffixes: []string{"private.example.", "nested.private.example.", "lan.", "lan."},
		ProtectedNames:    []string{"ns.example.", "private.example.", "ns.example."},
	}
	const feed = "PRIVATE.EXAMPLE.\na.nested.private.example\na.notprivate.example\nchild.ns.example\n" +
		"host.lan\nhost.notlan\nns.example\nprivate.example.other\nx.arpa\nx.local\nx.localhost\n"
	const manual = "a.nested.private.example.\texcept\nhost.lan.\tblock\nmanual.private.example.\tblock\nns.example.\tblock\n"
	m, runs := prepareTest(t, []Input{
		{p.Sources[0], strings.NewReader(feed)},
		{p.Sources[1], strings.NewReader("ns.example\nprivate.example\n")},
	})
	const want = CatalogHeader +
		"a.nested.private.example.\t01\tprotected\n" +
		"a.notprivate.example.\t01\tfeed\n" +
		"child.ns.example.\t01\tfeed\n" +
		"host.lan.\t01\tprotected\n" +
		"host.notlan.\t01\tfeed\n" +
		"manual.private.example.\t00\tprotected\n" +
		"ns.example.\t03\tprotected\n" +
		"private.example.\t03\tprotected\n" +
		"private.example.other.\t01\tfeed\n" +
		"x.arpa.\t01\tprotected\n" +
		"x.local.\t01\tprotected\n" +
		"x.localhost.\t01\tprotected\n"
	const triggers = "a.notprivate.example CNAME .\nchild.ns.example CNAME .\nhost.notlan CNAME .\nprivate.example.other CNAME .\n"
	var catalog, rpz bytes.Buffer
	c, err := Compile(p, m, runs, strings.NewReader(manual), &catalog, &rpz, 123)
	if err != nil || c.Records != 4 || catalog.String() != want || rpz.String() != filterTestRPZHeader+triggers {
		t.Fatalf("wrong protection or provenance: %v\n%s%s", err, catalog.String(), rpz.String())
	}
	replay := func() (Candidate, error) {
		return CompileRetained(p, m.Sources, c.Catalog, bytes.NewReader(catalog.Bytes()),
			strings.NewReader(manual), io.Discard, io.Discard, 123)
	}
	if got, err := replay(); err != nil || got != c {
		t.Fatalf("retained protection differs: %+v %v", got, err)
	}
	// A separate compilation must use its own current policy. Exact names
	// never confer protection on their children.
	p.ProtectedNames = []string{"ns.example.", "child.ns.example."}
	if got, err := replay(); err != nil || got.Records != 3 || got.Catalog != testArtifact(strings.Replace(want,
		"child.ns.example.\t01\tfeed", "child.ns.example.\t01\tprotected", 1)) {
		t.Fatalf("retained protection was stale: %+v %v", got, err)
	}
}

func protectionPolicy(entries int) Policy {
	p := Policy{Sources: []Source{{"one", "domains"}}}
	for i := range entries {
		p.ProtectedSuffixes = append(p.ProtectedSuffixes, fmt.Sprintf("private-%03d.department.branch.example.", i))
		p.ProtectedNames = append(p.ProtectedNames, fmt.Sprintf("ns-%03d.department.branch.example.", i))
	}
	return p
}

func TestFilterProtectionLimits(t *testing.T) {
	p := protectionPolicy(256)
	p.ProtectedSuffixes[255] = "x."
	// The longest legal dotted presentation has 127 single-byte labels.
	deep := strings.Repeat("x.", 127)
	exact := p.ProtectedNames[255]
	m, runs := prepareTest(t, []Input{{p.Sources[0], strings.NewReader(deep + "\n" + exact + "\n")}})
	var out bytes.Buffer
	c, err := Compile(p, m, runs, strings.NewReader(""), &out, io.Discard, 1)
	if err != nil || c.Records != 0 || out.String() != CatalogHeader+exact+"\t01\tprotected\n"+deep+"\t01\tprotected\n" {
		t.Fatalf("last policy entries lost: %+v %v", c, err)
	}
	for _, names := range []bool{false, true} {
		over := p
		if names {
			over.ProtectedNames = append(over.ProtectedNames, exact)
		} else {
			over.ProtectedSuffixes = append(over.ProtectedSuffixes, "x.")
		}
		unread := unexpectedFilterRead{t}
		if got, err := Compile(over, m, []io.Reader{unread}, unread, io.Discard, io.Discard, 1); err != ErrInput || got != (Candidate{}) {
			t.Fatal("duplicate entry bypassed policy limit")
		}
	}
}

// Compare identical nonmatching rows with and without a large root policy.
// Allow setup work per rule, but not an allocation per rule per row.
func TestFilterProtectionAllocations(t *testing.T) {
	const rows = 1024
	p := protectionPolicy(128)
	var run bytes.Buffer
	m, err := Prepare([]Input{{p.Sources[0], &generatedNames{end: rows}}}, [MaxSources]io.Writer{&run})
	if err != nil {
		t.Fatal(err)
	}
	allocations := func(policy Policy) float64 {
		return testing.AllocsPerRun(3, func() {
			c, err := Compile(policy, m, []io.Reader{bytes.NewReader(run.Bytes())}, strings.NewReader(""), io.Discard, io.Discard, 1)
			if err != nil || c.Records != rows {
				t.Fatalf("unexpected policy result: %+v %v", c, err)
			}
		})
	}
	plain, enrolled := allocations(protectionPolicy(0)), allocations(p)
	t.Logf("allocations per %d rows: plain=%.0f enrolled=%.0f", rows, plain, enrolled)
	if enrolled-plain > 16*float64(len(p.ProtectedNames)+len(p.ProtectedSuffixes)) {
		t.Fatal("policy allocation cost scales with the product of rules and rows")
	}
}

func FuzzFilterProtection(f *testing.F) {
	for _, name := range []string{"PRIVATE.EXAMPLE", "x.private.example.", "notprivate.example",
		"ns.example", "x.ns.example", "x.local", "a..example", strings.Repeat("x.", 127)} {
		f.Add(name, "private.example.", "ns.example.")
	}
	f.Fuzz(func(t *testing.T, raw, rawSuffix, rawExact string) {
		name, err := Name(raw)
		if err != nil {
			return
		}
		suffix, err := dnsName(rawSuffix, 1)
		if err != nil {
			return
		}
		exact, err := dnsName(rawExact, 1)
		if err != nil {
			return
		}
		p := Policy{ProtectedNames: []string{exact}, ProtectedSuffixes: []string{suffix}}
		want := name == exact
		for _, s := range []string{"localhost.", "local.", "arpa.", suffix} {
			want = want || name == s || strings.HasSuffix(name, "."+s)
		}
		if p.protections().protected(name) != want {
			t.Fatalf("protection differs for %q with suffix %q and exact name %q", name, suffix, exact)
		}
	})
}

func BenchmarkFilterProtection(b *testing.B) {
	const rows = 4096
	p := protectionPolicy(128)
	var run, catalog bytes.Buffer
	m, err := Prepare([]Input{{p.Sources[0], &generatedNames{end: rows}}}, [MaxSources]io.Writer{&run})
	if err != nil {
		b.Fatal(err)
	}
	want, err := Compile(p, m, []io.Reader{bytes.NewReader(run.Bytes())}, strings.NewReader(""), &catalog, io.Discard, 1)
	if err != nil || want.Records != rows {
		b.Fatal("invalid fixture", err)
	}
	for _, mode := range []string{"fresh", "retained"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var got Candidate
				var err error
				if mode == "fresh" {
					got, err = Compile(p, m, []io.Reader{bytes.NewReader(run.Bytes())}, strings.NewReader(""), io.Discard, io.Discard, 1)
				} else {
					got, err = CompileRetained(p, m.Sources, want.Catalog, bytes.NewReader(catalog.Bytes()), strings.NewReader(""), io.Discard, io.Discard, 1)
				}
				if err != nil || got != want {
					b.Fatal("policy output changed", err)
				}
			}
		})
	}
}

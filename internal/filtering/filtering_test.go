// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func prepareTest(t *testing.T, inputs []Input) (Manifest, []io.Reader) {
	t.Helper()
	var endpoints [MaxSources]io.Writer
	var buffers [MaxSources]bytes.Buffer
	for i := range endpoints {
		endpoints[i] = &buffers[i]
	}
	m, e := Prepare(inputs, endpoints)
	if e != nil {
		t.Fatal(e)
	}
	r := make([]io.Reader, len(m.Runs))
	for i := range r {
		r[i] = bytes.NewReader(buffers[i].Bytes())
	}
	return m, r
}
func TestFeedToProtectedRPZ(t *testing.T) {
	inputs := []Input{
		{Source{"hosts-one", "hosts"}, strings.NewReader("# demo\n127.0.0.1 localhost\n0.0.0.0 Alias.Ads.Example target.ads.example private.lan\n")},
		{Source{"domains-two", "domains"}, strings.NewReader("target.ads.example\nother.ads.example\nprotected.example\n")},
	}
	m, r := prepareTest(t, inputs)
	p := Policy{Sources: []Source{inputs[0].Source, inputs[1].Source}, ProtectedSuffixes: []string{"lan."}, ProtectedNames: []string{"protected.example."}}
	manual := "alias.ads.example.\texcept\nmanual.ads.example.\tblock\nprivate.lan.\tblock\n"
	var catalog, rpz bytes.Buffer
	c, e := Compile(p, m, r, strings.NewReader(manual), &catalog, &rpz, 7)
	if e != nil {
		t.Fatal(e)
	}
	want := "NVFILTER2\nalias.ads.example.\t01\texcept\nmanual.ads.example.\t00\tmanual\nother.ads.example.\t02\tfeed\nprivate.lan.\t01\tprotected\nprotected.example.\t02\tprotected\ntarget.ads.example.\t03\tfeed\n"
	if catalog.String() != want || c.Records != 3 {
		t.Fatalf("wrong protected/exception/provenance result: %q", catalog.String())
	}
	wantRPZ := "$ORIGIN nomvium-rpz.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 7 60 60 86400 60 )\n@ IN NS localhost.\nmanual.ads.example CNAME .\nother.ads.example CNAME .\ntarget.ads.example CNAME .\n"
	if rpz.String() != wantRPZ || strings.Contains(rpz.String(), "PASSTHRU") {
		t.Fatal("RPZ/alias-safe exception mismatch")
	}
	for _, a := range []struct {
		v Artifact
		b []byte
	}{{c.Catalog, catalog.Bytes()}, {c.RPZ, rpz.Bytes()}} {
		h := sha256.Sum256(a.b)
		if a.v.Bytes != int64(len(a.b)) || a.v.SHA256 != hex.EncodeToString(h[:]) {
			t.Fatal("artifact binding mismatch")
		}
	}
	if m.Sources[0].Bytes != int64(len("# demo\n127.0.0.1 localhost\n0.0.0.0 Alias.Ads.Example target.ads.example private.lan\n")) {
		t.Fatal("raw provenance omitted preamble")
	}
}

func TestFeedStrictWholeCandidateFailure(t *testing.T) {
	cases := []struct{ format, text string }{
		{"domains", "||ads.example^\n"}, {"domains", "*.ads.example\n"}, {"domains", "127.0.0.1\n"},
		{"domains", "ads.example extra.example\n"}, {"domains", "a..example\n"}, {"domains", "a_example.net\n"},
		{"domains", "https://ads.example\n"}, {"domains", "a.éxample\n"}, {"domains", "\x00ads.example\n"},
		{"domains", "K.example\n"}, {"hosts", "0.0.0.0 K.example\n"},
		{"hosts", "1.2.3.4 ads.example\n"}, {"hosts", "0.0.0.0\n"}, {"hosts", "ads.example\n"},
		{"hosts", "# only comment\n127.0.0.1 localhost\n"}, {"domains", strings.Repeat("#", MaxLine) + "\n"},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var b bytes.Buffer
			var out [MaxSources]io.Writer
			out[0] = &b
			m, e := Prepare([]Input{{Source{"test", tc.format}, strings.NewReader(tc.text)}}, out)
			if e == nil || !reflect.DeepEqual(m, Manifest{}) {
				t.Fatal("invalid whole feed accepted")
			}
		})
	}
	for _, s := range []string{"ads.example\r\n", "ADS.EXAMPLE. # inline\n", "ads.example"} {
		prepareTest(t, []Input{{Source{"test", "domains"}, strings.NewReader(s)}})
	}
}

func TestFeedRuleBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, format, line string }{
		{"element", "domains", "site.example##.advert"},
		{"exception", "domains", "site.example#@#.advert"},
		{"unscoped", "domains", "\t##.advert"},
		{"unscoped-exception", "domains", "#@#.advert"},
		{"extended", "domains", "site.example#?#div"},
		{"style", "domains", "site.example#$#div"},
		{"script", "domains", "site.example#@%#script"},
		{"hosts-element", "hosts", ":: site.example alias.example##.advert"},
		{"hosts-id", "hosts", ":: site.example###banner"},
		{"reserved-fold", "hosts", ":: ip6-loopbacK site.example"},
		{"unicode-space", "hosts", "::\u00a0site.example"},
		{"unicode-line", "domains", "site.example\u2028# comment"},
		{"vertical-tab", "domains", "\vsite.example"},
		{"embedded-return", "hosts", ":: site.example\rother.example"},
		{"bare-return", "domains", "site.example\r"},
		{"hidden-record", "domains", "# heading\rsite.example"},
		{"hash-suffix", "domains", "site.example##"},
		{"ambiguous-heading", "domains", "## heading"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			good := "valid.example\n"
			if tc.format == "hosts" {
				good = "127.0.0.1 valid.example\n"
			}
			var out bytes.Buffer
			in := []Input{
				{Source{"first", "domains"}, strings.NewReader("first.example\n")},
				{Source{"second", tc.format}, strings.NewReader(good + tc.line)},
			}
			m, err := Prepare(in, [MaxSources]io.Writer{&out})
			if !errors.Is(err, ErrInput) || !reflect.DeepEqual(m, Manifest{}) || out.Len() != 0 {
				t.Fatalf("invalid syntax produced %q, error %v", out.String(), err)
			}
		})
	}
}

func TestFeedCommentProvenance(t *testing.T) {
	for _, format := range []string{"domains", "hosts"} {
		source := Source{"one", format}
		head := "\t#comment with ## and café\r\n########\n \t\n"
		if format == "hosts" {
			head += "::1\tIP6-LOOPBACK. localhost\n0.0.0.0\t"
		}
		for _, tail := range []string{"#comment", " \t# inline ##.example\r\n", "\t# café\n"} {
			raw := head + "Ad.Example." + tail
			m, runs := prepareTest(t, []Input{{source, strings.NewReader(raw)}})
			h := sha256.Sum256([]byte(raw))
			want := Receipt{source, int64(len(raw)), hex.EncodeToString(h[:]), 1}
			if len(m.Sources) != 1 || m.Sources[0] != want || len(runs) != 1 {
				t.Fatalf("unexpected provenance: %+v", m)
			}
			if b, err := io.ReadAll(runs[0]); err != nil || string(b) != "ad.example.\t0\n" {
				t.Fatalf("wrong run %q, error %v", b, err)
			}
		}
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func TestFeedIOFailure(t *testing.T) {
	var sink bytes.Buffer
	var endpoints [MaxSources]io.Writer
	endpoints[0] = &sink
	m, e := Prepare([]Input{{Source{"one", "domains"}, strings.NewReader("ads.example\n")}, {Source{"two", "domains"}, errorReader{}}}, endpoints)
	if !errors.Is(e, io.ErrUnexpectedEOF) || !reflect.DeepEqual(m, Manifest{}) {
		t.Fatal("truncated source accepted")
	}
	endpoints[0] = shortWriter{}
	if _, e = Prepare([]Input{{Source{"one", "domains"}, strings.NewReader("ads.example\n")}}, endpoints); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal("short output accepted")
	}
}

// A complete-looking prefix and a matching digest do not override a
// terminal read failure. Only bare io.EOF means a clean end of input.
func TestFeedTerminalReadFailure(t *testing.T) {
	source := Source{"one", "domains"}
	p := Policy{Sources: []Source{source}}
	const feed = "ads.example\n"
	m, runs := prepareTest(t, []Input{{source, strings.NewReader(feed)}})
	run, err := io.ReadAll(runs[0])
	if err != nil {
		t.Fatal(err)
	}
	var catalog bytes.Buffer
	c, err := Compile(p, m, []io.Reader{bytes.NewReader(run)}, strings.NewReader(""), &catalog, io.Discard, 1)
	if err != nil {
		t.Fatal(err)
	}

	for _, failure := range []error{fmt.Errorf("stream failed: %w", io.EOF), errors.Join(io.EOF, io.ErrUnexpectedEOF)} {
		broken := func(data string) io.Reader {
			return io.MultiReader(strings.NewReader(data), iotest.ErrReader(failure))
		}
		for _, text := range []string{feed, strings.TrimSuffix(feed, "\n")} {
			got, err := Prepare([]Input{{source, broken(text)}}, [MaxSources]io.Writer{io.Discard})
			if !errors.Is(err, failure) || !reflect.DeepEqual(got, Manifest{}) {
				t.Errorf("source returned a receipt or lost its failure: %v", err)
			}
		}
		for _, input := range []string{"run", "manual", "retained"} {
			var next Candidate
			switch input {
			case "run":
				next, err = Compile(p, m, []io.Reader{broken(string(run))}, strings.NewReader(""), io.Discard, io.Discard, 2)
			case "manual":
				next, err = Compile(p, m, []io.Reader{bytes.NewReader(run)}, broken("ads.example.\texcept\n"), io.Discard, io.Discard, 2)
			case "retained":
				next, err = CompileRetained(p, m.Sources, c.Catalog, broken(catalog.String()), strings.NewReader(""), io.Discard, io.Discard, 2)
			}
			if !errors.Is(err, failure) || next != (Candidate{}) {
				t.Errorf("%s returned a candidate or lost its failure: %v", input, err)
			}
		}
	}
}

func TestCompilerReadBudgets(t *testing.T) {
	source := Source{"one", "domains"}
	p := Policy{Sources: []Source{source}}
	m, readers := prepareTest(t, []Input{{source, strings.NewReader("a.b")}})
	run, err := io.ReadAll(readers[0])
	if err != nil {
		t.Fatal(err)
	}
	var catalog bytes.Buffer
	c, err := Compile(p, m, []io.Reader{bytes.NewReader(run)}, strings.NewReader(""), &catalog, io.Discard, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"run", "retained"} {
		t.Run(input, func(t *testing.T) {
			suffix := strings.Repeat("x", MaxLine)
			var got Candidate
			var r *strings.Reader
			if input == "run" {
				r = strings.NewReader(string(run) + suffix)
				got, err = Compile(p, m, []io.Reader{r}, strings.NewReader(""), io.Discard, io.Discard, 2)
			} else {
				r = strings.NewReader(catalog.String() + suffix)
				got, err = CompileRetained(p, m.Sources, c.Catalog, r, strings.NewReader(""), io.Discard, io.Discard, 2)
			}
			if !errors.Is(err, ErrLimit) || got != (Candidate{}) || r.Len() != len(suffix)-1 {
				t.Fatalf("read %d trailing bytes, candidate %+v, error %v", len(suffix)-r.Len(), got, err)
			}
		})
	}
}

func TestPIndependentlyRejectsRunsAndManual(t *testing.T) {
	for _, wire := range []string{
		"z.example.\t0\na.example.\t0\n", "a.example.\t0\na.example.\t0\n", "a.example.\t7\n",
		"A.example.\t0\n", "a.example.\t0", "a.example.\t0\r\n", "*.example.\t0\n",
	} {
		t.Run(fmt.Sprintf("run-%x", sha256.Sum256([]byte(wire))), func(t *testing.T) {
			s := Source{"one", "domains"}
			h := sha256.Sum256([]byte(wire))
			m := Manifest{Sources: []Receipt{{s, 100, strings.Repeat("1", 64), 10}}, Runs: []RunReceipt{{int64(len(wire)), hex.EncodeToString(h[:]), uint64(strings.Count(wire, "\n"))}}}
			_, e := Compile(Policy{Sources: []Source{s}}, m, []io.Reader{strings.NewReader(wire)}, strings.NewReader(""), io.Discard, io.Discard, 1)
			if e == nil {
				t.Fatal("untrusted malformed run accepted")
			}
		})
	}
	for _, manual := range []string{"a.example.\tallow\n", "*.example.\texcept\n", "z.example.\tblock\na.example.\tblock\n", "a.example.\tblock\na.example.\texcept\n", "a.example.\texcept"} {
		s := Source{"one", "domains"}
		m, r := prepareTest(t, []Input{{s, strings.NewReader("ads.example\n")}})
		if _, e := Compile(Policy{Sources: []Source{s}}, m, r, strings.NewReader(manual), io.Discard, io.Discard, 1); e == nil {
			t.Fatal("unsupported manual rule accepted")
		}
	}
}

type generatedNames struct {
	next, end int
	pending   string
}

func (r *generatedNames) Read(p []byte) (int, error) {
	if r.pending == "" {
		if r.next == r.end {
			return 0, io.EOF
		}
		r.pending = fmt.Sprintf("n%06d.ads.example\n", r.next)
		r.next++
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
func TestFeedScaleStreamingAndMultiRun(t *testing.T) {
	// Real production Prepare/Compile, not a simulator. This demonstrates source
	// streaming/order and count behavior, never native daemon capacity or RAM fit.
	s := Source{"synthetic", "domains"}
	var first, second bytes.Buffer
	a, b := &stagingProbe{dst: &first}, &stagingProbe{dst: &second}
	m, err := Prepare([]Input{{s, &generatedNames{end: 500000}}}, [MaxSources]io.Writer{a, b})
	if err != nil || len(m.Runs) != 2 {
		t.Fatalf("expected two bounded runs, got %d: %v", len(m.Runs), err)
	}
	catSum, rpzSum := sha256.New(), sha256.New()
	cat, rpz := &stagingProbe{dst: catSum}, &stagingProbe{dst: rpzSum}
	left, right := &fileReadProbe{src: &first}, &fileReadProbe{src: &second}
	c, e := Compile(Policy{Sources: []Source{s}}, m, []io.Reader{left, right}, strings.NewReader(""), cat, rpz, 123)
	if e != nil || c.Records != 500000 {
		t.Fatalf("source-scale compile failed: %v", e)
	}
	t.Logf("run reads: %d+%d total=%d", left.calls, right.calls, left.calls+right.calls)
	left.check(t, m.Runs[0].Bytes)
	right.check(t, m.Runs[1].Bytes)
	t.Logf("writes: runs=%d+%d catalog=%d rpz=%d total=%d", a.calls, b.calls, cat.calls, rpz.calls, a.calls+b.calls+cat.calls+rpz.calls)
	t.Logf("runs=%+v catalog=%+v rpz=%+v", m.Runs, c.Catalog, c.RPZ)
	a.check(t, m.Runs[0].Bytes, 0)
	b.check(t, m.Runs[1].Bytes, 0)
	cat.check(t, c.Catalog.Bytes, len(CatalogHeader))
	rpz.check(t, c.RPZ.Bytes, len(filterTestRPZHeader))
	if hex.EncodeToString(catSum.Sum(nil)) != c.Catalog.SHA256 || hex.EncodeToString(rpzSum.Sum(nil)) != c.RPZ.SHA256 {
		t.Fatal("staged output and candidate digest differ")
	}
	// Independently streamed from the literal row formats, n000000 through
	// n499999, source 0, generation 123. Block boundaries must be invisible.
	if m.Runs[0].SHA256 != "d535345002d8cafdf0fff23147c43db728234e4bd4d0b56261a423567987b22e" ||
		m.Runs[1].SHA256 != "55da4ff3f27d54ddfbed2afcdbdf93bad4f258f1ecb711c00c972189567dcc90" ||
		c.Catalog.SHA256 != "d357d05f1e7dbb32a96d913a9d844d4997100cd2066947872005bb2f03306b0a" ||
		c.RPZ.SHA256 != "fdbf82fe771db38ad6f63877158da2e5e23b609889f345cfef89f9a17f7f86b5" {
		t.Fatal("canonical output changed at scale")
	}
}

func TestArtifactLimitAndSourceBinding(t *testing.T) {
	w := newArtifact(io.Discard)
	w.size = MaxArtifactBytes
	if !errors.Is(w.put("x"), ErrLimit) {
		t.Fatal("artifact cap+1 accepted")
	}
	s := Source{"one", "domains"}
	m, r := prepareTest(t, []Input{{s, strings.NewReader("ads.example\n")}})
	m.Sources[0].Source.ID = "other"
	if _, e := Compile(Policy{Sources: []Source{s}}, m, r, strings.NewReader(""), io.Discard, io.Discard, 1); e == nil {
		t.Fatal("enrolled source substitution accepted")
	}
	m, r = prepareTest(t, []Input{{s, strings.NewReader("ads.example\n")}})
	if _, e := Compile(Policy{Sources: []Source{s}}, m, r, strings.NewReader(""), shortWriter{}, io.Discard, 1); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal("short catalog write accepted")
	}
}

func TestRPZOwnerBoundary(t *testing.T) {
	for _, last := range []int{49, 50} {
		name := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", last)
		s := Source{"one", "domains"}
		m, r := prepareTest(t, []Input{{s, strings.NewReader(name + "\n")}})
		_, e := Compile(Policy{Sources: []Source{s}}, m, r, strings.NewReader(""), io.Discard, io.Discard, 1)
		if (e == nil) != (last == 49) {
			t.Fatal("RPZ suffix owner-length boundary wrong")
		}
	}
}

func TestRPZReservedTriggerNamesRefuseWholeCandidate(t *testing.T) {
	// Stock RPZ interprets these final labels as non-QNAME triggers after
	// stripping the zone origin. The same labels earlier in a name are QNAMEs.
	for _, reserved := range []string{"rpz-ip", "rpz-client-ip", "rpz-nsip", "rpz-nsdname"} {
		for _, name := range []string{"ads." + reserved + ".", "sub.ads." + reserved + "."} {
			for _, manual := range []bool{false, true} {
				s := Source{"one", "domains"}
				feed, rules := name, ""
				if manual {
					feed, rules = "ordinary.example.", name+"\tblock\n"
				}
				m, r := prepareTest(t, []Input{{s, strings.NewReader(feed + "\n")}})
				c, e := Compile(Policy{Sources: []Source{s}}, m, r, strings.NewReader(rules), io.Discard, io.Discard, 1)
				if !errors.Is(e, ErrInput) || c != (Candidate{}) {
					t.Fatalf("non-QNAME trigger accepted: %s manual=%t", name, manual)
				}
			}
			// Protected and excepted names are retained only as catalog data.
			for _, protected := range []bool{false, true} {
				s := Source{"one", "domains"}
				p, rules := Policy{Sources: []Source{s}}, name+"\texcept\n"
				if protected {
					p.ProtectedNames, rules = []string{name}, ""
				}
				m, r := prepareTest(t, []Input{{s, strings.NewReader(name + "\n")}})
				var catalog, rpz bytes.Buffer
				c, e := Compile(p, m, r, strings.NewReader(rules), &catalog, &rpz, 1)
				if e != nil || c.Records != 0 || !strings.Contains(catalog.String(), name+"\t01\t") || strings.Contains(rpz.String(), "CNAME") {
					t.Fatal("catalog-only name became an RPZ trigger", e)
				}
			}
		}
		s := Source{"one", "domains"}
		name := reserved + ".example."
		m, r := prepareTest(t, []Input{{s, strings.NewReader(strings.ToUpper(name) + "\n")}})
		var rpz bytes.Buffer
		c, e := Compile(Policy{Sources: []Source{s}}, m, r, strings.NewReader(""), io.Discard, &rpz, 1)
		if e != nil || c.Records != 1 || !strings.Contains(rpz.String(), strings.TrimSuffix(name, ".")+" CNAME .\n") {
			t.Fatal("ordinary QNAME containing reserved earlier label refused", e)
		}
	}
}

func FuzzFeedGrammar(f *testing.F) {
	for _, s := range []string{"ads.example\n", "#comment\nA.Example\n", "||a.example^\n", "a..example\n",
		"site.example##.advert", "a.b\n#@#.advert", ":: ip6-loopbacK a.b", ":: a.b\t# comment\r\n",
		"a.example\nz.b\nz.b", ":: a.example z.b z.b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 16384 {
			return
		}
		for _, format := range []string{"domains", "hosts"} {
			var buffers [MaxSources]bytes.Buffer
			var endpoints [MaxSources]io.Writer
			for i := range endpoints {
				endpoints[i] = &buffers[i]
			}
			s := Source{"one", format}
			m, e := Prepare([]Input{{s, strings.NewReader(data)}}, endpoints)
			if e != nil {
				if len(m.Sources)+len(m.Runs) != 0 {
					t.Fatal("rejected source retained receipts")
				}
				continue
			}
			h := sha256.Sum256([]byte(data))
			if len(m.Sources) != 1 || m.Sources[0].Source != s || m.Sources[0].Bytes != int64(len(data)) || m.Sources[0].SHA256 != hex.EncodeToString(h[:]) {
				t.Fatal("accepted source lost raw provenance")
			}
			r := make([]io.Reader, len(m.Runs))
			for i := range r {
				r[i] = bytes.NewReader(buffers[i].Bytes())
			}
			p := Policy{Sources: []Source{s}}
			if err := p.ValidateManifest(m); err != nil {
				t.Fatalf("publisher rejected worker declarations: %v", err)
			}
			var catalog bytes.Buffer
			fresh, err := Compile(p, m, r, strings.NewReader(""), &catalog, io.Discard, 1)
			if err == nil {
				replay, err := CompileRetained(p, m.Sources, fresh.Catalog, &catalog, strings.NewReader(""), io.Discard, io.Discard, 1)
				if err != nil || replay != fresh {
					t.Fatalf("retained compilation disagrees with fresh policy: %v", err)
				}
			}
		}
	})
}

func TestCompileReconcilesRunProvenance(t *testing.T) {
	first := Source{"first", "domains"}
	second := Source{"second", "domains"}
	policy := Policy{Sources: []Source{first, second}}
	for _, kind := range []string{"deduplicated", "cross-run-duplicates", "missing-source", "source-overclaim", "oversized-chunk", "short-declaration", "bad-later-digest"} {
		t.Run(kind, func(t *testing.T) {
			inputs := []Input{
				{first, strings.NewReader("a.example\na.example\nb.example\n")},
				{second, strings.NewReader("a.example\n")},
			}
			manifest, readers := prepareTest(t, inputs)
			addRun := func(wire string) {
				sum := sha256.Sum256([]byte(wire))
				manifest.Runs = append(manifest.Runs, RunReceipt{
					int64(len(wire)), hex.EncodeToString(sum[:]), uint64(strings.Count(wire, "\n")),
				})
				readers = append(readers, strings.NewReader(wire))
			}
			switch kind {
			case "cross-run-duplicates":
				addRun("a.example.\t0\n")
			case "missing-source":
				manifest.Runs, readers = nil, nil
				addRun("a.example.\t0\nb.example.\t0\n")
			case "source-overclaim":
				// The aggregate still fits, but the first source declares only one row.
				manifest.Sources[0].Names, manifest.Sources[1].Names = 1, 3
				manifest.Sources[1].Bytes = 20
			case "oversized-chunk":
				manifest.Sources[0].Names = chunkRecords + 1
				manifest.Sources[0].Bytes = MaxSourceBytes
				manifest.Runs[0].Rows = chunkRecords + 1
				readers[0] = unexpectedFilterRead{t}
			case "short-declaration":
				manifest.Runs[0].Bytes--
				manifest.Runs[0].Rows--
			case "bad-later-digest":
				addRun("a.example.\t0\n")
				manifest.Runs[1].SHA256 = ""
				readers[0] = unexpectedFilterRead{t}
			}
			var catalog bytes.Buffer
			candidate, err := Compile(policy, manifest, readers, strings.NewReader(""), &catalog, io.Discard, 1)
			if kind == "deduplicated" || kind == "cross-run-duplicates" {
				if err != nil || candidate.Records != 2 || !strings.Contains(catalog.String(), "a.example.\t03\tfeed\n") {
					t.Fatalf("valid deduplicated provenance lost: %+v %v", candidate, err)
				}
			} else if err == nil || candidate != (Candidate{}) {
				t.Fatalf("inconsistent run admitted: %+v %v", candidate, err)
			}
		})
	}
}

func TestCompileManifestBounds(t *testing.T) {
	source := Source{"one", "domains"}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	for _, test := range []string{"maximum", "too-long", "zero-source", "zero-run", "too-few-rows"} {
		t.Run(test, func(t *testing.T) {
			p := Policy{Sources: []Source{source}, ProtectedNames: []string{long + "."}}
			m, readers := prepareTest(t, []Input{{source, strings.NewReader(long)}})
			if m.Runs[0].Bytes != 257 {
				t.Fatal("fixture does not reach maximum row length")
			}
			switch test {
			case "too-long":
				m.Runs[0].Bytes++
			case "zero-source":
				m.Sources[0].SHA256 = strings.Repeat("0", 64)
			case "zero-run":
				m.Runs[0].SHA256 = strings.Repeat("0", 64)
			case "too-few-rows":
				other := m.Sources[0]
				other.Source.ID = "two"
				p.Sources = append(p.Sources, other.Source)
				m.Sources = append(m.Sources, other)
			}
			if test != "maximum" {
				readers[0] = unexpectedFilterRead{t}
			}
			var catalog, rpz bytes.Buffer
			c, err := Compile(p, m, readers, strings.NewReader(""), &catalog, &rpz, 1)
			if test == "maximum" {
				if err != nil || c.Records != 0 || !strings.Contains(catalog.String(), long+".\t01\tprotected\n") {
					t.Fatalf("maximum protected row lost: %v", err)
				}
			} else if err != ErrInput || c != (Candidate{}) || catalog.Len()+rpz.Len() != 0 {
				t.Fatalf("invalid declaration reached staging: %v", err)
			}
		})
	}
}

func TestCompileReceiptMinimumBytes(t *testing.T) {
	for _, test := range []struct {
		format, input string
	}{
		{"domains", "a.b\nc.d"},
		{"hosts", ":: a.b c.d"},
	} {
		t.Run(test.format, func(t *testing.T) {
			for _, field := range []string{"exact", "source", "run"} {
				t.Run(field, func(t *testing.T) {
					source := Source{"first", test.format}
					policy := Policy{Sources: []Source{source}}
					manifest, readers := prepareTest(t, []Input{{source, strings.NewReader(test.input)}})
					switch field {
					case "source":
						manifest.Sources[0].Bytes--
					case "run":
						manifest.Runs[0].Bytes--
					}
					if field != "exact" {
						readers[0] = unexpectedFilterRead{t}
					}
					var catalog, rpz bytes.Buffer
					candidate, err := Compile(policy, manifest, readers, strings.NewReader(""), &catalog, &rpz, 1)
					if field == "exact" {
						if err != nil || candidate.Records != 2 {
							t.Fatalf("minimum-length input refused: %+v %v", candidate, err)
						}
					} else if err != ErrInput || candidate != (Candidate{}) || catalog.Len()+rpz.Len() != 0 {
						t.Fatalf("inconsistent declaration was not refused before staging: %+v %v", candidate, err)
					}
				})
			}
		})
	}
}

func TestCompileReconcilesObservedSourceBytes(t *testing.T) {
	const longName = "long-label.example"
	tests := []struct {
		name, format, input string
		shortBytes          int64
		split               bool
	}{
		{"domain-length", "domains", longName, 3, false},
		{"hosts-length", "hosts", ":: " + longName, 6, false},
		{"deduplicated-names", "domains", longName + "\n" + longName, int64(len(longName) + 3), false},
		{"deduplicated-one-byte-short", "domains", longName + "\n" + longName, int64(2 * len(longName)), false},
		{"duplicate-across-runs", "domains", longName + "\n" + longName, int64(2 * len(longName)), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			first := Source{"first", test.format}
			second := Source{"second", "domains"}
			policy := Policy{Sources: []Source{first, second}}
			for _, shorten := range []bool{false, true} {
				manifest, readers := prepareTest(t, []Input{
					{first, strings.NewReader(test.input)},
					{second, strings.NewReader("# " + strings.Repeat("x", 100) + "\nz.example")},
				})
				if test.split {
					wire := longName + ".\t0\n"
					sum := sha256.Sum256([]byte(wire))
					manifest.Runs = append(manifest.Runs, RunReceipt{int64(len(wire)), hex.EncodeToString(sum[:]), 1})
					readers = append(readers, strings.NewReader(wire))
				}
				if shorten {
					manifest.Sources[0].Bytes = test.shortBytes
				}
				candidate, err := Compile(policy, manifest, readers, strings.NewReader(""), io.Discard, io.Discard, 1)
				if shorten {
					if err != ErrInput || candidate != (Candidate{}) {
						t.Fatalf("source accepted with %d declared bytes: %+v %v", test.shortBytes, candidate, err)
					}
				} else if err != nil || candidate.Records != 2 {
					t.Fatalf("valid source rejected: %+v %v", candidate, err)
				}
			}
		})
	}
}

type unexpectedFilterRead struct{ t *testing.T }

func (r unexpectedFilterRead) Read([]byte) (int, error) {
	r.t.Fatal("read input with an invalid declaration")
	return 0, io.EOF
}

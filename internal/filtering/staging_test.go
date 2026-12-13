// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

const filterTestRPZHeader = "$ORIGIN nomvium-rpz.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 123 60 60 86400 60 )\n@ IN NS localhost.\n"

// Only implement Write so that string writes cannot bypass the observations.
type stagingProbe struct {
	dst                    io.Writer
	calls, largest, failAt int
	bytes                  int64
	short                  bool
}

func (w *stagingProbe) Write(p []byte) (int, error) {
	w.calls++
	w.largest = max(w.largest, len(p))
	if w.calls == w.failAt {
		if w.short {
			return len(p) - 1, nil
		}
		return len(p), io.ErrClosedPipe
	}
	w.bytes += int64(len(p))
	return w.dst.Write(p)
}

func (w *stagingProbe) check(t *testing.T, size int64, header int) {
	t.Helper()
	const block = 32 << 10
	want := int((size - int64(header) + block - 1) / block)
	if header != 0 {
		want++
	}
	if w.calls != want || w.largest > block || w.bytes != size {
		t.Errorf("writes=%d want=%d largest=%d bytes=%d want=%d", w.calls, want, w.largest, w.bytes, size)
	}
}

func stagingRules() string {
	var rules strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&rules, "n%06d.ads.example.\tblock\n", i)
	}
	return rules.String()
}

type fileReadProbe struct {
	src            io.Reader
	calls, largest int
	bytes          int64
}

func (r *fileReadProbe) Read(p []byte) (int, error) {
	r.calls++
	r.largest = max(r.largest, len(p))
	n, err := r.src.Read(p)
	r.bytes += int64(n)
	return n, err
}

// The fixtures fill every read until the last block. Allow one partial
// line of carry per refill and a final call to establish real EOF.
func (r *fileReadProbe) check(t *testing.T, size int64) {
	t.Helper()
	const block = 32 << 10
	const usable = block - MaxLine
	if r.bytes != size || r.largest > block || r.calls > int((size+usable-1)/usable)+1 {
		t.Errorf("reads=%d largest=%d bytes=%d want=%d", r.calls, r.largest, r.bytes, size)
	}
}

func TestFilterLocalInputBlocks(t *testing.T) {
	s := Source{"one", "domains"}
	p := Policy{Sources: []Source{s}}
	feed := &fileReadProbe{src: &generatedNames{end: 2000}}
	m, runs := prepareTest(t, []Input{{s, feed}})
	if feed.largest > MaxLine+2 {
		t.Fatal("local buffering increased feed read-ahead")
	}
	raw := stagingRules()
	var catalog bytes.Buffer
	rules := &fileReadProbe{src: strings.NewReader(raw)}
	c, err := Compile(p, m, runs, rules, &catalog, io.Discard, 123)
	if err != nil || c.Records != 2000 {
		t.Fatalf("fresh compile failed: %v", err)
	}
	rules.check(t, int64(len(raw)))
	current := &fileReadProbe{src: &catalog}
	manual := &fileReadProbe{src: strings.NewReader(raw)}
	got, err := CompileRetained(p, m.Sources, c.Catalog, current, manual, io.Discard, io.Discard, 123)
	if err != nil || got != c {
		t.Fatalf("retained replay changed: %+v %v", got, err)
	}
	current.check(t, c.Catalog.Bytes)
	manual.check(t, int64(len(raw)))
}

func TestFilterLocalLineLimit(t *testing.T) {
	// Put the overlong line across the first local block boundary.
	const row = "n000000.ads.example.\tblock\n"
	var rules strings.Builder
	for i := range (32 << 10) / len(row) {
		fmt.Fprintf(&rules, "n%06d.ads.example.\tblock\n", i)
	}
	rules.WriteString(strings.Repeat("z", MaxLine) + "\n")
	raw := rules.String()
	got, err := EditManual(strings.NewReader(raw), testArtifact(raw).SHA256, ManualEdit{"a.b.", "block"}, io.Discard)
	if err != ErrLimit || got != (Artifact{}) {
		t.Fatalf("lost physical line limit: %+v %v", got, err)
	}
}

func TestFilterManualStaging(t *testing.T) {
	raw := stagingRules()
	want := strings.Replace(raw, "n001900.ads.example.\tblock", "n001900.ads.example.\texcept", 1)
	var next bytes.Buffer
	probe := &stagingProbe{dst: &next}
	edit := ManualEdit{"n001900.ads.example.", "except"}
	input := &fileReadProbe{src: strings.NewReader(raw)}
	a, err := EditManual(input, testArtifact(raw).SHA256, edit, probe)
	if err != nil || next.String() != want || a != testArtifact(want) {
		t.Fatalf("manual edit changed across output blocks: %v", err)
	}
	probe.check(t, a.Bytes, 0)
	input.check(t, int64(len(raw)))

	// A bad digest is known only after streaming the original rules.
	// Never flush a pending tail on this path.
	failed := &stagingProbe{dst: io.Discard}
	got, err := EditManual(strings.NewReader(raw), testArtifact(want).SHA256, edit, failed)
	if err != ErrInput || got != (Artifact{}) || failed.calls != 1 || failed.bytes != 32<<10 {
		t.Fatalf("unverified manual tail escaped: err=%v writes=%d bytes=%d", err, failed.calls, failed.bytes)
	}
}

func TestFilterStagingFailures(t *testing.T) {
	// Each stream has one full block and a tail after any fixed header.
	s := Source{"one", "domains"}
	input := func() []Input { return []Input{{s, &generatedNames{end: 2000}}} }
	raw := stagingRules()
	for _, stage := range []string{"run", "catalog", "rpz", "manual"} {
		for _, fault := range []string{"block", "short-block", "tail", "short-tail"} {
			t.Run(stage+"/"+fault, func(t *testing.T) {
				out := &stagingProbe{dst: io.Discard, failAt: 1, short: strings.HasPrefix(fault, "short-")}
				if stage == "catalog" || stage == "rpz" {
					out.failAt++ // The fixed header is written immediately.
				}
				if strings.HasSuffix(fault, "tail") {
					out.failAt++
				}
				var err error
				switch stage {
				case "run":
					var m Manifest
					m, err = Prepare(input(), [MaxSources]io.Writer{out})
					if len(m.Sources)+len(m.Runs) != 0 {
						t.Fatal("manifest escaped a failed run")
					}
				case "manual":
					var a Artifact
					a, err = EditManual(strings.NewReader(raw), testArtifact(raw).SHA256, ManualEdit{"a.b.", "block"}, out)
					if a != (Artifact{}) {
						t.Fatal("manual receipt escaped a failed write")
					}
				default:
					m, runs := prepareTest(t, input())
					cat, rpz := io.Discard, io.Discard
					if stage == "catalog" {
						cat = out
					} else {
						rpz = out
					}
					var c Candidate
					c, err = Compile(Policy{Sources: []Source{s}}, m, runs, strings.NewReader(""), cat, rpz, 123)
					if c != (Candidate{}) {
						t.Fatal("candidate escaped a failed write")
					}
				}
				want := io.ErrClosedPipe
				if out.short {
					want = io.ErrShortWrite
				}
				if err != want || out.calls != out.failAt || out.largest != 32<<10 {
					t.Fatalf("err=%v calls=%d largest=%d", err, out.calls, out.largest)
				}
			})
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestHostsReceiptLines(t *testing.T) {
	source := Source{"one", "hosts"}
	p := Policy{Sources: []Source{source}}
	// The shortest name sorts last. Only the sum of the observed widths
	// forces this small group of aliases onto a second line.
	var mixed strings.Builder
	mixed.WriteString("::")
	for c := 'a'; c <= 'p'; c++ {
		mixed.WriteString(" " + strings.Repeat(string(c), 60) + ".b")
	}
	mixed.WriteString("\n:: another.example z.b")
	short := "::" + strings.Repeat(" a.b", 255) + "\n"
	medium := "::" + strings.Repeat(" abcd.b", 145) + "\n"
	for _, tc := range []struct {
		name, raw string
		early     bool
	}{
		{"second-sink", short + ":: a.b", true},
		// 766 fields need four lines even though 3064 bytes fit in three.
		{"count", strings.Repeat(short, 3) + ":: a.b", true},
		{"observed-widths", mixed.String(), false},
		// Only the last line can hold 146 seven-byte fields.
		{"last-byte", medium + "::" + strings.Repeat(" abcd.b", 146), false},
		{"observed-count", strings.Repeat(medium, 3) + ":: abcd.b abcd.b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, runs := prepareTest(t, []Input{{source, strings.NewReader(tc.raw)}})
			wire, err := io.ReadAll(runs[0])
			if err != nil {
				t.Fatal(err)
			}
			compile := func(out io.Writer) (Candidate, error) {
				return Compile(p, m, []io.Reader{bytes.NewReader(wire)}, strings.NewReader(""), out, io.Discard, 1)
			}
			var catalog bytes.Buffer
			c, err := compile(&catalog)
			if err != nil || c.Records == 0 {
				t.Fatalf("exact fit refused: %+v %v", c, err)
			}
			retain := func() (Candidate, error) {
				return CompileRetained(p, m.Sources, c.Catalog, bytes.NewReader(catalog.Bytes()),
					strings.NewReader(""), io.Discard, io.Discard, 1)
			}
			if got, err := retain(); err != nil || got != c {
				t.Fatalf("retained exact fit changed: %+v %v", got, err)
			}

			m.Sources[0].Bytes--
			if err := p.ValidateReceipts(m.Sources); (err == ErrInput) != tc.early {
				t.Errorf("unexpected declaration check: %v", err)
			}
			if got, err := compile(io.Discard); err != ErrInput || got != (Candidate{}) {
				t.Error("fresh compilation accepted one byte less")
			}
			if got, err := retain(); err != ErrInput || got != (Candidate{}) {
				t.Error("retained compilation accepted one byte less")
			}
		})
	}
}

func TestRunPayloadBeforeRead(t *testing.T) {
	sources := []Source{{"one", "domains"}, {"two", "hosts"}}
	p := Policy{Sources: sources}
	m, runs := prepareTest(t, []Input{
		{sources[0], strings.NewReader("long.example\na.b\na.b")},
		{sources[1], strings.NewReader(":: c.d")},
	})
	if err := p.ValidateManifest(m); err != nil {
		t.Fatal(err)
	}
	// Even allowing the omitted copy the shortest name, the combined
	// payload is too large. The individual source counts still fit.
	m.Sources[0].Bytes--
	if err := p.ValidateReceipts(m.Sources); err != nil {
		t.Fatal(err)
	}
	runs[0] = unexpectedFilterRead{t}
	var out bytes.Buffer
	if c, err := Compile(p, m, runs, unexpectedFilterRead{t}, &out, &out, 1); err != ErrInput || c != (Candidate{}) || out.Len() != 0 {
		t.Fatal("impossible declared payload reached compilation")
	}
}

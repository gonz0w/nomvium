// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

// Keep the oracle independent of the production parser and chunk constants.
// Each expected string is one complete, sorted staging run.
func checkPilotRuns(t *testing.T, format, raw string, names uint64, want ...string) {
	t.Helper()
	source := Source{"pilot", format}
	var outputs [MaxSources]io.Writer
	var buffers [MaxSources]bytes.Buffer
	for i := range outputs {
		outputs[i] = &buffers[i]
	}
	m, err := Prepare([]Input{{source, strings.NewReader(raw)}}, outputs)
	if err != nil || !slices.Equal(m.Sources, []Receipt{retainedReceipt(source, raw, names)}) || len(m.Runs) != len(want) {
		t.Fatalf("unexpected receipts: %+v, error %v", m, err)
	}
	for i, wire := range want {
		a := testArtifact(wire)
		expected := RunReceipt{Bytes: a.Bytes, SHA256: a.SHA256, Rows: uint64(strings.Count(wire, "\n"))}
		if m.Runs[i] != expected || buffers[i].String() != wire {
			t.Fatalf("run %d: got %+v, want %+v", i, m.Runs[i], expected)
		}
	}
	for i := len(want); i < len(buffers); i++ {
		if buffers[i].Len() != 0 {
			t.Fatalf("unexpected output on endpoint %d", i)
		}
	}
}

func TestWasmPilotControl(t *testing.T) {
	const sorted = "a.test.\t0\nz.test.\t0\n"
	checkPilotRuns(t, "domains", "Z.test.\r\nA.TEST # comment\na.test", 3, sorted)
	checkPilotRuns(t, "hosts", "::1 localhost Z.test. A.TEST\r\n127.0.0.1 a.test", 3, sorted)
	full := "a.test#" + strings.Repeat("x", 1016)
	checkPilotRuns(t, "domains", full+"\n", 1, "a.test.\t0\n")
	for _, tc := range []struct {
		raw  string
		want error
	}{
		{"valid.test\nbad\xff.test\n", ErrInput},
		{"valid.test\rhidden.test\n", ErrInput},
		{full + "x\n", ErrLimit},
	} {
		m, err := Prepare([]Input{{Source{"pilot", "domains"}, strings.NewReader(tc.raw)}}, [MaxSources]io.Writer{io.Discard})
		if err != tc.want || len(m.Sources)+len(m.Runs) != 0 {
			t.Fatalf("got %+v, %v, want no receipts and %v", m, err, tc.want)
		}
	}
}

func TestWasmPilotChunks(t *testing.T) {
	// Six fixed digits keep lexical and numeric order identical.
	var first strings.Builder
	var small string
	for i := range 250000 {
		if i == 4096 {
			small = first.String()
		}
		fmt.Fprintf(&first, "ads-%06d.example.test.\t0\n", i)
	}
	for _, format := range []string{"domains", "hosts"} {
		t.Run(format, func(t *testing.T) {
			checkPilotRuns(t, format, feedLineFixture(format, 4096), 4096, small)
			checkPilotRuns(t, format, feedLineFixture(format, 250001), 250001, first.String(), "ads-250000.example.test.\t0\n")
		})
	}
}

// Compare parsing with total preparation on identical bytes. The parser
// control includes line framing and input hashing, but no sorting or output.
func BenchmarkWasmPilotNative(b *testing.B) {
	for _, format := range []string{"domains", "hosts"} {
		for _, count := range []int{4096, 250001} {
			raw := feedLineFixture(format, count)
			source := Source{"pilot", format}
			want := retainedReceipt(source, raw, uint64(count))
			b.Run(fmt.Sprintf("%s/%d", format, count), func(b *testing.B) {
				b.Logf("input bytes=%d sha256=%s", len(raw), want.SHA256)
				b.Run("parse", func(b *testing.B) {
					b.SetBytes(int64(len(raw)))
					b.ReportAllocs()
					for b.Loop() {
						l := newLines(strings.NewReader(raw), MaxSourceBytes, MaxLine+2)
						var scratch []string
						n := 0
						for {
							line, ok, err := l.next()
							if err != nil {
								b.Fatal(err)
							}
							if !ok {
								break
							}
							scratch, err = feedNames(line, format, scratch)
							if err != nil {
								b.Fatal(err)
							}
							n += len(scratch)
							clear(scratch)
						}
						if n != count || l.digest() != want.SHA256 {
							b.Fatal("invalid parse")
						}
					}
				})
				b.Run("prepare", func(b *testing.B) {
					b.SetBytes(int64(len(raw)))
					b.ReportAllocs()
					for b.Loop() {
						m, err := Prepare([]Input{{source, strings.NewReader(raw)}}, [MaxSources]io.Writer{io.Discard, io.Discard})
						if err != nil || len(m.Sources) != 1 || m.Sources[0] != want || len(m.Runs) != (count+249999)/250000 {
							b.Fatalf("invalid preparation: %+v %v", m, err)
						}
					}
				})
			})
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreviewSession(t *testing.T) {
	p, _, demo, err := load(nil, io.Discard, nil)
	if err != nil || !demo {
		t.Fatal(err)
	}
	for _, step := range [][2]string{
		{"PIXEL.example.", "BLOCK  pixel.example.  list match [ads, tracking]"},
		{"except pixel.example", "PASS   pixel.example.  manual exception [ads, tracking]"},
		{"check pixel.example ads.example", "Path blocked at ads.example."},
		{"block printer.home.arpa", "PASS   printer.home.arpa.  protected name [ads]"},
		{"block other.example", "BLOCK  other.example.  manual block"},
		{"rules", "except  pixel.example."},
		{"remove pixel.example", "BLOCK  pixel.example.  list match [ads, tracking]"},
		{"reset", "Manual rules cleared."},
		{"check other.example sub.ads.example", "No block on supplied path."},
		{"lists", "3 active blocks"},
	} {
		got, err := p.command(step[0])
		if err != nil || !strings.Contains(got, step[1]) {
			t.Fatalf("%q: %s %v", step[0], got, err)
		}
	}
	before := p.candidate
	for _, cmd := range []string{"block bad.rpz-ip", "except *.example", "remove ads.example", "check pixel.example https://invalid", "check" + strings.Repeat(" a.b", 17)} {
		if got, err := p.command(cmd); err == nil || got != "" || p.candidate != before || len(p.edits) != 0 {
			t.Fatalf("failed command changed preview: %s", cmd)
		}
	}
}

func TestLocalLists(t *testing.T) {
	file := func(name, content string) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	domains := file("one list", "a.example\nrouter.example\nbox.office.example\n")
	hosts := file("hosts", "0.0.0.0 a.example b.example\n")
	args := []string{"-domains", "one=" + domains, "-hosts", "two=" + hosts, "-protect", "router.example", "-zone", "office.example"}
	var out bytes.Buffer
	if err := run(args, strings.NewReader("a.example\nb.example\nrouter.example\nbox.office.example\n"), &out, io.Discard, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Local lists", "2 active blocks", "list match [one, two]", "list match [two]", "router.example.  protected name", "box.office.example.  protected name"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q: %s", want, out.String())
		}
	}
	for _, extra := range [][]string{
		{"-domains", "bad=" + file("bad", "valid.example\n||invalid.example^\n")},
		{"-domains", "two=" + domains},
		{"-hosts", "bad=" + domains},
	} {
		out.Reset()
		if err := run(append(args, extra...), strings.NewReader("a.example\n"), &out, io.Discard, false); err == nil || out.Len() != 0 {
			t.Fatal("presented a partial policy")
		}
	}
}

func TestPreviewInput(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if err := run(nil, strings.NewReader("block *.invalid\nads.example\nquit\n"), &out, &diagnostics, true); err != nil || !strings.Contains(out.String(), "BLOCK  ads.example.") || diagnostics.Len() == 0 {
		t.Fatal(err, out.String())
	}
	if run(nil, strings.NewReader("bogus\n"), io.Discard, io.Discard, false) == nil {
		t.Fatal("batch error ignored")
	}
	out.Reset()
	if err := run([]string{"ads.example"}, strings.NewReader(""), &out, io.Discard, false); err != nil || !strings.Contains(out.String(), "BLOCK  ads.example.") {
		t.Fatal(err, out.String())
	}
}

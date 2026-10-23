// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

func testArtifact(s string) Artifact {
	h := sha256.Sum256([]byte(s))
	return Artifact{int64(len(s)), hex.EncodeToString(h[:])}
}

func TestManualRetainedExceptionRemoval(t *testing.T) {
	// Independent current-state literal includes a suppressed feed name and a
	// manual-only block. Removing the exception MUST restore the feed block;
	// removing a manual-only block MUST NOT manufacture a feed block.
	current := "NVFILTER2\nads.example.\t03\texcept\nmanual.example.\t00\tmanual\nprivate.lan.\t01\tprotected\ntarget.example.\t02\tfeed\n"
	p := Policy{Sources: []Source{{"a", "domains"}, {"b", "domains"}}, ProtectedSuffixes: []string{"lan."}}
	manual := "ads.example.\texcept\nmanual.example.\tblock\n"
	for _, tc := range []struct {
		edit                               ManualEdit
		wantManual, wantCatalog, wantRules string
	}{
		{ManualEdit{"ads.example.", "remove"}, "manual.example.\tblock\n", "NVFILTER2\nads.example.\t03\tfeed\nmanual.example.\t00\tmanual\nprivate.lan.\t01\tprotected\ntarget.example.\t02\tfeed\n", "ads.example CNAME .\nmanual.example CNAME .\ntarget.example CNAME .\n"},
		{ManualEdit{"manual.example.", "remove"}, "ads.example.\texcept\n", "NVFILTER2\nads.example.\t03\texcept\nprivate.lan.\t01\tprotected\ntarget.example.\t02\tfeed\n", "target.example CNAME .\n"},
		{ManualEdit{"private.lan.", "block"}, manual + "private.lan.\tblock\n", current, "manual.example CNAME .\ntarget.example CNAME .\n"},
	} {
		t.Run(tc.edit.Name, func(t *testing.T) {
			var next, cat, rpz bytes.Buffer
			a, e := EditManual(strings.NewReader(manual), testArtifact(manual).SHA256, tc.edit, &next)
			if e != nil || next.String() != tc.wantManual || a != testArtifact(tc.wantManual) {
				t.Fatalf("manual mismatch %q %v", next.String(), e)
			}
			c, e := CompileRetained(p, testArtifact(current), strings.NewReader(current), &next, &cat, &rpz, 9)
			if e != nil || cat.String() != tc.wantCatalog || c.Catalog != testArtifact(tc.wantCatalog) {
				t.Fatalf("retained mismatch %q %v", cat.String(), e)
			}
			header := "$ORIGIN nomvium-rpz.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 9 60 60 86400 60 )\n@ IN NS localhost.\n"
			if rpz.String() != header+tc.wantRules {
				t.Fatalf("RPZ mismatch %q", rpz.String())
			}
		})
	}
}

func TestManualCurrentBindingAndGrammar(t *testing.T) {
	for _, current := range []string{"ads.example.\t01\tfeed\n", "NVFILTER2\nads.example.\t04\tfeed\n", "NVFILTER2\nz.example.\t01\tfeed\na.example.\t01\tfeed\n", "NVFILTER2\na.example.\t00\tfeed\n", "NVFILTER2\na.example.\t01\tfeed", "NVFILTER2\na.example.\t01\tunknown\n"} {
		p := Policy{Sources: []Source{{"one", "domains"}}}
		if _, e := CompileRetained(p, testArtifact(current), strings.NewReader(current), strings.NewReader(""), io.Discard, io.Discard, 2); e == nil {
			t.Fatalf("invalid retained catalog accepted %q", current)
		}
	}
	current := "NVFILTER2\na.example.\t01\tfeed\n"
	p := Policy{Sources: []Source{{"one", "domains"}}}
	for _, expected := range []Artifact{{int64(len(current)) + 1, testArtifact(current).SHA256}, {int64(len(current)), strings.Repeat("0", 64)}} {
		if _, e := CompileRetained(p, expected, strings.NewReader(current), strings.NewReader(""), io.Discard, io.Discard, 2); e == nil {
			t.Fatal("wrong retained digest/length accepted")
		}
	}
	for _, tc := range []struct {
		current, digest string
		edit            ManualEdit
	}{
		{"a.example.\tblock\n", strings.Repeat("0", 64), ManualEdit{"a.example.", "remove"}},
		{"a.example.\tblock", testArtifact("a.example.\tblock").SHA256, ManualEdit{"a.example.", "remove"}},
		{"", testArtifact("").SHA256, ManualEdit{"A.example.", "block"}},
		{"", testArtifact("").SHA256, ManualEdit{"a.example.", "allow"}},
	} {
		if _, e := EditManual(strings.NewReader(tc.current), tc.digest, tc.edit, io.Discard); e == nil {
			t.Fatal("invalid manual input accepted")
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause

package filtering

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// Expectations were frozen in M3/stock-unbound-expectations.json before body.
// These tests are authored for OpenBSD only and have not been executed.
func TestStockSlotCompilerBinding(t *testing.T) {
	source := Source{ID: "one", Format: "domains"}
	var oldCatalog Artifact
	var oldRPZ Artifact
	for _, slot := range []string{"", "a", "b"} {
		m, runs := prepareTest(t, []Input{{source, strings.NewReader("alias.ads.example\ntarget.ads.example\nprivate.lan\n")}})
		p := Policy{Sources: []Source{source}, ProtectedSuffixes: []string{"lan."}, RPZSlot: slot}
		var catalog, rpz bytes.Buffer
		c, err := Compile(p, m, runs, strings.NewReader("alias.ads.example.\texcept\nprivate.lan.\tblock\n"), &catalog, &rpz, 10)
		if err != nil || c.Slot != slot || c.Records != 1 {
			t.Fatal("slot/exception compiler binding", slot, err)
		}
		origin := "nomvium-rpz."
		if slot != "" {
			origin = "nomvium-rpz-" + slot + "."
		}
		want := "$ORIGIN " + origin + "\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 10 60 60 86400 60 )\n@ IN NS localhost.\ntarget.ads.example CNAME .\n"
		if rpz.String() != want {
			t.Fatal("literal RPZ bytes changed", slot)
		}
		if slot == "" {
			oldCatalog, oldRPZ = c.Catalog, c.RPZ
		} else if c.Catalog != oldCatalog || c.RPZ == oldRPZ {
			t.Fatal("slot did not bind exact RPZ independently of catalog")
		}
		var nextCatalog, nextRPZ bytes.Buffer
		p.RPZSlot = "b"
		r, err := CompileRetained(p, m.Sources, c.Catalog, bytes.NewReader(catalog.Bytes()), strings.NewReader(""), &nextCatalog, &nextRPZ, 12)
		if err != nil || r.Slot != "b" || r.Records != 2 || !strings.Contains(nextRPZ.String(), "alias.ads.example CNAME .\n") {
			t.Fatal("manual retained compilation lost slot/feed restoration", err)
		}
	}
}

func TestStockSlotNamesAndOwnerLimit(t *testing.T) {
	for _, pair := range [][2]string{{"a", "b"}, {"b", "a"}} {
		next, ok := OtherStockSlot(pair[0])
		zone, file, valid := StockSlot(next)
		if !ok || !valid || next != pair[1] || zone != "nomvium-rpz-"+next+"." || file != "filter-"+next+".rpz" {
			t.Fatal("fixed slot mapping")
		}
	}
	for _, invalid := range []string{"", "c", "A", "../a"} {
		if _, _, ok := StockSlot(invalid); ok {
			t.Fatal("unknown slot")
		}
	}
	for _, n := range []int{47, 48} {
		name := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", n)
		source := Source{ID: "one", Format: "domains"}
		m, runs := prepareTest(t, []Input{{source, strings.NewReader(name + "\n")}})
		c, err := Compile(Policy{Sources: []Source{source}, RPZSlot: "b"}, m, runs, strings.NewReader(""), io.Discard, io.Discard, 1)
		if n == 47 && err != nil || n == 48 && (err == nil || c != (Candidate{})) {
			t.Fatal("complete slot origin owner limit", n, err)
		}
	}
	if !strings.Contains(StockResolverFragment, "num-threads: 1\n") || !strings.Contains(StockResolverFragment, "local-zone: \".\" refuse\n") || strings.Contains(StockResolverFragment, "rpz-action-override") || strings.Count(StockResolverFragment, "rpz-log: no\n") != 2 {
		t.Fatal("fixed guarded one-worker profile")
	}
}

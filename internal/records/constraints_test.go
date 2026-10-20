// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"errors"
	"strings"
	"testing"
)

func TestIndependentManualTransitions(t *testing.T) {
	c := goldens(t)
	byID := map[string]*Draft{}
	for _, v := range c.Valid {
		d, e := ParseDraft([]byte(v.Input))
		if e != nil {
			t.Fatal(v.ID, e)
		}
		byID[v.ID] = d
	}
	for _, v := range c.ManualChanges {
		t.Run(v.Next, func(t *testing.T) {
			e := CheckManualChange(byID[v.Old], byID[v.Next])
			if (e == nil) != (v.Expected == "accept") {
				t.Fatal("independent transition mismatch", e)
			}
		})
	}
	if !errors.Is(CheckManualChange(&Draft{}, &Draft{}), ErrInput) || CheckManualChange(nil, byID[c.Valid[0].ID]) == nil {
		t.Fatal("zero draft accepted")
	}
}
func TestNamespaceAndProvenanceRefusals(t *testing.T) {
	raw := goldens(t).Valid[0].Input
	tests := map[string]func(map[string]any){
		"unknown-owner-field": func(m map[string]any) {
			m["records"].([]any)[0].(map[string]any)["owner"].(map[string]any)["extra"] = true
		},
		"manual-nonstring-source": func(m map[string]any) {
			r := m["records"].([]any)[1].(map[string]any)
			r["owner"].(map[string]any)["source"] = 0
		},
		"source-id-cap": func(m map[string]any) {
			m["records"].([]any)[0].(map[string]any)["owner"].(map[string]any)["source"] = strings.Repeat("a", 33)
		},
		"name-case":           func(m map[string]any) { m["records"].([]any)[1].(map[string]any)["name"] = "Desk.home.arpa." },
		"suffix-confusion":    func(m map[string]any) { m["records"].([]any)[1].(map[string]any)["name"] = "desk.evilhome.arpa." },
		"unsupported-type":    func(m map[string]any) { m["records"].([]any)[1].(map[string]any)["type"] = "CNAME" },
		"unspecified-address": func(m map[string]any) { m["records"].([]any)[1].(map[string]any)["value"] = "::" },
		"scoped-address":      func(m map[string]any) { m["records"].([]any)[1].(map[string]any)["value"] = "fe80::1%em0" },
		"multicast-address":   func(m map[string]any) { m["records"].([]any)[1].(map[string]any)["value"] = "ff02::1" },
		"host-case-value":     func(m map[string]any) { m["records"].([]any)[0].(map[string]any)["value"] = "Host.home.arpa." },
		"zone-overlap": func(m map[string]any) {
			m["zones"].([]any)[0].(map[string]any)["name"] = "sub.home.arpa."
			m["zones"].([]any)[0].(map[string]any)["kind"] = "forward"
		},
		"zone-cap": func(m map[string]any) {
			a := m["zones"].([]any)
			for len(a) < 9 {
				a = append(a, a[0])
			}
			m["zones"] = a
		},
		"record-cap": func(m map[string]any) {
			a := m["records"].([]any)
			for len(a) < 257 {
				a = append(a, a[0])
			}
			m["records"] = a
		},
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			if _, e := ParseDraft(mutate(t, raw, fn)); e == nil {
				t.Fatal("invalid intent accepted")
			}
		})
	}
}
func TestFieldBoundaries(t *testing.T) {
	for _, n := range []int{1, 32, 33} {
		if identifier(strings.Repeat("a", n)) != (n <= 32) {
			t.Fatal("ID boundary")
		}
	}
	for _, n := range []int{1, 63, 64} {
		if dns(strings.Repeat("a", n)+".") != (n <= 63) {
			t.Fatal("label boundary")
		}
	}
	name := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 60) + "."
	if len(name) != 253 || !dns(name) || dns("x"+name) {
		t.Fatal("absolute name byte boundary")
	}
	if !reverse("0.in-addr.arpa.", false, false) || reverse("00.in-addr.arpa.", false, false) || reverse("256.in-addr.arpa.", false, false) || !reverse("f.ip6.arpa.", true, false) || reverse("F.ip6.arpa.", true, false) {
		t.Fatal("canonical reverse boundary")
	}
	// Cardinality maxima are valid with distinct nonoverlapping names and records.
	raw := `{"version":1,"zones":[],"records":[]}`
	exact := mutate(t, raw, func(m map[string]any) {
		zs := []any{}
		for _, s := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
			zs = append(zs, map[string]any{"id": s, "name": s + ".test.", "kind": "forward"})
		}
		m["zones"] = zs
		rs := []any{}
		for i := 0; i < 256; i++ {
			s := string(rune('a'+i/26)) + string(rune('a'+i%26))
			rs = append(rs, map[string]any{"id": s, "zone_id": "a", "name": s + ".a.test.", "type": "A", "value": "192.0.2.1", "ttl": 86400, "owner": map[string]any{"kind": "manual", "source": ""}})
		}
		m["records"] = rs
	})
	if _, e := ParseDraft(exact); e != nil {
		t.Fatal("valid collection maxima", e)
	}
}

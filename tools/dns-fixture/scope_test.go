// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/csv"
	"os"
	"slices"
	"strings"
	"testing"
)

func checkScopeMatrix(t *testing.T, owners map[string]map[string]string) {
	t.Helper()
	f, err := os.Open("../fixtures/m1-scope/cases.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	cases := strings.Fields("open deny-warm deny-cold allow-cold private-a private-aaaa private-ptr forward-miss reverse-miss deny-private-a deny-private-ptr close")
	if len(rows) != 1+len(cases) || !slices.Equal(rows[0], strings.Fields("case client qname qtype rcode ad rdata default_upstream")) {
		t.Fatal("incomplete scope matrix or unexpected columns")
	}
	type question struct{ name, kind string }
	questions := map[string]question{}
	for i, row := range rows[1:] {
		id, client, name, kind := row[0], row[1], row[2], row[3]
		if id != cases[i] {
			t.Fatalf("case %d: got %q, want %q", i, id, cases[i])
		}
		questions[id] = question{name, kind}
		zone, wantType := privateApex, "A"
		switch id {
		case "open", "close", "allow-cold", "deny-warm", "deny-cold":
			zone = apex
		case "private-aaaa":
			wantType = "AAAA"
		case "private-ptr", "reverse-miss", "deny-private-ptr":
			zone, wantType = reverseApex, "PTR"
		}
		label, child := strings.CutSuffix(name, "."+zone)
		if !child || label == "" || strings.Contains(label, ".") || kind != wantType {
			t.Fatalf("%s: expected a direct child of %s and type %s", id, zone, wantType)
		}
		rcode, ad, upstream := "NOERROR", "0", "quiet"
		data := owners[name][kind]
		wantClient := "allowed"
		switch {
		case strings.HasSuffix(id, "-miss"):
			rcode = "NXDOMAIN"
			if owners[name] != nil || owners["*."+zone] != nil {
				t.Fatalf("%s: owner or wildcard present", id)
			}
			for owner := range owners {
				if strings.HasSuffix(owner, "."+name) {
					t.Fatalf("%s: %s exists as an empty nonterminal", id, name)
				}
			}
		case data == "":
			t.Fatalf("%s: generated zone lacks %s %s", id, name, kind)
		case strings.HasPrefix(id, "deny-"):
			wantClient, rcode, data = "denied", "REFUSED", ""
		case zone == apex:
			ad, upstream = "1", "observe"
		}
		if client != wantClient || !slices.Equal(row[4:], []string{rcode, ad, data, upstream}) {
			t.Fatalf("%s: wrong client, DNS expectation or default-upstream observation", id)
		}
	}
	for denied, allowed := range map[string]string{
		"deny-warm": "open", "deny-cold": "allow-cold",
		"deny-private-a": "private-a", "deny-private-ptr": "private-ptr",
	} {
		if questions[denied] != questions[allowed] {
			t.Fatalf("%s must repeat the question from %s", denied, allowed)
		}
	}
	open, cold, close := questions["open"], questions["allow-cold"], questions["close"]
	if open == cold || open == close || cold == close {
		t.Fatal("upstream controls must use three distinct questions")
	}
}

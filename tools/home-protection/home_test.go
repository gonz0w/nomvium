// SPDX-License-Identifier: BSD-3-Clause

// Package homeprotection checks the offline fixture, never a running resolver.
package homeprotection

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const pin = "b958cb1aec943a886d988a80e7664c21ba7f96d3afa170249dd8e87c5e542005"

type outcome struct{ decision, reason string }
type observation struct {
	id string
	outcome
}
type scenario struct {
	id, category, stage, name, kind, targets string
	want                                     outcome
}

func corpus(table, feed []byte) ([]scenario, error) {
	if fmt.Sprintf("%x", sha256.Sum256(bytes.Join([][]byte{table, feed}, []byte{0}))) != pin {
		return nil, fmt.Errorf("home-v1 input drift")
	}
	rows, err := csv.NewReader(bytes.NewReader(table)).ReadAll()
	if err != nil {
		return nil, err
	}
	var cases []scenario
	for _, r := range rows[1:] {
		cases = append(cases, scenario{r[0], r[1], r[2], r[3], r[4], r[5], outcome{r[6], r[7]}})
	}
	return cases, nil
}

type policy map[string]string

func compile(t *testing.T, feed, manual string, serial uint32) policy {
	t.Helper()
	p := filtering.Policy{Sources: []filtering.Source{{ID: "fixture", Format: "domains"}}, ProtectedNames: []string{"gateway.example."}, ProtectedSuffixes: []string{"home.arpa.", "100.51.198.in-addr.arpa."}}
	var run, catalog, rpz bytes.Buffer
	m, err := filtering.Prepare([]filtering.Input{{Source: p.Sources[0], Reader: strings.NewReader(feed)}}, [filtering.MaxSources]io.Writer{&run})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := filtering.Compile(p, m, []io.Reader{&run}, strings.NewReader(manual), &catalog, &rpz, serial)
	if err != nil {
		t.Fatal(err)
	}
	flags := policy{}
	owners := map[string]bool{}
	for line := range strings.SplitSeq(rpz.String(), "\n") {
		if owner, ok := strings.CutSuffix(line, " CNAME ."); ok {
			owners[owner+"."] = true
		}
	}
	if uint64(len(owners)) != candidate.Records {
		t.Fatal("unexpected RPZ owner count")
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(strings.TrimPrefix(catalog.String(), filtering.CatalogHeader), "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || fields[1] != "01" || owners[fields[0]] != (fields[2] == "feed") {
			t.Fatalf("catalog and triggers disagree: %q", line)
		}
		flags[fields[0]] = fields[2]
		delete(owners, fields[0])
	}
	if len(owners) != 0 {
		t.Fatal("orphan trigger")
	}
	return flags
}

// Apply compiled exact triggers to an explicitly supplied path. No DNS
// lookup, alias discovery, cache, or installed policy is simulated here.
func (p policy) observe(c scenario) outcome {
	if c.name == "shared.example." {
		return outcome{"limit", "same-host-content"}
	}
	if c.targets != "-" && (c.kind == "HTTPS" || c.kind == "SVCB") {
		if strings.Contains(c.targets, "hint=") {
			return outcome{"limit", "address-hint"}
		}
		return outcome{"limit", "alias-not-qualified"}
	}
	path := []string{c.name}
	if c.targets != "-" {
		path = append(path, strings.Split(c.targets, ">")...)
	}
	allowed := outcome{"allow", "no-match"}
	for _, raw := range path {
		name, err := filtering.Name(raw)
		if err != nil {
			return outcome{"skip", "invalid-name"}
		}
		switch flag := p[name]; flag {
		case "feed":
			return outcome{"block", flag + ":" + name}
		case "protected", "except":
			allowed.reason = flag + ":" + name
		case "":
		default:
			return outcome{"skip", "unknown-rule"}
		}
	}
	return allowed
}

// Every expected ID stays in its denominator even on skipped rows.
type counts struct {
	Total, Blocks, Allows, Limits                         int
	Missed, FalseBlocks, Skipped, Unexplained, Mismatched int
}

func score(cases []scenario, got []observation) (map[string]counts, error) {
	byID := map[string]outcome{}
	for _, o := range got {
		if _, ok := byID[o.id]; ok {
			return nil, fmt.Errorf("duplicate %s", o.id)
		}
		byID[o.id] = o.outcome
	}
	results := map[string]counts{}
	failures := 0
	for _, c := range cases {
		o, ok := byID[c.id]
		delete(byID, c.id)
		n := results[c.category]
		n.Total++
		skipped := !ok || o.decision == "skip"
		if skipped {
			n.Skipped++
		} else if o.reason != c.want.reason {
			n.Unexplained++
		}
		switch c.want.decision {
		case "block":
			n.Blocks++
			if o.decision != "block" {
				n.Missed++
			}
		case "allow":
			n.Allows++
			if o.decision == "block" {
				n.FalseBlocks++
			}
		case "limit":
			n.Limits++
		default:
			return nil, fmt.Errorf("invalid oracle")
		}
		if o != c.want {
			n.Mismatched++
			failures++
		}
		results[c.category] = n
	}
	if failures != 0 || len(byID) != 0 {
		return results, fmt.Errorf("%d mismatches, %d extra", failures, len(byID))
	}
	return results, nil
}

func fixture(t *testing.T) ([]scenario, []observation) {
	t.Helper()
	table, err := os.ReadFile("cases.csv")
	if err != nil {
		t.Fatal(err)
	}
	feed, err := os.ReadFile("domains.txt")
	if err != nil {
		t.Fatal(err)
	}
	cases, err := corpus(table, feed)
	if err != nil {
		t.Fatal(err)
	}
	const manual = "updates.example.\texcept\n"
	changed := strings.Replace(string(feed), "download.example", "later.example", 1)
	stages := map[string]policy{"initial": compile(t, string(feed), manual, 1), "refresh": compile(t, changed, manual, 2)}
	var run bytes.Buffer
	invalid := filtering.Input{Source: filtering.Source{ID: "fixture", Format: "domains"}, Reader: strings.NewReader(changed + "||bad.example^\n")}
	if _, err := filtering.Prepare([]filtering.Input{invalid}, [filtering.MaxSources]io.Writer{&run}); err == nil {
		t.Fatal("accepted unsupported syntax")
	}
	stages["rejected"] = stages["refresh"]
	stages["exception"] = compile(t, changed, "pixel.example.\texcept\n"+manual, 3)
	stages["resume"] = compile(t, changed, manual, 4)
	var got []observation
	for _, c := range cases {
		p, ok := stages[c.stage]
		if !ok {
			t.Fatal(c.stage)
		}
		got = append(got, observation{c.id, p.observe(c)})
	}
	return cases, got
}

func TestHomeProtection(t *testing.T) {
	cases, got := fixture(t)
	results, err := score(cases, got)
	var names []string
	for k := range results {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		t.Logf("%s %+v", k, results[k])
	}
	if err != nil {
		for i, c := range cases {
			if got[i].outcome != c.want {
				t.Errorf("%s got %+v want %+v", c.id, got[i].outcome, c.want)
			}
		}
		t.Fatal(err)
	}
}

func TestFailClosed(t *testing.T) {
	cases, got := fixture(t)
	bad := slices.Clone(got)
	bad[0].reason = "manual:ads.example."
	bad[1].decision = "allow"
	for i, c := range cases {
		if c.id == "gateway" {
			bad[i].decision = "block"
		}
	}
	m, err := score(cases, bad)
	if err == nil || m["ads"].Missed != 1 || m["ads"].Unexplained != 1 || m["infrastructure"].FalseBlocks != 1 {
		t.Fatal(m, err)
	}
	if m, err = score(cases, got[1:]); err == nil || m["ads"].Skipped != 1 || m["ads"].Blocks != 3 {
		t.Fatal(m, err)
	}
	for _, extra := range []observation{got[0], {id: "extra"}} {
		if _, err = score(cases, append(got, extra)); err == nil {
			t.Fatal("accepted extra row")
		}
	}
	table, _ := os.ReadFile("cases.csv")
	feed, _ := os.ReadFile("domains.txt")
	if _, err = corpus(table, append(feed, '\n')); err == nil {
		t.Fatal("accepted changed feed")
	}
	if _, err = corpus(table[1:], feed); err == nil {
		t.Fatal("accepted changed expectations")
	}
}

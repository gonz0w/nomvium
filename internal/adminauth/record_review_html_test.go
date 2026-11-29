// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"encoding/json"
	"html"
	"html/template"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/records"
)

func TestBrowserRecordReviewRetainsSnapshotsAndExternalContext(t *testing.T) {
	raw, err := os.ReadFile("../records/testdata/manual-preview-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Accepted []struct {
			ID        string `json:"id"`
			Base      string `json:"base_input_json"`
			Candidate string `json:"candidate_input_json"`
		} `json:"accepted"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"maximum-256-plus-256-disjoint":     {"Add new-000", "Remove old-255"},
		"maximum-256-protected-no-op":       {"No record changes.", "external-000", "external-255"},
		"mixed-no-op":                       {"No record changes."},
		"manual-delete-ptr4":                {"Remove manual-ptr4", `<th scope="row">Before</th>`, "<code>PTR</code>", "20.2.0.192.in-addr.arpa."},
		"manual-type-and-value-replacement": {"Update manual-a", `<th scope="row">Before</th>`, `<th scope="row">After</th>`, "<code>A</code>", "<code>AAAA</code>", "192.0.2.20", "2001:db8::21", "TTL (seconds)", "<td>300</td>"},
	}
	for _, vector := range vectors.Accepted {
		want, ok := cases[vector.ID]
		if !ok {
			continue
		}
		delete(cases, vector.ID)
		t.Run(vector.ID, func(t *testing.T) {
			base, err := records.ParseDraft([]byte(vector.Base))
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := records.ParseDraft([]byte(vector.Candidate))
			if err != nil {
				t.Fatal(err)
			}
			preview, err := records.PreviewManualChange(base, candidate)
			if err != nil {
				t.Fatal(err)
			}
			response := renderBrowserRecordReview(preview.Export())
			if response.status != 200 || !response.bounded() || response.headers.Get("Cache-Control") != "no-store" {
				t.Fatal("browser preview refused or lost its response bounds")
			}
			page := string(response.body)
			if !strings.Contains(page, base.Revision()[:24]+"<wbr>"+base.Revision()[24:48]) {
				t.Error("the current revision does not offer browser wrap points")
			}
			body := strings.ReplaceAll(page, "<wbr>", "")
			want = append(want, base.Revision(), candidate.Revision())
			switch vector.ID {
			case "maximum-256-plus-256-disjoint":
				if strings.Count(body, "<h3>") != 512 {
					t.Error("bounded browser review omitted one or more changes")
				}
			case "maximum-256-protected-no-op":
				if strings.Count(body, `<th scope="row"><code>external-`) != 256 {
					t.Error("bounded browser review omitted external provenance")
				}
			default:
				want = append(want, "Unchanged externally owned records", "leased.home.arpa.", "lease-feed-07")
			}
			for _, text := range want {
				if !strings.Contains(body, text) {
					t.Errorf("browser review omitted %q", text)
				}
			}
			if vector.ID == "manual-delete-ptr4" && !strings.Contains(body, `<th scope="row">After</th><td colspan="8">Absent in candidate catalog.</td>`) {
				t.Error("removal does not show the absent after snapshot")
			}
			_, raw, found := strings.Cut(page, "<pre>")
			export, _, closed := strings.Cut(raw, "</pre>")
			if !found || !closed || html.UnescapeString(export) != string(preview.Export()) {
				t.Error("browser review did not retain the canonical JSON export")
			}
		})
	}
	if len(cases) != 0 {
		t.Fatal("missing independent preview fixtures")
	}
}

func TestBrowserRecordReviewRefusesOversizedPreparedPreview(t *testing.T) {
	const maximum = 262144
	prefix := `{"version":1}`
	atLimit := prefix + strings.Repeat(" ", maximum-len(prefix))
	if response := renderBrowserRecordReview([]byte(atLimit)); response.status != 200 {
		t.Fatal("preview at the prepared-body limit was refused")
	}
	response := renderBrowserRecordReview([]byte(atLimit + " "))
	if response.status != 503 || !response.bounded() || strings.Contains(string(response.body), "Candidate record review") {
		t.Fatal("oversized prepared preview did not produce the fixed refusal")
	}
}

func TestRecordHTMLRenderingBoundsEscapedOutput(t *testing.T) {
	const maximum = 2097152
	page := template.Must(template.New("fixture").Parse(`{{.}}`))
	const entity = "&amp;"
	data := strings.Repeat("&", maximum/len(entity)) + strings.Repeat("x", maximum%len(entity))
	atLimit := renderRecordHTML(page, data)
	if atLimit.status != 200 || !atLimit.bounded() || len(atLimit.body) != maximum {
		t.Fatal("escaped content at the exact response limit was refused")
	}
	overflow := renderRecordHTML(page, data+"x")
	if overflow.status != 503 || !overflow.bounded() || string(overflow.body) != "{\"error\":\"unavailable\"}\n" {
		t.Fatal("oversized rendering released partial output")
	}
	var out recordHTMLBuffer
	if _, err := out.Write(atLimit.body[:maximum-1]); err != nil {
		t.Fatal(err)
	}
	if n, err := out.Write([]byte("xx")); n != 0 || err == nil || out.buffer.Len() != maximum-1 {
		t.Fatal("overflow entered the output buffer")
	}
}

func TestBrowserCurrentRecordTablesPreserveCatalogAndForm(t *testing.T) {
	input := []byte(`{"version":1,"zones":[{"id":"lan","name":"home.arpa.","kind":"forward"},{"id":"rev","name":"2.0.192.in-addr.arpa.","kind":"reverse-ipv4"}],"records":[{"id":"a","zone_id":"lan","name":"alpha.home.arpa.","type":"A","value":"192.0.2.7","ttl":60,"owner":{"kind":"manual","source":""}},{"id":"ptr","zone_id":"rev","name":"7.2.0.192.in-addr.arpa.","type":"PTR","value":"alpha.home.arpa.","ttl":1,"owner":{"kind":"manual","source":""}},{"id":"external","zone_id":"lan","name":"external.home.arpa.","type":"AAAA","value":"2001:db8::7","ttl":86400,"owner":{"kind":"external","source":"inventory-opaque"}}]}`)
	draft, err := records.ParseDraft(input)
	if err != nil {
		t.Fatal(err)
	}
	catalog := draft.Export()
	stamp := records.AuthorityStamp{Incarnation: "owner-a", Generation: 7, Revision: draft.Revision()}
	csrf := strings.Repeat("A", 43)
	response := renderBrowserRecordCurrent(catalog, stamp, csrf)
	if response.status != 200 || !response.bounded() || response.headers.Get("Cache-Control") != "no-store" {
		t.Fatal("current page refused or lost its response bounds")
	}
	page := string(response.body)
	for _, text := range []string{
		"<caption>Assigned intended zones</caption>", "<caption>Current intended records</caption>",
		"2.0.192.in-addr.arpa.", "<code>A</code>", "<code>AAAA</code>", "<code>PTR</code>", "192.0.2.7", "2001:db8::7", "alpha.home.arpa.",
		"TTL (seconds)", "<td>86400</td>", "<td>1</td>", "<td>external</td>", "inventory-opaque", "<td>manual</td>",
		`name="csrf" value="` + csrf + `"`, `name="incarnation" value="owner-a"`, `name="generation" value="7"`, `name="revision" value="` + stamp.Revision + `"`,
	} {
		if !strings.Contains(page, text) {
			t.Errorf("current records omitted %q", text)
		}
	}
	_, editor, found := strings.Cut(page, "required>")
	export, _, closed := strings.Cut(editor, "</textarea>")
	if !found || !closed || html.UnescapeString(export) != string(catalog) {
		t.Fatal("current browser editor did not preserve canonical catalog bytes")
	}
}

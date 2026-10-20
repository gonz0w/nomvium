// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func catalogRows(t testing.TB, raw []byte) map[string]string {
	t.Helper()
	var doc struct{ Records []json.RawMessage }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{}
	for _, raw := range doc.Records {
		var row struct{ ID string }
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		rows[row.ID] = string(raw)
	}
	return rows
}

// Replaying the independently decoded full snapshots must reconstruct exactly
// the supplied candidate; this catches dropped fields and hidden/no-op changes.
func checkReviewReplay(t testing.TB, base, next *Draft, p *ManualPreview) {
	t.Helper()
	var review struct {
		Changes []struct {
			ID            string
			Before, After json.RawMessage
		}
		Protected []json.RawMessage `json:"protected_records"`
	}
	if err := json.Unmarshal(p.Export(), &review); err != nil {
		t.Fatal(err)
	}
	rows := catalogRows(t, base.Export())
	external := map[string]string{}
	for id, raw := range rows {
		var r struct{ Owner struct{ Kind string } }
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		if r.Owner.Kind == "external" {
			external[id] = raw
		}
	}
	last := ""
	for _, c := range review.Changes {
		old, exists := rows[c.ID]
		if c.ID <= last || bytes.Equal(c.Before, c.After) || exists != !bytes.Equal(c.Before, []byte("null")) || exists && old != string(c.Before) {
			t.Fatal("unordered/duplicate/incomplete before snapshot")
		}
		last = c.ID
		if bytes.Equal(c.After, []byte("null")) {
			delete(rows, c.ID)
		} else {
			var row struct{ ID string }
			if err := json.Unmarshal(c.After, &row); err != nil || row.ID != c.ID {
				t.Fatal("inconsistent replacement identity")
			}
			rows[c.ID] = string(c.After)
		}
	}
	if !reflect.DeepEqual(rows, catalogRows(t, next.Export())) {
		t.Fatal("full review does not reconstruct supplied candidate")
	}
	context := map[string]string{}
	last = ""
	for _, raw := range review.Protected {
		var r struct{ ID string }
		if err := json.Unmarshal(raw, &r); err != nil || r.ID <= last {
			t.Fatal("unordered/duplicate protected context")
		}
		last = r.ID
		context[r.ID] = string(raw)
	}
	if !reflect.DeepEqual(context, external) {
		t.Fatal("protected provenance missing or changed")
	}
}

func FuzzManualPreview(f *testing.F) {
	accepted, rejected := previewGoldens(f)
	for _, v := range append(accepted, rejected...) {
		f.Add([]byte(v.Base), []byte(v.Candidate))
	}
	f.Fuzz(func(t *testing.T, old, candidate []byte) {
		base, e := ParseDraft(old)
		if e != nil {
			return
		}
		next, e := ParseDraft(candidate)
		if e != nil {
			return
		}
		oldBytes, nextBytes := base.Export(), next.Export()
		p, e := PreviewManualChange(base, next)
		constraint := CheckManualChange(base, next)
		if constraint != nil {
			if p != nil || !errors.Is(e, constraint) {
				t.Fatal("structural refusal leaked a usable review")
			}
			return
		}
		if e != nil || p == nil || len(p.Export()) > previewByteLimit || p.BaseRevision() != base.Revision() || p.CandidateRevision() != next.Revision() {
			t.Fatal("bounded valid drafts lost their preview", e)
		}
		checkReviewReplay(t, base, next, p)
		out := p.Export()
		out[0] = '!'
		if bytes.Equal(p.Export(), out) || !bytes.Equal(base.Export(), oldBytes) || !bytes.Equal(next.Export(), nextBytes) {
			t.Fatal("preview mutation escaped detached storage")
		}
	})
}

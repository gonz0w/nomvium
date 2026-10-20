// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

type previewVector struct {
	ID               string `json:"id"`
	Base             string `json:"base_input_json"`
	Candidate        string `json:"candidate_input_json"`
	BaseRevision     string `json:"base_revision"`
	NextRevision     string `json:"candidate_revision"`
	Expected         string `json:"expected_export_json"`
	ExpectedHash     string `json:"expected_export_sha256"`
	ExpectedBytes    int    `json:"expected_export_byte_length"`
	ExpectedChanges  int    `json:"expected_change_count"`
	ExpectedExternal int    `json:"expected_protected_count"`
	ExpectedBound    int    `json:"expected_conservative_bound"`
	ExpectedError    string `json:"expected_error"`
}

func previewGoldens(t testing.TB) (accepted, rejected []previewVector) {
	t.Helper()
	b, err := os.ReadFile("testdata/manual-preview-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		OracleSHA string `json:"oracle_sha256"`
		Accepted  []previewVector
		Rejected  []previewVector
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	oracle, err := os.ReadFile("testdata/manual-preview-oracle.py")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(oracle)
	if hex.EncodeToString(h[:]) != c.OracleSHA || len(c.Accepted) == 0 || len(c.Rejected) == 0 {
		t.Fatal("independent fixture provenance missing")
	}
	return c.Accepted, c.Rejected
}

func parsePreviewInputs(t testing.TB, v previewVector) (*Draft, *Draft) {
	t.Helper()
	a, e := ParseDraft([]byte(v.Base))
	if e != nil {
		t.Fatal(v.ID, "base", e)
	}
	b, e := ParseDraft([]byte(v.Candidate))
	if e != nil {
		t.Fatal(v.ID, "candidate", e)
	}
	if a.Revision() != v.BaseRevision || b.Revision() != v.NextRevision {
		t.Fatal("independent supplied-draft revisions changed")
	}
	return a, b
}

func TestIndependentManualPreview(t *testing.T) {
	accepted, rejected := previewGoldens(t)
	for _, v := range accepted {
		t.Run(v.ID, func(t *testing.T) {
			base, next := parsePreviewInputs(t, v)
			oldBytes, nextBytes := base.Export(), next.Export()
			p, err := PreviewManualChange(base, next)
			if err != nil {
				t.Fatal(err)
			}
			out := p.Export()
			h := sha256.Sum256(out)
			if string(out) != v.Expected || len(out) != v.ExpectedBytes || hex.EncodeToString(h[:]) != v.ExpectedHash || p.BaseRevision() != v.BaseRevision || p.CandidateRevision() != v.NextRevision {
				t.Fatal("independent review bytes/revisions mismatch")
			}
			var rendered struct {
				Changes          []struct{ ID string }
				ProtectedRecords []any `json:"protected_records"`
			}
			if err := json.Unmarshal(out, &rendered); err != nil {
				t.Fatal(err)
			}
			ids := []string{}
			for _, item := range rendered.Changes {
				ids = append(ids, item.ID)
			}
			bound, ok := previewSizeBound(len(oldBytes), len(nextBytes), ids, len(rendered.ProtectedRecords))
			if !ok || bound != v.ExpectedBound || len(out) > bound || len(rendered.Changes) != v.ExpectedChanges || len(rendered.ProtectedRecords) != v.ExpectedExternal {
				t.Fatal("independent bounded completeness mismatch")
			}
			out[0] = '!'
			if string(p.Export()) != v.Expected || !bytes.Equal(base.Export(), oldBytes) || !bytes.Equal(next.Export(), nextBytes) {
				t.Fatal("review aliases immutable source/output")
			}
			if _, err := ParseDraft(p.Export()); !errors.Is(err, ErrInput) {
				t.Fatal("partial review mistaken for catalog import")
			}
		})
	}
	for _, v := range rejected {
		t.Run(v.ID, func(t *testing.T) {
			base, next := parsePreviewInputs(t, v)
			p, err := PreviewManualChange(base, next)
			if v.ExpectedError != "ErrOwnership" || !errors.Is(err, ErrOwnership) || p != nil {
				t.Fatal("ownership refusal returned usable preview", err)
			}
		})
	}
}

func TestManualPreviewUnavailableAndBudgets(t *testing.T) {
	for _, pair := range [][2]*Draft{{nil, nil}, {&Draft{}, &Draft{}}, {nil, &Draft{}}, {&Draft{}, nil}} {
		if p, err := PreviewManualChange(pair[0], pair[1]); p != nil || !errors.Is(err, ErrInput) {
			t.Fatal("unavailable draft accepted")
		}
	}
	for _, p := range []*ManualPreview{nil, {}} {
		if p.Export() != nil || p.BaseRevision() != "" || p.CandidateRevision() != "" {
			t.Fatal("zero review represented as available")
		}
	}
	// Synthetic helper inputs only: public drafts cannot exceed R-M01 bounds.
	if n, ok := previewSizeBound(previewByteLimit-256, 0, nil, 256); !ok || n != previewByteLimit {
		t.Fatal("exact review byte budget refused")
	}
	for _, pair := range [][2]int{{previewByteLimit - 255, 0}, {previewByteLimit - 256, 1}, {-1, 0}, {0, -1}, {int(^uint(0) >> 1), 1}} {
		if _, ok := previewSizeBound(pair[0], pair[1], nil, 0); ok {
			t.Fatal("over/negative/overflow budget accepted")
		}
	}
	for _, n := range []int{512, 513} {
		if _, ok := previewSizeBound(0, 0, make([]string, n), 0); ok != (n == 512) {
			t.Fatal("changed ID count boundary")
		}
	}
	for _, n := range []int{-1, 256, 257} {
		if _, ok := previewSizeBound(0, 0, nil, n); ok != (n == 256) {
			t.Fatal("protected count boundary")
		}
	}
	if _, ok := previewSizeBound(0, 0, []string{strings.Repeat("x", 33)}, 0); ok {
		t.Fatal("unbounded duplicate entry ID")
	}
}

func TestManualPreviewConcurrentReads(t *testing.T) {
	vectors, _ := previewGoldens(t)
	v := vectors[0]
	base, next := parsePreviewInputs(t, v)
	p, err := PreviewManualChange(base, next)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 8 {
				out := p.Export()
				if string(out) != v.Expected || p.BaseRevision() != base.Revision() || p.CandidateRevision() != next.Revision() {
					t.Error("concurrent immutable review changed")
				}
				out[0] = '!'
			}
		})
	}
	group.Wait()
}

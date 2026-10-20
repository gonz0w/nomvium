// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
)

type authorityFixture struct {
	CurrentKind   string   `json:"current_kind"`
	Current       string   `json:"current_input_json"`
	Administrator string   `json:"administrator"`
	AssignedZones []string `json:"assigned_zones"`
	Incarnation   string   `json:"incarnation"`
	Generation    uint64   `json:"generation"`
}

type admissionFixture struct {
	ID                string
	AuthorityKind     string           `json:"authority_kind"`
	Authority         authorityFixture `json:"authority"`
	Principal         string           `json:"authenticated_principal"`
	Stamp             AuthorityStamp   `json:"expected_stamp"`
	CandidateKind     string           `json:"candidate_kind"`
	Candidate         string           `json:"candidate_input_json"`
	CandidateRevision string           `json:"candidate_revision"`
	ExpectedError     string           `json:"expected_error"`
	Expected          string           `json:"expected_export_json"`
	ExpectedHash      string           `json:"expected_export_sha256"`
	ExpectedBytes     int              `json:"expected_export_byte_length"`
	BaseRevision      string           `json:"base_revision"`
	NextRevision      string           `json:"expected_candidate_revision"`
}

func admissionGoldens(t testing.TB) (construction, accepted, rejected []admissionFixture) {
	t.Helper()
	b, err := os.ReadFile("testdata/manual-admission-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		OracleSHA    string            `json:"oracle_sha256"`
		Dependencies map[string]string `json:"read_only_dependency_sha256"`
		Construction []admissionFixture
		Accepted     []admissionFixture
		Rejected     []admissionFixture
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	// Only fixed known fixture dependencies may be read, never an input path.
	for _, name := range []string{"manual-admission-oracle.py", "manual-preview-oracle.py", "manual-preview-independent.json"} {
		want := c.OracleSHA
		if name != "manual-admission-oracle.py" {
			want = c.Dependencies[name]
		}
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != want {
			t.Fatal("independent fixture provenance missing", name)
		}
	}
	if len(c.Construction) != 31 || len(c.Accepted) != 36 || len(c.Rejected) != 53 {
		t.Fatal("frozen independent case inventory changed")
	}
	return c.Construction, c.Accepted, c.Rejected
}

func admissionDraft(t testing.TB, kind, in string) *Draft {
	t.Helper()
	switch kind {
	case "nil":
		return nil
	case "zero":
		return &Draft{}
	case "parsed":
		d, err := ParseDraft([]byte(in))
		if err != nil {
			t.Fatal("invalid independently supplied draft", err)
		}
		return d
	default:
		t.Fatal("unknown fixture draft kind", kind)
		return nil
	}
}

func constructAuthority(t testing.TB, v authorityFixture) (*ManualAuthority, *Draft, error) {
	t.Helper()
	d := admissionDraft(t, v.CurrentKind, v.Current)
	zones := slices.Clone(v.AssignedZones)
	a, err := NewManualAuthority(d, v.Administrator, zones, v.Incarnation, v.Generation)
	// Mutate caller-owned storage after construction, even for no-op evaluations.
	if len(zones) != 0 {
		zones[0] = "not-assigned"
	}
	return a, d, err
}

func admissionError(t testing.TB, name string) error {
	t.Helper()
	switch name {
	case "":
		return nil
	case "ErrAdmissionInput":
		return ErrAdmissionInput
	case "ErrUnauthorized":
		return ErrUnauthorized
	case "ErrStaleAuthority":
		return ErrStaleAuthority
	case "ErrOwnership":
		return ErrOwnership
	default:
		t.Fatal("unknown independent refusal", name)
		return nil
	}
}

func TestIndependentManualAuthorityConstruction(t *testing.T) {
	construction, _, _ := admissionGoldens(t)
	for _, v := range construction {
		t.Run(v.ID, func(t *testing.T) {
			a, d, err := constructAuthority(t, v.Authority)
			if !errors.Is(err, admissionError(t, v.ExpectedError)) || (a == nil) != (err != nil) {
				t.Fatal("independent construction outcome differs", err)
			}
			if a == nil {
				if a.Stamp() != (AuthorityStamp{}) {
					t.Fatal("absent authority has stamp")
				}
				return
			}
			if a.Stamp() != v.Stamp {
				t.Fatal("independent stamp mismatch")
			}
			stamp := a.Stamp()
			stamp.Incarnation, stamp.Revision, stamp.Generation = "changed", "changed", 0
			if a.Stamp() != v.Stamp {
				t.Fatal("stamp value aliases authority")
			}
			if _, err := a.ReviewManualChange(v.Authority.Administrator, a.Stamp(), d, d.Revision()); err != nil {
				t.Fatal("constructor lost detached scope", err)
			}
		})
	}
}

func TestIndependentManualAdmission(t *testing.T) {
	_, accepted, rejected := admissionGoldens(t)
	for _, v := range append(accepted, rejected...) {
		t.Run(v.ID, func(t *testing.T) {
			var a *ManualAuthority
			var current *Draft
			switch v.AuthorityKind {
			case "nil":
			case "zero":
				a = &ManualAuthority{}
			case "constructed":
				var err error
				a, current, err = constructAuthority(t, v.Authority)
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("unknown fixture authority kind")
			}
			candidate := admissionDraft(t, v.CandidateKind, v.Candidate)
			oldBytes, nextBytes, stamp := current.Export(), candidate.Export(), a.Stamp()
			p, err := a.ReviewManualChange(v.Principal, v.Stamp, candidate, v.CandidateRevision)
			if !errors.Is(err, admissionError(t, v.ExpectedError)) || (p == nil) != (err != nil) {
				t.Fatal("independent admission outcome differs", err)
			}
			if p != nil {
				out := p.Export()
				h := sha256.Sum256(out)
				if string(out) != v.Expected || len(out) != v.ExpectedBytes || hex.EncodeToString(h[:]) != v.ExpectedHash || p.BaseRevision() != v.BaseRevision || p.CandidateRevision() != v.NextRevision {
					t.Fatal("independent full review/revisions mismatch")
				}
				checkReviewReplay(t, current, candidate, p)
				out[0] = '!'
				if string(p.Export()) != v.Expected {
					t.Fatal("review export aliases storage")
				}
			}
			if !bytes.Equal(current.Export(), oldBytes) || !bytes.Equal(candidate.Export(), nextBytes) || a.Stamp() != stamp {
				t.Fatal("policy evaluation changed snapshot/input")
			}
		})
	}
}

func TestManualAuthorityUnavailableAndConcurrent(t *testing.T) {
	for _, a := range []*ManualAuthority{nil, {}} {
		if a.Stamp() != (AuthorityStamp{}) {
			t.Fatal("unavailable authority stamp")
		}
		p, err := a.ReviewManualChange("", AuthorityStamp{}, nil, "")
		if p != nil || !errors.Is(err, ErrAdmissionInput) {
			t.Fatal("unavailable policy produced review")
		}
	}
	_, accepted, _ := admissionGoldens(t)
	v := accepted[0]
	a, current, err := constructAuthority(t, v.Authority)
	if err != nil {
		t.Fatal(err)
	}
	candidate := admissionDraft(t, v.CandidateKind, v.Candidate)
	old, next := current.Export(), candidate.Export()
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 8 {
				p, err := a.ReviewManualChange(v.Principal, v.Stamp, candidate, v.CandidateRevision)
				if err != nil || p == nil || string(p.Export()) != v.Expected || a.Stamp() != v.Stamp {
					t.Error("concurrent immutable policy changed", err)
					return
				}
				out := p.Export()
				out[0] = '!'
			}
		})
	}
	group.Wait()
	if !bytes.Equal(old, current.Export()) || !bytes.Equal(next, candidate.Export()) {
		t.Fatal("concurrent policy changed inputs")
	}
}

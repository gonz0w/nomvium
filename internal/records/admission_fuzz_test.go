// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func FuzzManualAdmission(f *testing.F) {
	_, accepted, rejected := admissionGoldens(f)
	for _, v := range append(accepted[:8], rejected[:8]...) {
		f.Add([]byte(v.Authority.Current), []byte(v.Candidate), uint8(0))
	}
	f.Fuzz(func(t *testing.T, old, in []byte, mode uint8) {
		current, err := ParseDraft(old)
		if err != nil {
			return
		}
		candidate, err := ParseDraft(in)
		if err != nil {
			return
		}
		var catalog struct{ Zones []struct{ ID string } }
		if err := json.Unmarshal(current.Export(), &catalog); err != nil {
			t.Fatal(err)
		}
		zones := []string{}
		for _, zone := range catalog.Zones {
			zones = append(zones, zone.ID)
		}
		if mode%8 == 7 {
			zones = zones[:1]
		}
		a, err := NewManualAuthority(current, "administrator", zones, "owner-a", 7)
		if err != nil {
			t.Fatal(err)
		}
		principal, stamp, revision := "administrator", a.Stamp(), candidate.Revision()
		var wantErr error
		switch mode % 8 {
		case 1:
			principal, wantErr = "other", ErrUnauthorized
		case 2:
			stamp.Incarnation, wantErr = "owner-b", ErrStaleAuthority
		case 3:
			stamp.Generation, wantErr = 8, ErrStaleAuthority
		case 4:
			stamp.Revision, wantErr = "", ErrStaleAuthority
		case 5:
			revision, wantErr = "", ErrAdmissionInput
		}
		baseline, baselineErr := PreviewManualChange(current, candidate)
		if wantErr == nil {
			wantErr = baselineErr
		}
		if mode%8 == 7 && baselineErr == nil {
			// Independently decode complete review snapshots to account for both
			// sides of each changed ID, including moves/removals/replacements.
			var review struct {
				Changes []struct {
					Before, After *struct {
						Zone string `json:"zone_id"`
					}
				}
			}
			if err := json.Unmarshal(baseline.Export(), &review); err != nil {
				t.Fatal(err)
			}
			for _, c := range review.Changes {
				for _, r := range []*struct {
					Zone string `json:"zone_id"`
				}{c.Before, c.After} {
					if r != nil && r.Zone != zones[0] {
						wantErr = ErrUnauthorized
					}
				}
			}
		}
		before, next, originalStamp := current.Export(), candidate.Export(), a.Stamp()
		p, err := a.ReviewManualChange(principal, stamp, candidate, revision)
		if !errors.Is(err, wantErr) || (p == nil) != (err != nil) {
			t.Fatal("admission differs from identity/stamp/zone constraints", err, wantErr)
		}
		if p != nil {
			if !bytes.Equal(p.Export(), baseline.Export()) || len(p.Export()) > previewByteLimit {
				t.Fatal("admission changed existing preview/bound")
			}
			checkReviewReplay(t, current, candidate, p)
			out := p.Export()
			out[0] = '!'
			if bytes.Equal(out, p.Export()) {
				t.Fatal("review storage aliased")
			}
		}
		if !bytes.Equal(before, current.Export()) || !bytes.Equal(next, candidate.Export()) || a.Stamp() != originalStamp {
			t.Fatal("admission mutated inputs/snapshot")
		}
	})
}

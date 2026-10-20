// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"encoding/json"
	"errors"
)

var (
	ErrAdmissionInput = errors.New("invalid manual admission input")
	ErrUnauthorized   = errors.New("manual admission authority constraint")
	ErrStaleAuthority = errors.New("stale manual admission authority")
)

// AuthorityStamp identifies a trusted fixed snapshot. Allocation, uniqueness,
// persistence and live-owner freshness must be established by future owner code.
// It is not an apply token, credential or selected management wire format.
type AuthorityStamp struct {
	Incarnation string
	Generation  uint64
	Revision    string
}

// ManualAuthority evaluates policy over one immutable trusted snapshot. It does
// not authenticate credentials, prove this snapshot live, or grant any effect.
// Future runtime integration must serialize revalidation with actual mutation.
type ManualAuthority struct {
	current       *Draft
	administrator string
	assigned      map[string]struct{}
	stamp         AuthorityStamp
}

// NewManualAuthority accepts owner-held inputs, never request-claimed authority.
// The separately authenticated principal is supplied only at policy evaluation.
func NewManualAuthority(current *Draft, administrator string, assignedZones []string, incarnation string, generation uint64) (*ManualAuthority, error) {
	if current == nil || len(current.data) == 0 || !identifier(administrator) || !identifier(incarnation) || generation == 0 || len(assignedZones) < 1 || len(assignedZones) > 8 {
		return nil, ErrAdmissionInput
	}
	// Only privately constructed Draft canonical zone data is decoded here.
	// This is not another untrusted catalog parser or a wire-format extension.
	var zones []struct{ ID string }
	if err := json.Unmarshal([]byte(current.zones), &zones); err != nil {
		return nil, ErrAdmissionInput
	}
	available := make(map[string]struct{}, len(zones))
	for _, zone := range zones {
		available[zone.ID] = struct{}{}
	}
	assigned := make(map[string]struct{}, len(assignedZones))
	for _, id := range assignedZones {
		if _, exists := available[id]; !exists {
			return nil, ErrAdmissionInput
		}
		if _, duplicate := assigned[id]; duplicate {
			return nil, ErrAdmissionInput
		}
		assigned[id] = struct{}{}
	}
	return &ManualAuthority{current, administrator, assigned, AuthorityStamp{incarnation, generation, current.Revision()}}, nil
}

// Stamp returns a value copy. It says nothing about current runtime ownership.
func (a *ManualAuthority) Stamp() AuthorityStamp {
	if a == nil {
		return AuthorityStamp{}
	}
	return a.stamp
}

// ReviewManualChange compares a trusted authenticated principal and request
// identities with the held policy snapshot. Success returns review data only;
// these bytes confer no subsequent publication or live authorization capability.
func (a *ManualAuthority) ReviewManualChange(authenticatedPrincipal string, expected AuthorityStamp, candidate *Draft, candidateRevision string) (*ManualPreview, error) {
	if a == nil || a.current == nil || len(a.current.data) == 0 {
		return nil, ErrAdmissionInput
	}
	if authenticatedPrincipal != a.administrator {
		return nil, ErrUnauthorized
	}
	if expected != a.stamp {
		return nil, ErrStaleAuthority
	}
	if candidate == nil || len(candidate.data) == 0 || candidateRevision != candidate.Revision() {
		return nil, ErrAdmissionInput
	}
	if err := CheckManualChange(a.current, candidate); err != nil {
		return nil, err
	}
	for id, before := range a.current.records {
		after, exists := candidate.records[id]
		if !exists || before != after {
			if !a.permits(before.zone) || exists && !a.permits(after.zone) {
				return nil, ErrUnauthorized
			}
		}
	}
	for id, after := range candidate.records {
		if _, exists := a.current.records[id]; !exists && !a.permits(after.zone) {
			return nil, ErrUnauthorized
		}
	}
	return PreviewManualChange(a.current, candidate)
}

func (a *ManualAuthority) permits(zone string) bool {
	_, ok := a.assigned[zone]
	return ok
}

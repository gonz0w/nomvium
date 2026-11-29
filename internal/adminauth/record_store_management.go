// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
	"math"
)

func openRecordInputs(b *Bootstrap, files ownerFiles, enrolling bool) (*recordStore, *ownerPolicy, *records.Draft, error) {
	s := &recordStore{files: files, outcome: checkpointUnchanged, enrolling: enrolling}
	for i := range s.held {
		s.held[i] = -1
	}
	fail := func() (*recordStore, *ownerPolicy, *records.Draft, error) { return s, nil, nil, ErrConfiguration }
	uid := files.effectiveUID()
	if uid <= 0 || uid > math.MaxUint32 {
		return fail()
	}
	s.uid = uint32(uid)
	for i := range s.held {
		if enrolling && i == 8 {
			continue
		}
		if s.openNode(i) != nil {
			return fail()
		}
	}
	if !s.nextAbsent() || enrolling && !s.stateAbsent() {
		return fail()
	}
	policyBytes, err := s.readNode(3, 8192)
	if err != nil {
		return fail()
	}
	initialBytes, err := s.readNode(9, 65536)
	if err != nil || !s.consistent(false) || !s.nextAbsent() {
		return fail()
	}
	policy, err := parseOwnerPolicy(policyBytes)
	if err != nil || policy.principal != b.Authentication().state.principal || policy.reference != b.PolicyReference() {
		return fail()
	}
	initial, err := records.ParseDraft(initialBytes)
	if err != nil || !bytes.Equal(initialBytes, initial.Export()) || !bytes.Equal(catalogZones(initial), policy.zones) {
		return fail()
	}
	var catalog struct {
		Records []struct{ Owner struct{ Kind, Source string } }
	}
	if json.Unmarshal(initial.Export(), &catalog) != nil {
		return fail()
	}
	for _, r := range catalog.Records {
		if r.Owner.Kind != "manual" || r.Owner.Source != "" {
			return fail()
		}
	}
	return s, policy, initial, nil
}

func loadRecordStoreBound(b *Bootstrap, files ownerFiles, binding *publisherBinding) (*recordStore, *records.Draft, *records.ManualAuthority, error) {
	s, policy, initial, err := openRecordInputs(b, files, false)
	fail := func() (*recordStore, *records.Draft, *records.ManualAuthority, error) {
		return s, nil, nil, ErrConfiguration
	}
	if err != nil {
		return fail()
	}
	stateBytes, err := s.readNode(8, 196608)
	if err != nil || !s.consistent(false) || !s.nextAbsent() {
		return fail()
	}
	checkpoint, err := ownercheckpoint.Parse(stateBytes)
	if err != nil {
		return fail()
	}
	meta := checkpoint.Summary()
	if meta.Phase != ownercheckpoint.Ready || meta.Incarnation != policy.incarnation || meta.PolicyDigest != policy.digest || ownerPublisherProvenance(s, policy, initial, checkpoint, binding) != nil {
		return fail()
	}
	candidate, err := ownercheckpoint.StageStartup(checkpoint)
	if err != nil {
		return fail()
	}
	current, err := records.ParseDraft(checkpoint.IntendedCatalog())
	if err != nil {
		return fail()
	}
	authority, err := records.NewManualAuthority(current, policy.principal, policy.zoneIDs, meta.Incarnation, candidate.Summary().Generation)
	if err != nil {
		return fail()
	}
	s.staged = candidate.Export()
	return s, current, authority, nil
}

func loadRecordSeed(b *Bootstrap, files ownerFiles) (*recordStore, error) {
	s, policy, initial, err := openRecordInputs(b, files, true)
	if err != nil {
		return s, err
	}
	// This builder is reachable only after independent protected input admission.
	// Parse verifies the same closed O-CP format before any filesystem write.
	catalog := initial.Export()
	out := []byte("nomvium-owner-checkpoint-v1\n")
	payload := []byte{byte(len(policy.incarnation))}
	payload = append(payload, policy.incarnation...)
	payload = binary.BigEndian.AppendUint64(payload, 1)
	payload = append(payload, policy.digest[:]...)
	payload = append(payload, byte(ownercheckpoint.Ready))
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(catalog)))
	payload = append(payload, catalog...)
	payload = append(payload, 0, 0) // No acknowledgement or pending/native attempt.
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, payload...)
	checksum := sha256.Sum256(append([]byte("nomvium-owner-checkpoint-checksum-v1\n"), out...))
	out = append(out, checksum[:]...)
	checked, err := ownercheckpoint.Parse(out)
	if err != nil {
		return s, ErrConfiguration
	}
	s.staged = checked.Export()
	return s, nil
}

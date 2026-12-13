// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"bytes"
	"runtime"
	"sync/atomic"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

// No file/UID/receipt proves the original installer's fresh-target lifetime. Native
// custody, protected placement and terminal cleanup remain unqualified.
const initialPublicationNativeQualified = false

var initialPublicationAttempted atomic.Bool
var initialPublicationRoot *publisherStore
var initialPublicationManagement *recordStore

// RunInitialPublicationEnrollment prepares the existing ledger, not a served
// baseline. Recovery blocks normal M/P startup until separate native acceptance.
// This fixed offline root step takes no secret, path, serial or authority input.
func RunInitialPublicationEnrollment() error {
	if !initialPublicationNativeQualified || runtime.GOOS != "openbsd" {
		return ErrNativeQualification
	}
	if !initialPublicationAttempted.CompareAndSwap(false, true) {
		return ErrUnavailable
	}
	files := &nativePublisherFiles{}
	root, err := openInitialPublication(files)
	initialPublicationRoot = root
	if root != nil && root.policy != nil {
		files.gid = root.policy.GID // Same native file owner, not a second opener.
	}
	management, err := enrollInitialPublication(root, err, nativeOwnerFiles{})
	initialPublicationManagement = management // Retain uncertain actual ownership.
	return err
}

// Only preplaced protected inputs and permanent lock are opened. Nothing creates
// a directory, enrollment declaration, management frame, zone or credential.
func openInitialPublication(files ownerFiles) (*publisherStore, error) {
	s := &recordStore{files: files, layout: publisherLayout(0), enrolling: true}
	for i := range s.held {
		s.held[i] = -1
	}
	p := &publisherStore{disk: s}
	fail := func() (*publisherStore, error) { return p, ErrConfiguration }
	if files == nil || files.effectiveUID() != 0 {
		return fail()
	}
	for _, i := range []int{0, 1, 2, 3} {
		if s.openNode(i) != nil {
			return fail()
		}
	}
	raw, err := s.readNode(3, 8192)
	if err != nil {
		return fail()
	}
	p.policy, err = parsePublisherPolicy(raw)
	if err != nil {
		return fail()
	}
	s.layout = publisherLayout(p.policy.GID)
	for _, i := range []int{4, 5, 6, 7, 9} {
		if s.openNode(i) != nil {
			return fail()
		}
	}
	if !s.stateAbsent() || !s.nextAbsent() || !s.consistent(false) {
		return fail()
	}
	rawEnrollment, err := s.readNode(9, publisherWireLimit)
	if err != nil || publisherJSON(rawEnrollment, publisherWireLimit, &p.enrollment) != nil {
		return fail()
	}
	e := &p.enrollment
	draft, err := records.ParseDraft(e.Catalog)
	if err != nil || !bytes.Equal(e.Catalog, draft.Export()) || e.Version != 1 ||
		e.Policy != publisherDigest(raw) || e.Profile != p.policy.Profile {
		return fail()
	}
	zone, err := publisherZone(p.policy, draft, e.Serial)
	if err != nil || publisherDigest(zone) != e.ZoneHash || !s.consistent(false) {
		return fail()
	}
	return p, nil
}

func enrollInitialPublication(root *publisherStore, openErr error, files ownerFiles) (management *recordStore, result error) {
	defer func() {
		managementKnown := management == nil || publisherCloseManagement(management)
		if root == nil || root.disk == nil {
			return
		}
		if !managementKnown {
			root.disk.uncertain = true
		}
		if !root.closeInputs() {
			result = ErrUnavailable
		}
		root.disk.closeLock() // Unknown input/M closure retains the root lock.
		if root.disk.uncertain || root.disk.held[7] >= 0 {
			result = ErrUnavailable
		}
	}()
	if openErr != nil || root == nil || root.disk == nil || root.policy == nil || files == nil {
		return nil, ErrConfiguration
	}
	var cp *ownercheckpoint.Checkpoint
	management, cp, result = publisherReadManagement(files, root.policy, true)
	if result != nil {
		return management, result
	}
	meta := cp.Summary()
	initial, err := management.readNode(9, 65536)
	policy, err2 := management.readNode(3, 8192)
	op, err3 := parseOwnerPolicy(policy)
	draft, err4 := records.ParseDraft(root.enrollment.Catalog)
	if err != nil || err2 != nil || err3 != nil || err4 != nil ||
		meta.Phase != ownercheckpoint.Ready || meta.Generation != 1 || meta.HasAck || meta.HasPending ||
		!bytes.Equal(initial, root.enrollment.Catalog) || !bytes.Equal(cp.IntendedCatalog(), initial) ||
		!bytes.Equal(catalogZones(draft), op.zones) || !management.consistent(false) || !management.nextAbsent() {
		return management, ErrConfiguration
	}
	next := &publisherState{Version: 1, Phase: "Recovery", Policy: root.enrollment.Policy,
		Incarnation: root.policy.Incarnation, Epoch: 1, MaxGeneration: meta.Generation,
		Serial: root.enrollment.Serial, ReservedSerial: root.enrollment.Serial,
		Catalog: bytes.Clone(initial), ZoneHash: root.enrollment.ZoneHash,
		ManagementGeneration: meta.Generation, ManagementHash: publisherDigest(management.staged)}
	if !next.validate(root.policy, root.enrollment.Policy) {
		return management, ErrConfiguration
	}
	root.disk.staged = publisherStateBytes(next)
	if len(root.disk.staged) == 0 || root.disk.commitBound(management) != nil {
		return management, ErrUnavailable
	}
	root.state = next
	return management, nil
}

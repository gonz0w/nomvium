// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

// New retained synthetic files only; existing root-role metadata projection and
// deterministic public authentication fixture. No root, child, socket, DNS,
// credential provisioning or native qualification is exercised.
func initialPublicationFixture(t *testing.T) (*publicationFiles, *reviewFiles, *publisherPolicy) {
	t.Helper()
	mf, _, manager, _, session := newReviewFiles(t)
	if manager.Logout(session) != nil {
		t.Fatal("fixture logout")
	}
	mf.stableDirectoryLinks = true
	// Change only this test's newly created fixture before it is opened.
	if err := os.WriteFile(mf.path(ownerNames()[8]), reviewCheckpoint(reviewPolicy, 1, 1), 0600); err != nil {
		t.Fatal(err)
	}
	p := publicationFixturePolicy()
	policy, _ := json.Marshal(p)
	draft, _ := records.ParseDraft([]byte(reviewCatalog))
	zone, err := publisherZone(p, draft, 41)
	if err != nil {
		t.Fatal(err)
	}
	e := publisherEnrollment{1, publisherDigest(policy), p.Profile, 41, draft.Export(), publisherDigest(zone)}
	enrollment, _ := json.Marshal(e)
	if err := os.MkdirAll(mf.path(publisherNames()[6]), 0750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{publisherNames()[3]: policy, publisherNames()[7]: {}, publisherNames()[9]: enrollment} {
		mode := os.FileMode(0640)
		if name == publisherNames()[3] {
			mode = 0644
		} else if name == publisherNames()[7] {
			mode = 0600
		}
		if err := os.WriteFile(mf.path(name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	rf := &reviewFiles{root: mf.root, held: map[int]string{}, calls: map[string]int{}, stableDirectoryLinks: true}
	t.Cleanup(func() {
		for fd := range rf.held {
			if err := rf.nativeVerifierFiles.close(fd); err != nil {
				t.Error(err)
			}
			delete(rf.held, fd)
		}
	})
	return &publicationFiles{reviewFiles: rf, rootWriter: true}, mf, p
}

func TestInitialPublicationCreatesRecoveryWithoutNativeAcceptance(t *testing.T) {
	rf, mf, p := initialPublicationFixture(t)
	root, err := openInitialPublication(rf)
	management, err := enrollInitialPublication(root, err, mf)
	if err != nil || root.disk.held[7] >= 0 || management.held[7] >= 0 {
		t.Fatal("fresh protected enrollment failed", err)
	}
	raw, err := os.ReadFile(rf.path(publisherNames()[8]))
	policy, _ := json.Marshal(p)
	s, e := parsePublisherState(raw, p, publisherDigest(policy))
	if err != nil || e != nil || s.Phase != "Recovery" || s.Epoch != 1 || s.MaxGeneration != 1 ||
		s.Serial != 41 || s.ReservedSerial != 41 || s.ManagementGeneration != 1 ||
		s.ManagementHash != publisherDigest(reviewCheckpoint(reviewPolicy, 1, 1)) ||
		s.AckGeneration != 0 || s.AckReceipt != "" || len(s.Pending) != 0 || !bytes.Equal(s.Catalog, []byte(reviewCatalog)) {
		t.Fatal("enrollment invented acceptance or lost the actual frame floor")
	}
	cp, _ := ownercheckpoint.Parse(reviewCheckpoint(reviewPolicy, 1, 1))
	op, _ := parseOwnerPolicy([]byte(reviewPolicy))
	draft, _ := records.ParseDraft([]byte(reviewCatalog))
	if ownerPublisherProvenance(&recordStore{files: mf}, op, draft, cp, nil) == nil {
		t.Fatal("ordinary management accepted unverified Recovery baseline")
	}
	again, e := openInitialPublication(rf)
	if _, e = enrollInitialPublication(again, e, mf); e == nil {
		t.Fatal("existing ledger was silently re-enrolled")
	}
}

func TestInitialPublicationRefusesExistingOrStaleInputs(t *testing.T) {
	for _, fault := range []string{"state", "next", "stale-management", "wrong-enrollment"} {
		t.Run(fault, func(t *testing.T) {
			rf, mf, _ := initialPublicationFixture(t)
			name, data := publisherNames()[8], []byte("retained appeared state")
			switch fault {
			case "next":
				name = publisherNext
			case "stale-management":
				name, data = ownerNames()[8], reviewCheckpoint(reviewPolicy, 2, 1)
			case "wrong-enrollment":
				name, data = publisherNames()[9], []byte("invalid enrollment declaration")
			}
			if err := os.WriteFile(rf.path(name), data, 0640); err != nil {
				t.Fatal(err)
			}
			root, err := openInitialPublication(rf)
			if _, err = enrollInitialPublication(root, err, mf); err == nil || rf.calls["create"] != 0 {
				t.Fatal("invalid initial binding reached a write")
			}
			back, err := os.ReadFile(rf.path(name))
			if err != nil || !bytes.Equal(back, data) {
				t.Fatal("appeared or invalid evidence changed")
			}
		})
	}
}

func TestInitialPublicationRefusesDriftBeforeRename(t *testing.T) {
	for _, fault := range []string{"corrupt-write", "second-read", "reader-close", "management", "declaration"} {
		t.Run(fault, func(t *testing.T) {
			rf, mf, _ := initialPublicationFixture(t)
			files := &enrollmentFaultFiles{ownerFiles: rf, fixture: rf.reviewFiles, next: publisherNext, fault: fault}
			switch fault {
			case "management":
				files.afterWrite = func() { replaceEnrollmentFile(t, mf.path(ownerNames()[8])) }
			case "declaration":
				files.afterWrite = func() { replaceEnrollmentFile(t, rf.path(publisherNames()[9])) }
			}
			root, err := openInitialPublication(files)
			if _, err = enrollInitialPublication(root, err, mf); err != ErrUnavailable || rf.calls["rename"] != 0 {
				t.Fatal("failed to stop before ledger rename", err, rf.calls["rename"])
			}
			if _, err := os.Lstat(rf.path(publisherNames()[8])); !os.IsNotExist(err) {
				t.Fatal("installed ledger", err)
			}
			if _, err := os.Stat(rf.path(publisherNext)); err != nil || root.state != nil || root.disk.outcome != checkpointUnchanged || len(mf.held) != 0 {
				t.Fatal("wrong evidence, outcome or management cleanup")
			}
			if fault == "reader-close" {
				if !root.disk.uncertain || len(rf.held) != 1 || rf.held[root.disk.held[7]] != publisherNames()[7] {
					t.Fatal("lost root lock on uncertain reader cleanup")
				}
			} else if len(rf.held) != 0 {
				t.Fatal("known descriptors leaked")
			}
		})
	}
}

func TestInitialPublicationManagementDriftAfterRename(t *testing.T) {
	rf, mf, _ := initialPublicationFixture(t)
	files := &enrollmentFaultFiles{ownerFiles: rf, fixture: rf.reviewFiles, next: publisherNext}
	files.afterRename = func() { replaceEnrollmentFile(t, mf.path(ownerNames()[8])) }
	root, err := openInitialPublication(files)
	if _, err = enrollInitialPublication(root, err, mf); err != ErrUnavailable || root.state != nil || root.disk.outcome != checkpointCommitUnknown {
		t.Fatal("source drift confirmed a ledger or claimed no change", err)
	}
	data, err := os.ReadFile(rf.path(publisherNames()[8]))
	if err != nil || !bytes.Equal(data, root.disk.staged) || rf.calls["rename"] != 1 || len(rf.held)+len(mf.held) != 0 {
		t.Fatal("wrong retained ledger, retry or leaked descriptors", err)
	}
}

func TestInitialPublicationFaultsNeverBecomeClean(t *testing.T) {
	for _, fault := range []string{"short-write", "file-sync", "rename", "directory-sync", "management-close"} {
		t.Run(fault, func(t *testing.T) {
			rf, mf, p := initialPublicationFixture(t)
			if fault == "management-close" {
				mf.fault = "nonlock-close"
			} else {
				rf.fault = fault
			}
			root, err := openInitialPublication(rf)
			if _, err = enrollInitialPublication(root, err, mf); err == nil {
				t.Fatal("injected failure reported success")
			}
			if raw, err := os.ReadFile(rf.path(publisherNames()[8])); err == nil {
				policy, _ := json.Marshal(p)
				s, err := parsePublisherState(raw, p, publisherDigest(policy))
				if err != nil || s.Phase != "Recovery" || s.AckGeneration != 0 {
					t.Fatal("failure installed Clean/acknowledged state")
				}
			}
			if fault == "management-close" && (!root.disk.uncertain || root.disk.held[7] < 0) {
				t.Fatal("unknown management cleanup released root lifetime")
			}
		})
	}
	if RunInitialPublicationEnrollment() != ErrNativeQualification {
		t.Fatal("installed initial enrollment bypassed qualification")
	}
}

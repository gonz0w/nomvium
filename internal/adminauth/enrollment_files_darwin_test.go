// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"os"
	"testing"
)

// Connected Mac APFS changes directory link count during first enrollment.
// Preserve that honest physical-adapter refusal separately from projected-target
// fixtures. It supplies no OpenBSD filesystem/durability qualification.
func TestEnrollmentAPFSDirectoryLinkRefusal(t *testing.T) {
	f, b, _, _, _ := newReviewFiles(t)
	if err := os.Rename(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".native-links-retained"); err != nil {
		t.Fatal(err)
	}
	s, err := loadRecordSeed(b, f)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.closeStartup(); s.closeLock() }()
	before := s.facts[6].links
	err = s.commit()
	actual, e := f.fstat(s.held[6])
	if e != nil {
		t.Fatal(e)
	}
	if actual.links == before {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != ErrUnavailable || s.outcome != checkpointCommitUnknown {
		t.Fatal("changed physical directory metadata accepted")
	}
	data, e := s.readNode(8, 196608)
	if e != nil || !bytes.Equal(data, s.staged) || !s.nextAbsent() {
		t.Fatal("wrong retained uncertain enrollment")
	}
}

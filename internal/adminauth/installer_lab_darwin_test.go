// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && !nomvium_publisher

package adminauth

import "testing"

func TestLabManagementReadback(t *testing.T) {
	in := LabInputs{Policy: []byte(reviewPolicy), Initial: []byte(reviewCatalog), incarnation: "owner-a"}
	valid := reviewCheckpoint(reviewPolicy, 1, 1)
	if !in.Prepared(valid) {
		t.Fatal("generation one rejected")
	}
	for _, bad := range [][]byte{reviewCheckpoint(reviewPolicy, 2, 1), reviewCheckpoint(reviewPolicy, 1, 2), reviewCheckpoint(reviewPolicy+"x", 1, 1), valid[:len(valid)-1]} {
		if in.Prepared(bad) {
			t.Fatal("accepted wrong generation, pending state, policy or truncation")
		}
	}
	in.Initial = []byte(reviewCandidate)
	if in.Prepared(valid) {
		t.Fatal("accepted a different initial catalog")
	}
}

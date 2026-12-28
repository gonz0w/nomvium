// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab

package main

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
)

//go:embed handoff-rc.sh
var automaticRC []byte

// Write the startup entry last. Only immutable files belong in this list.
func installAutomatic(member [32]byte, place func(labFile) bool, files []labFile) bool {
	if !protectedParent("/etc") || !absent("/etc/rc.local") {
		return false
	}
	rc := labFile{"/etc/rc.local", 0, 0500, automaticRC}
	pins := fmt.Sprintf("SHA256 (%s) = %x\nSHA256 (%s) = %s\n", stockMember, member, labChild, enrollmentPin)
	for _, f := range append(files, rc) {
		pins += fmt.Sprintf("SHA256 (%s) = %x\n", f.name, sha256.Sum256(f.data))
	}
	return place(labFile{"/root/handoff.sha256", 0, 0400, []byte(pins)}) && place(rc)
}

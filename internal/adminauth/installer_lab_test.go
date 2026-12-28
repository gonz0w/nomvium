// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && !nomvium_publisher

package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestLabManagementBinding(t *testing.T) {
	instance := sha256.Sum256([]byte("test instance"))
	other := sha256.Sum256([]byte("other instance"))
	v := sha256.Sum256([]byte("test digest"))
	verifier := "nomvium-admin-verifier-v1\nprincipal=admin\nverifier=" + hex.EncodeToString(v[:]) + "\npolicy=lab-owner\n"
	policy := "nomvium-owner-policy-v1\nprincipal=admin\nreference=lab-owner\nincarnation=lab-" + hex.EncodeToString(instance[:12]) + "\nzone=lan\tprivate.lab.example.\tforward\n"
	initial := `{"records":[],"version":1,"zones":[{"id":"lan","kind":"forward","name":"private.lab.example."}]}`
	var wire [2048]byte
	copy(wire[:], instance[:])
	pos := 38
	for i, s := range []string{verifier, policy, initial} {
		binary.BigEndian.PutUint16(wire[32+2*i:], uint16(len(s)))
		pos += copy(wire[pos:], s)
	}
	pin := sha256.Sum256(wire[:])
	got, ok := ParseLabInputs(wire, pin, instance)
	if !ok || string(got.Policy) != policy || string(got.Initial) != initial || string(got.Verifier) != verifier || got.Prepared(nil) {
		t.Fatal("canonical fixture")
	}
	if _, ok := ParseLabInputs(wire, pin, other); ok {
		t.Fatal("replay")
	}
	for i := range wire {
		changed := wire
		changed[i] ^= 1
		if _, ok := ParseLabInputs(changed, pin, instance); ok {
			t.Fatalf("changed byte %d", i)
		}
	}
	for _, i := range []int{32, 34, 36, pos, bytes.Index(wire[:], []byte("admin\n")), bytes.Index(wire[:], []byte("lab-owner")), bytes.Index(wire[:], []byte("incarnation=")) + 12, bytes.LastIndex(wire[:], []byte("private.lab.example."))} {
		bad := wire
		bad[i] ^= 1
		if _, ok := ParseLabInputs(bad, sha256.Sum256(bad[:]), instance); ok {
			t.Fatalf("invalid signed fixture at %d", i)
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"github.com/gonz0w/nomvium/internal/installbinding"
	"testing"
)

func TestStockSector(t *testing.T) {
	var b [2048]byte
	a := installbinding.Assignment{Instance: installbinding.Digest{1}, Catalog: sha256.Sum256([]byte("cat")), RPZ: sha256.Sum256([]byte("zone"))}
	copy(b[:], a.Instance[:])
	binary.BigEndian.PutUint16(b[32:], 3)
	binary.BigEndian.PutUint16(b[34:], 4)
	copy(b[36:], "catzone")
	if !matchesSite(&b, a) {
		t.Fatal("valid site rejected")
	}
	for i := range b {
		b[i] ^= 1
		if matchesSite(&b, a) {
			t.Fatalf("changed byte %d accepted", i)
		}
		b[i] ^= 1
	}
	b[32] = 255
	if matchesSite(&b, a) {
		t.Fatal("oversize accepted")
	}
}

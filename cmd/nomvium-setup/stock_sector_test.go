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
	for _, tc := range []struct {
		ok, corrupt, want bool
	}{{true, false, true}, {false, false, false}, {true, true, false}} {
		calls := 0
		got := readStockSite(a, func(path string, dev int, out *[2048]byte) bool {
			calls++
			if path != "/dev/rcd2c" || dev != (15<<8|130) {
				t.Fatal("wrong optical input")
			}
			*out = b
			if tc.corrupt {
				out[36] ^= 1
			}
			return tc.ok
		})
		if calls != 1 || got != tc.want {
			t.Fatalf("case %+v: reads %d, result %v", tc, calls, got)
		}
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

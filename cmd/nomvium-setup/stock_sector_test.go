// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/gonz0w/nomvium/internal/installbinding"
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
	const read = "NV_STOCK_SITE_READ\n"
	const matched = read + "NV_STOCK_SITE_MATCHED\n"
	const observed = matched + "NV_STOCK_SITE_OBSERVED\n"
	for _, tc := range []struct {
		name               string
		failRead, corrupt  bool
		loseAt, failMarker int
		reads              int
		trace              string
	}{
		{"valid", false, false, 0, 0, 1, observed},
		{"no grant", false, false, 1, 0, 0, ""},
		{"read refused", true, false, 0, 0, 1, ""},
		{"corrupt", false, true, 0, 0, 1, read},
		{"lost target", false, false, 2, 0, 1, matched},
		{"first marker", false, false, 0, 1, 1, ""},
		{"second marker", false, false, 0, 2, 1, read},
		{"last marker", false, false, 0, 3, 1, matched},
	} {
		calls, checks, markers := 0, 0, 0
		var trace string
		got := readStockSite(a, func(path string, dev int, out *[2048]byte) bool {
			calls++
			if path != "/dev/rcd2c" || dev != (15<<8|130) {
				t.Fatal("wrong optical input")
			}
			*out = b
			if tc.corrupt {
				out[36] ^= 1
			}
			return !tc.failRead
		}, func() bool {
			checks++
			return checks != tc.loseAt
		}, func(s string) bool {
			markers++
			if markers == tc.failMarker {
				return false
			}
			trace += s
			return true
		})
		if calls != tc.reads || got != (tc.trace == observed) || trace != tc.trace {
			t.Fatalf("%s: reads %d, result %v, trace %q", tc.name, calls, got, trace)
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

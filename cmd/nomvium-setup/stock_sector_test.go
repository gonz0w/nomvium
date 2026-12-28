// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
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

func TestStockOpticalTransfers(t *testing.T) {
	for _, tc := range []struct {
		size, lose, short, fail, calls int
		ok                             bool
	}{
		{2048, 0, 0, 0, 1, true}, {4096, 0, 0, 0, 2, true},
		{4095, 0, 0, 0, 0, false}, {6144, 0, 0, 0, 0, false},
		{4096, 1, 0, 0, 0, false}, {4096, 2, 0, 0, 1, false},
		{4096, 0, 1, 0, 1, false}, {4096, 0, 2, 0, 2, false},
		{4096, 0, 0, 1, 1, false}, {4096, 0, 0, 2, 2, false},
	} {
		dst := make([]byte, tc.size)
		calls, checks := 0, 0
		var gate func(*[2048]byte) bool
		if tc.size == 4096 {
			gate = func(*[2048]byte) bool { return true }
		}
		ok := readOpticalSectors(dst, func() bool {
			checks++
			return checks != tc.lose
		}, func(b []byte) (int, error) {
			calls++
			if len(b) != 2048 || cap(b) != 2048 || calls > tc.calls || &b[0] != &dst[(calls-1)*2048] {
				t.Fatalf("unexpected optical transfer %d for %+v", calls, tc)
			}
			if calls == tc.short {
				return 2047, nil
			}
			if calls == tc.fail {
				return 2048, io.EOF
			}
			return 2048, nil
		}, gate)
		if calls != tc.calls || ok != tc.ok {
			t.Fatalf("%+v: calls=%d ok=%v", tc, calls, ok)
		}
	}
}

func TestStockPrivateReadRequiresPublicMatch(t *testing.T) {
	a := installbinding.Assignment{Instance: installbinding.Digest{1}, Catalog: sha256.Sum256([]byte("cat")), RPZ: sha256.Sum256([]byte("zone"))}
	for _, tc := range []struct {
		name           string
		reads, reports int
	}{
		{"valid", 2, 1}, {"wrong instance", 1, 0}, {"changed catalog", 1, 0},
		{"changed RPZ", 1, 0}, {"padding", 1, 0}, {"missing gate", 0, 0},
		{"marker failed", 1, 1}, {"lost during marker", 1, 1}, {"private read failed", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst [4096]byte
			reads, reports := 0, 0
			held := true
			gate := publicSiteGate(a, func(s string) bool {
				if reads != 1 || s != "NV_STOCK_PUBLIC_MATCHED\n" {
					t.Fatal("unexpected public observation")
				}
				reports++
				held = tc.name != "lost during marker"
				return tc.name != "marker failed"
			})
			if tc.name == "missing gate" {
				gate = nil
			}
			ok := readOpticalSectors(dst[:], func() bool { return held }, func(b []byte) (int, error) {
				reads++
				if reads == 2 {
					if reports != 1 || !held {
						t.Fatal("premature private read")
					}
					if tc.name == "private read failed" {
						return 0, io.EOF
					}
					return len(b), nil
				}
				copy(b, a.Instance[:])
				binary.BigEndian.PutUint16(b[32:], 3)
				binary.BigEndian.PutUint16(b[34:], 4)
				copy(b[36:], "catzone")
				switch tc.name {
				case "wrong instance":
					b[0]++
				case "changed catalog":
					b[36]++
				case "changed RPZ":
					b[39]++
				case "padding":
					b[2047]++
				}
				return len(b), nil
			}, gate)
			if ok != (tc.name == "valid") || reads != tc.reads || reports != tc.reports {
				t.Fatalf("ok=%v reads=%d reports=%d", ok, reads, reports)
			}
		})
	}
}

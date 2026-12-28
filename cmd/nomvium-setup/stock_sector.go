// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

// Only the fixed synthetic fixture can be used. Never parse a filesystem
// or take policy or trust keys from the optical drive.
func matchesSite(b *[2048]byte, a installbinding.Assignment) bool {
	n, m := int(binary.BigEndian.Uint16(b[32:])), int(binary.BigEndian.Uint16(b[34:]))
	end := 36 + n + m
	return n > 0 && m > 0 && end <= len(b) && a.Instance != (installbinding.Digest{}) &&
		bytes.Equal(b[:32], a.Instance[:]) && sha256.Sum256(b[36:36+n]) == a.Catalog &&
		sha256.Sum256(b[36+n:end]) == a.RPZ && bytes.Equal(b[end:], make([]byte, len(b)-end))
}

// OpenBSD 8.0 amd64 raw optical device, unit 2, partition c.
// Emit only fixed phase names. An unreported phase is never inferred
// from process exit, a package registration or an earlier marker.
func readStockSite(a installbinding.Assignment, read func(string, int, *[2048]byte) bool, current func() bool, report func(string) bool) bool {
	var sector [2048]byte
	return current() && read("/dev/rcd2c", 15<<8|(2*64+2), &sector) &&
		report("NV_STOCK_SITE_READ\n") && matchesSite(&sector, a) &&
		report("NV_STOCK_SITE_MATCHED\n") && current() &&
		report("NV_STOCK_SITE_OBSERVED\n")
}

// Keep the same descriptor and advance by one raw CD sector per read.
// A combined 4096-byte request timed out on the lab ATAPI device.
func readOpticalSectors(dst []byte, current func() bool, read func([]byte) (int, error), siteGate func(*[2048]byte) bool) bool {
	if (len(dst) != 2048 && len(dst) != 4096) || (len(dst) == 4096) != (siteGate != nil) {
		return false
	}
	for off := 0; off < len(dst); off += 2048 {
		if off == 2048 && (!current() || !siteGate((*[2048]byte)(dst))) {
			return false
		}
		if !current() {
			return false
		}
		n, err := read(dst[off : off+2048 : off+2048])
		if err != nil || n != 2048 {
			return false
		}
	}
	return true
}

// Check the public fixture before requesting any management bytes.
// This intermediate observation cannot attest the second read or close.
func publicSiteGate(a installbinding.Assignment, report func(string) bool) func(*[2048]byte) bool {
	return func(public *[2048]byte) bool {
		return matchesSite(public, a) && report("NV_STOCK_PUBLIC_MATCHED\n")
	}
}

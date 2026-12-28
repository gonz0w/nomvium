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
func readStockSite(a installbinding.Assignment, read func(string, int, *[2048]byte) bool) bool {
	var sector [2048]byte
	return read("/dev/rcd2c", 15<<8|2*64+2, &sector) && matchesSite(&sector, a)
}

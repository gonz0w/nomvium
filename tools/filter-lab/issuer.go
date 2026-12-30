// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

// The host supplies measurements of its own run over private pipes. Derive
// the two site digests from successful compiler output, never guest claims.
func issue(in io.Reader, out io.Writer) bool {
	return issueProfile(in, out, false)
}

func issueProfile(in io.Reader, out io.Writer, stock bool) bool {
	launch, authorize := installbinding.LaunchIssuer()
	if authorize == nil {
		return false
	}
	if n, err := out.Write(launch); err != nil || n != len(launch) {
		return false
	}
	var a installbinding.Assignment
	for _, p := range []*installbinding.Digest{&a.Instance, &a.Kernel, &a.Setup, &a.Launcher} {
		if _, err := io.ReadFull(in, p[:]); err != nil {
			return false
		}
	}
	if binary.Read(in, binary.BigEndian, &a.Device) != nil || binary.Read(in, binary.BigEndian, &a.Inode) != nil {
		return false
	}
	if stock {
		if a.Device != 0 || a.Inode != 2 || a.Instance != sha256.Sum256(launch) {
			return false
		}
		a.StockWD0 = true
	}
	data, err := fixture()
	if err != nil {
		return false
	}
	a.Catalog = sha256.Sum256([]byte(data["filter.catalog"]))
	a.RPZ = sha256.Sum256([]byte(data["filter-a.rpz"]))
	key, sign := installbinding.Issuer(a)
	if sign == nil {
		return false
	}
	var endpoint, challenge installbinding.Digest
	for _, v := range []*installbinding.Digest{&endpoint, &challenge} {
		if _, err := io.ReadFull(in, v[:]); err != nil {
			return false
		}
	}
	proof := authorize(a, endpoint, challenge, key)
	if proof == nil {
		return false
	}
	if n, err := out.Write(proof); err != nil || n != len(proof) {
		return false
	}
	if n, err := out.Write(key); err != nil || n != len(key) {
		return false
	}
	var nonce installbinding.Digest
	if _, err := io.ReadFull(in, nonce[:]); err != nil {
		return false
	}
	var extra [1]byte
	if n, err := in.Read(extra[:]); n != 0 || err != io.EOF {
		return false
	}
	sig := sign(nonce)
	if sig == nil {
		return false
	}
	n, err := out.Write(sig)
	return err == nil && n == len(sig)
}

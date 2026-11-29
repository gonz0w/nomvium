// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func filterReadback(r io.Reader, want filtering.Artifact) error {
	if r == nil || !validFilterArtifact(want) {
		return ErrUnavailable
	}
	h := sha256.New()
	// One fixed small copy buffer; a 64MiB RPZ is never materialized in P.
	var buffer [32768]byte
	n, e := io.CopyBuffer(h, io.LimitReader(r, filtering.MaxArtifactBytes+1), buffer[:])
	if e != nil || n != want.Bytes || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return ErrUnavailable
	}
	return nil
}

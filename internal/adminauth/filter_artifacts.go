// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type filterStageReader struct {
	ctx context.Context
	r   io.Reader
}

func (r filterStageReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

type filterStageWriter struct {
	ctx context.Context
	w   io.Writer
}

func (w filterStageWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.w.Write(p)
}

func (w filterStageWriter) WriteString(s string) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return io.WriteString(w.w, s)
}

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

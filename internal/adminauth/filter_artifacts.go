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
	if err := filtering.ContextErr(r.ctx); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

type filterStageWriter struct {
	ctx context.Context
	w   io.Writer
}

func (w filterStageWriter) Write(p []byte) (int, error) {
	if err := filtering.ContextErr(w.ctx); err != nil {
		return 0, err
	}
	return w.w.Write(p)
}

func (w filterStageWriter) WriteString(s string) (int, error) {
	if err := filtering.ContextErr(w.ctx); err != nil {
		return 0, err
	}
	return io.WriteString(w.w, s)
}

// Copy a blocking file stream through its declared length. Never forward
// an overflow byte or retry a read that made no progress.
func copyFilterArtifact(dst io.Writer, src io.Reader, size int64) error {
	if dst == nil || src == nil || size < 0 || size > filtering.MaxArtifactBytes {
		return ErrUnavailable
	}
	var block [32 << 10]byte
	for {
		request := min(int64(len(block)), size)
		// At the limit request one byte solely to establish EOF.
		n, err := src.Read(block[:max(1, request)])
		if n < 0 || int64(n) > request || n == 0 && err == nil || err != nil && err != io.EOF {
			return ErrUnavailable
		}
		if n > 0 {
			if written, e := dst.Write(block[:n]); e != nil || written != n {
				return ErrUnavailable
			}
			size -= int64(n)
		}
		if err == io.EOF {
			if size != 0 {
				return ErrUnavailable
			}
			return nil
		}
	}
}

func filterReadback(r io.Reader, want filtering.Artifact) error {
	if r == nil || !validFilterArtifact(want) {
		return ErrUnavailable
	}
	h := sha256.New()
	if copyFilterArtifact(h, r, want.Bytes) != nil || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return ErrUnavailable
	}
	return nil
}

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type stalledFilterFile struct {
	reads int
	next  io.Reader
}

func (r *stalledFilterFile) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 1 {
		return 0, nil
	}
	return r.next.Read(p)
}

func TestFilterReadbackBounds(t *testing.T) {
	for _, size := range []int{0, 17, 32768, 32769} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			raw := strings.Repeat("a", size)
			want := filtering.Artifact{Bytes: int64(size), SHA256: publisherDigest([]byte(raw))}
			for _, input := range []io.Reader{strings.NewReader(raw), iotest.DataErrReader(strings.NewReader(raw)), iotest.OneByteReader(strings.NewReader(raw))} {
				if err := filterReadback(input, want); err != nil {
					t.Fatalf("complete bytes rejected: %v", err)
				}
			}
			const extra = 65536
			trailing := strings.NewReader(raw + strings.Repeat("x", extra))
			if filterReadback(trailing, want) != ErrUnavailable || trailing.Len() != extra-1 {
				t.Errorf("read %d excess bytes", extra-trailing.Len())
			}
			stalled := &stalledFilterFile{next: strings.NewReader(raw)}
			if filterReadback(stalled, want) != ErrUnavailable || stalled.reads != 1 {
				t.Errorf("retried stalled file: %d reads", stalled.reads)
			}
			broken := io.MultiReader(strings.NewReader(raw), iotest.ErrReader(errors.Join(io.EOF, io.ErrUnexpectedEOF)))
			if filterReadback(broken, want) != ErrUnavailable {
				t.Fatal("lost final read failure")
			}
		})
	}
}

type failingFilterCopy struct {
	calls int
	short bool
}

func (w *failingFilterCopy) Write(p []byte) (int, error) {
	w.calls++
	if w.short {
		return len(p) - 1, nil
	}
	return len(p), io.ErrClosedPipe
}

func TestFilterArtifactCopyFailures(t *testing.T) {
	const block = 32 << 10
	raw := strings.Repeat("a", block+1)
	for _, short := range []bool{false, true} {
		input := strings.NewReader(raw)
		dst := &failingFilterCopy{short: short}
		if copyFilterArtifact(dst, input, int64(len(raw))) != ErrUnavailable || dst.calls != 1 || input.Len() != 1 {
			t.Fatalf("copy continued after failed write: calls=%d remaining=%d", dst.calls, input.Len())
		}
	}
	for _, size := range []int64{-1, filtering.MaxArtifactBytes + 1} {
		input := strings.NewReader(raw)
		if copyFilterArtifact(io.Discard, input, size) != ErrUnavailable || input.Len() != len(raw) {
			t.Fatal("invalid length reached the reader")
		}
	}
	if copyFilterArtifact(io.Discard, strings.NewReader(raw), int64(len(raw)+1)) != ErrUnavailable {
		t.Fatal("accepted truncated file")
	}
}

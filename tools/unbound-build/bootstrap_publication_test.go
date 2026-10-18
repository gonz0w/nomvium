// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCOwnerFailureReadRejectsUnsafeHeldStream(t *testing.T) {
	for _, kind := range []string{"mode", "extra-link", "unlinked", "read-only"} {
		t.Run(kind, func(t *testing.T) {
			q, files := bootstrapRouteFixture(t)
			r := q.files[1]
			if _, err := files[1].Write([]byte("synthetic failed stream\n")); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "mode":
				if err := os.Chmod(r.path, 0644); err != nil {
					t.Fatal(err)
				}
			case "extra-link":
				if err := os.Link(r.path, r.path+"-alias"); err != nil {
					t.Fatal(err)
				}
			case "unlinked":
				if err := os.Remove(r.path); err != nil {
					t.Fatal(err)
				}
			case "read-only":
				f, err := os.OpenFile(r.path, syscall.O_RDONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				r.file = f
			}
			result, err := readBootstrapFailurePublication(r, q.uid)
			data := result.Bytes
			if err == nil || data != nil {
				t.Fatal("unsafe C failure stream exported", kind, len(data), err)
			}
		})
	}
}

type publicationReaderAt func([]byte, int64) (int, error)

func (f publicationReaderAt) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

func TestPublicationReadOriginalErrorsAndBounds(t *testing.T) {
	original := errors.New("original publication read failed")
	for _, kind := range []string{"short", "zero", "negative", "excess", "error", "full-error", "full-eof", "late-success", "expired-entry", "empty"} {
		t.Run(kind, func(t *testing.T) {
			reads, checks := 0, 0
			source := publicationReaderAt(func(p []byte, off int64) (int, error) {
				reads++
				if reads > 1 {
					t.Fatal("failed read retried")
				}
				copy(p, bytes.Repeat([]byte{'x'}, len(p)))
				switch kind {
				case "short":
					return len(p) - 1, nil
				case "zero":
					return 0, nil
				case "negative":
					return -1, original
				case "excess":
					return len(p) + 1, original
				case "error":
					return 0, original
				case "full-error":
					return len(p), original
				case "full-eof":
					return len(p), io.EOF
				default:
					return len(p), nil
				}
			})
			size := int64(64)
			if kind == "empty" {
				size = 0
			}
			result, err := readBootstrapPublication(source, size, 64, func() error {
				checks++
				if kind == "expired-entry" || reads > 0 {
					return context.DeadlineExceeded
				}
				return nil
			})
			if kind == "empty" {
				if err != nil || !result.Attempted || result.Bytes == nil || reads != 0 {
					t.Fatal(result, reads, err)
				}
				return
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("lost deadline", err)
			}
			if kind == "expired-entry" {
				if result.Attempted || result.Bytes != nil || reads != 0 {
					t.Fatal("expired entry read payload", result, reads)
				}
				return
			}
			if !result.Attempted || reads != 1 || checks != 2 {
				t.Fatal("bad original attempt inventory", result.Attempted, reads, checks)
			}
			if kind == "negative" || kind == "excess" || kind == "error" || kind == "full-error" {
				if !errors.Is(err, original) {
					t.Fatal("original IO error lost", err)
				}
			}
			if kind == "full-eof" && !errors.Is(err, io.EOF) {
				t.Fatal("full-count EOF suppressed", err)
			}
			want := 0
			if kind == "short" {
				want = 63
			}
			if kind == "full-error" || kind == "full-eof" || kind == "late-success" {
				want = 64
			}
			if len(result.Bytes) != want {
				t.Fatal("wrong original prefix", len(result.Bytes), want)
			}
		})
	}
	for _, kind := range []string{"negative-size", "negative-limit", "over-limit", "missing-guard", "missing-reader"} {
		t.Run(kind, func(t *testing.T) {
			size, limit := int64(1), int64(64)
			var reader io.ReaderAt = bytes.NewReader([]byte("x"))
			guard := installedNoDeadline
			switch kind {
			case "negative-size":
				size = -1
			case "negative-limit":
				limit = -1
			case "over-limit":
				limit = cOwnerHistoryMax + 1
			case "missing-guard":
				guard = nil
			case "missing-reader":
				reader = nil
			}
			result, err := readBootstrapPublication(reader, size, limit, guard)
			if err == nil || result.Attempted || result.Bytes != nil {
				t.Fatal("invalid bound/guard accepted", result, err)
			}
		})
	}
}

func TestPublicationReadChunksAndOverflow(t *testing.T) {
	content := bytes.Repeat([]byte("publication\x00\xff"), 8000)
	for _, limit := range []int64{0, 1, 64 << 10, int64(len(content))} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			reads, checks := 0, 0
			source := publicationReaderAt(func(p []byte, off int64) (int, error) {
				reads++
				if len(p) > 32<<10 {
					t.Fatal("read chunk cap")
				}
				return bytes.NewReader(content).ReadAt(p, off)
			})
			result, err := readBootstrapPublication(source, int64(len(content)), limit, func() error { checks++; return nil })
			want := min(len(content), int(limit+1))
			if !bytes.Equal(result.Bytes, content[:want]) || !result.Attempted || (err != nil) != (int64(len(content)) > limit) {
				t.Fatal("extent/cap/prefix", len(result.Bytes), err)
			}
			if reads != (want+(32<<10)-1)/(32<<10) || checks != 2*reads {
				t.Fatal("unbounded read/guard inventory", reads, checks)
			}
		})
	}
}

func publicationSnapshotFixture(t *testing.T) (*cOwnerRoutes, [3]*os.File) {
	t.Helper()
	q, files := bootstrapRouteFixture(t)
	path := filepath.Join(q.rootPath, "history")
	history, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = history.Close() })
	info, err := history.Stat()
	if err != nil {
		t.Fatal(err)
	}
	routes := &cOwnerRoutes{uid: q.uid}
	routes.files[1], routes.files[2] = q.files[1], q.files[2]
	routes.files[3] = bootstrapRoute{file: history, path: path, initial: info, access: syscall.O_RDWR, cap: cOwnerHistoryMax}
	return routes, [3]*os.File{history, files[1], files[2]}
}

func TestCOwnerPublicationSnapshotNeverRepairsObservedFailure(t *testing.T) {
	for _, kind := range []string{"prefix", "empty"} {
		t.Run(kind, func(t *testing.T) {
			routes, files := publicationSnapshotFixture(t)
			original := bytes.Repeat([]byte("original history\n"), 5000)
			stop := 4
			want := original[:32<<10]
			if kind == "empty" {
				original = nil
				want = make([]byte, 0)
				stop = 5
			}
			if _, err := files[0].Write(original); err != nil {
				t.Fatal(err)
			}
			for i, f := range files[1:] {
				if _, err := f.Write([]byte(fmt.Sprintf("failed stream %d", i))); err != nil {
					t.Fatal(err)
				}
			}
			checks := 0
			var out cOwnerCompletionReceipt
			err := snapshotCOwnerPublications(routes, &out, false, func() error {
				checks++
				if checks >= stop {
					return context.DeadlineExceeded
				}
				return nil
			})
			if !errors.Is(err, context.DeadlineExceeded) || !out.HistoryReadAttempted || out.CommandOutputReadAttempted || out.CommandStderrReadAttempted || !bytes.Equal(out.History, want) {
				t.Fatal("first observation lost", len(out.History), out.HistoryReadAttempted, err)
			}
			// A closed original makes any accidental retry fail; safe other streams must
			// still be collected after the ordinary deadline, without that expired guard.
			if err := files[0].Close(); err != nil {
				t.Fatal(err)
			}
			if err := snapshotCOwnerPublications(routes, &out, true, nil); err != nil {
				t.Fatal("retried history or lost independent streams", err)
			}
			if !bytes.Equal(out.History, want) || !out.CommandOutputReadAttempted || !out.CommandStderrReadAttempted || string(out.CommandOutput) != "failed stream 0" || string(out.CommandStderr) != "failed stream 1" {
				t.Fatal("failure snapshot repaired/replaced original")
			}
			for _, f := range files[1:] {
				_ = f.Close()
			}
			if err := snapshotCOwnerPublications(routes, &out, true, nil); err != nil {
				t.Fatal("already observed streams reread", err)
			}
		})
	}
}

func TestCOwnerFailureSnapshotRefusalIsFinal(t *testing.T) {
	routes, files := publicationSnapshotFixture(t)
	if err := files[0].Chmod(0644); err != nil {
		t.Fatal(err)
	}
	var out cOwnerCompletionReceipt
	if err := snapshotCOwnerPublications(routes, &out, true, nil); err == nil || out.History != nil || !out.HistoryReadAttempted {
		t.Fatal("unsafe stream exported or refusal unrecorded", err)
	}
	if err := files[0].Chmod(0600); err != nil {
		t.Fatal(err)
	}
	if _, err := files[0].Write([]byte("later repair")); err != nil {
		t.Fatal(err)
	}
	if err := snapshotCOwnerPublications(routes, &out, true, nil); err != nil || out.History != nil {
		t.Fatal("refused stream repaired/retried", err)
	}
}

func TestPublicationHeldMetadataAndOffset(t *testing.T) {
	for _, kind := range []string{"unchanged", "same-bytes-rewrite"} {
		t.Run(kind, func(t *testing.T) {
			q, files := bootstrapRouteFixture(t)
			content := []byte("original publication\n")
			if _, err := files[1].Write(content); err != nil {
				t.Fatal(err)
			}
			if _, err := files[1].Seek(7, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			checks := 0
			result, err := readBootstrapHeldPublication(q.files[1], q.uid, func() error {
				checks++
				if kind == "same-bytes-rewrite" && checks == 3 {
					return os.WriteFile(q.files[1].path, content, 0600)
				}
				return nil
			})
			if (err != nil) != (kind != "unchanged") || !result.Attempted || !bytes.Equal(result.Bytes, content) {
				t.Fatal("metadata/original bytes", result.Attempted, err)
			}
			off, e := files[1].Seek(0, io.SeekCurrent)
			if e != nil || off != 7 {
				t.Fatal("offset moved", off, e)
			}
		})
	}
}

func FuzzBootstrapPublicationRead(f *testing.F) {
	f.Add([]byte("original\x00\xff"), uint16(64), byte(0))
	f.Add([]byte{}, uint16(0), byte(0))
	f.Fuzz(func(t *testing.T, content []byte, bound uint16, mode byte) {
		if len(content) > 8192 {
			return
		}
		limit := int64(bound % 4097)
		reads, checks := 0, 0
		original := errors.New("synthetic original read error")
		reader := publicationReaderAt(func(p []byte, off int64) (int, error) {
			reads++
			n, err := bytes.NewReader(content).ReadAt(p, off)
			switch mode % 7 {
			case 1:
				return 0, nil
			case 2:
				return -1, original
			case 3:
				return len(p) + 1, original
			case 4:
				return n, original
			}
			return n, err
		})
		result, err := readBootstrapPublication(reader, int64(len(content)), limit, func() error {
			checks++
			if checks > 2 {
				t.Fatal("unbounded small publication read")
			}
			if mode%7 == 5 || mode%7 == 6 && reads > 0 {
				return context.DeadlineExceeded
			}
			return nil
		})
		if len(result.Bytes) > int(limit+1) || reads > 1 || !result.Attempted && result.Bytes != nil {
			t.Fatal("read/result bound")
		}
		if err == nil && (!result.Attempted || !bytes.Equal(result.Bytes, content) || int64(len(content)) > limit) {
			t.Fatal("invalid successful publication")
		}
	})
}

func TestPublicationHistoryCapAndExtremeExtent(t *testing.T) {
	for _, size := range []int64{cOwnerHistoryMax - 1, cOwnerHistoryMax, cOwnerHistoryMax + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			content := bytes.Repeat([]byte{'h'}, int(size))
			result, err := readBootstrapPublication(bytes.NewReader(content), size, cOwnerHistoryMax, installedNoDeadline)
			if !result.Attempted || !bytes.Equal(result.Bytes, content) || (err != nil) != (size > cOwnerHistoryMax) {
				t.Fatal("history boundary", len(result.Bytes), err)
			}
		})
	}
	content := bytes.Repeat([]byte{'x'}, (64<<10)+1)
	result, err := readBootstrapPublication(bytes.NewReader(content), int64(^uint64(0)>>1), 64<<10, installedNoDeadline)
	if err == nil || !result.Attempted || !bytes.Equal(result.Bytes, content) {
		t.Fatal("unbounded/extreme extent", len(result.Bytes), err)
	}
}

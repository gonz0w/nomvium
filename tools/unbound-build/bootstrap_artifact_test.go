// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Actual private host inodes; synthetic content is not an admitted native image.
func bootstrapArtifactFixture(t *testing.T, content []byte) bootstrapArtifact {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "image")
	if err := os.WriteFile(path, content, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return bootstrapArtifact{file: f, path: path, initial: info}
}

func TestBootstrapArtifactMetadataAndDigest(t *testing.T) {
	content := bytes.Repeat([]byte("synthetic compiler artifact\n"), 17000)
	for _, kind := range []string{"unchanged", "restored-mode", "restored-mtime", "late-drift", "late-deadline", "missing-guard"} {
		t.Run(kind, func(t *testing.T) {
			a := bootstrapArtifactFixture(t, content)
			uid := uint32(os.Geteuid())
			calls := 0
			if err := a.verify(uid, func() error { calls++; return nil }); err != nil {
				t.Fatal(err)
			}
			metadataCalls := calls
			if _, err := a.file.Seek(17, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			restoreMode := func() error {
				if err := os.Chmod(a.path, 0600); err != nil {
					return err
				}
				return os.Chmod(a.path, 0700)
			}
			switch kind {
			case "restored-mode":
				if err := restoreMode(); err != nil {
					t.Fatal(err)
				}
			case "restored-mtime":
				now := a.initial.ModTime().Add(time.Second)
				if err := os.Chtimes(a.path, now, now); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(a.path, a.initial.ModTime(), a.initial.ModTime()); err != nil {
					t.Fatal(err)
				}
			}
			calls = 0
			guard := func() error {
				calls++
				if kind == "late-drift" && calls == metadataCalls+3 {
					return restoreMode()
				}
				if kind == "late-deadline" && calls == metadataCalls+2 {
					return context.DeadlineExceeded
				}
				return nil
			}
			if kind == "missing-guard" {
				guard = nil
			}
			digest, err := a.digest(uid, guard)
			if kind == "unchanged" {
				if err != nil || digest != sha256.Sum256(content) {
					t.Fatal("valid artifact", digest, err)
				}
			} else {
				if err == nil || digest != ([32]byte{}) {
					t.Fatal("failed artifact supplied a digest", digest, err)
				}
				if kind == "late-deadline" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			}
			off, err := a.file.Seek(0, io.SeekCurrent)
			if err != nil || off != 17 {
				t.Fatal("shared offset changed", off, err)
			}
		})
	}
}

func TestBootstrapArtifactReplayHandoff(t *testing.T) {
	content := bytes.Repeat([]byte("synthetic replay\n"), 17000)
	for _, kind := range []string{"equal", "different", "earlier-drift", "late-deadline", "missing-guard"} {
		t.Run(kind, func(t *testing.T) {
			a := bootstrapArtifactFixture(t, content)
			other := bytes.Clone(content)
			if kind == "different" {
				other[len(other)-1] ^= 1
			}
			b := bootstrapArtifactFixture(t, other)
			uid := uint32(os.Geteuid())
			calls := 0
			for _, f := range []bootstrapArtifact{a, b} {
				if err := f.verify(uid, func() error { calls++; return nil }); err != nil {
					t.Fatal(err)
				}
			}
			metadataCalls := calls
			calls = 0
			guard := func() error {
				calls++
				if calls == metadataCalls+2 {
					if kind == "late-deadline" {
						return context.DeadlineExceeded
					}
					if kind == "earlier-drift" {
						if err := os.Chmod(a.path, 0600); err != nil {
							return err
						}
						return os.Chmod(a.path, 0700)
					}
				}
				return nil
			}
			if kind == "missing-guard" {
				guard = nil
			}
			err := bootstrapArtifactsEqual(a, b, uid, guard)
			if (err == nil) != (kind == "equal") {
				t.Fatal(kind, err)
			}
			if kind == "late-deadline" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			for _, f := range []*os.File{a.file, b.file} {
				off, e := f.Seek(0, io.SeekCurrent)
				if e != nil || off != 0 {
					t.Fatal("shared offset changed", off, e)
				}
			}
		})
	}
}

func TestBootstrapInputReadPreservesFailures(t *testing.T) {
	original := errors.New("original artifact read")
	for _, kind := range []string{"error", "short", "full-error", "negative", "excess", "late-success"} {
		t.Run(kind, func(t *testing.T) {
			read := false
			input := bootstrapFailingELFRead(func(p []byte, off int64) (int, error) {
				if read {
					t.Fatal("retried failed read")
				}
				read = true
				switch kind {
				case "error":
					return 0, original
				case "short":
					return len(p) - 1, nil
				case "full-error":
					return len(p), original
				case "negative":
					return -1, original
				case "excess":
					return len(p) + 1, original
				default:
					return len(p), nil
				}
			})
			err := bootstrapInputRead(input, make([]byte, 64), 0, func() error {
				if read {
					return context.DeadlineExceeded
				}
				return nil
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("lost deadline", err)
			}
			if kind != "short" && kind != "late-success" && !errors.Is(err, original) {
				t.Fatal("lost original", err)
			}
		})
	}
}

func TestBootstrapAdmissionArtifactReadsConsumeOriginalPreparation(t *testing.T) {
	m := newAdmissionModel(t)
	old := m.ops.Check
	reads := 0
	m.ops.Check = func(ctx context.Context, q bootstrapStageRequest) error {
		err := old(ctx, q)
		// Once a compiled inode is held, repeated independent read checks consume
		// preparation. This must fail before the next stage, without a renewed window.
		if m.a[0].file != nil {
			reads++
			m.now = m.now.Add(40 * time.Second)
		}
		return err
	}
	r, err := m.run(context.Background())
	if err == nil || r.PolicyAccepted || !r.RequiresVMTeardown || reads < 3 || len(m.called) != 3 || m.called[len(m.called)-1] != bootstrapBuildSupervisor {
		t.Fatal("artifact reads escaped original preparation", len(m.called), reads, r.Error, err)
	}
	if r.PreparationUsed < 120*time.Second {
		t.Fatal("uncharged artifact read time", r.PreparationUsed)
	}
}

func TestBootstrapAdmissionReadGuardRetainsOriginalAndDeadline(t *testing.T) {
	m := newAdmissionModel(t)
	original := errors.New("independent original read authority failed")
	previous := m.ops.Check
	m.ops.Check = func(ctx context.Context, q bootstrapStageRequest) error {
		if m.a[0].file != nil {
			m.now = m.now.Add(120 * time.Second)
			return original
		}
		return previous(ctx, q)
	}
	r, err := m.run(context.Background())
	if !errors.Is(err, original) || !strings.Contains(err.Error(), "preparation deadline") || r.PolicyAccepted || !r.RequiresVMTeardown {
		t.Fatal("lost authority/deadline original", r.Error, err)
	}
}

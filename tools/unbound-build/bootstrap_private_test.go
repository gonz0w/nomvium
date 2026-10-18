// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"
)

func TestBootstrapPrivateRestoredMetadata(t *testing.T) {
	for _, kind := range []string{"root", "executable", "input"} {
		t.Run(kind, func(t *testing.T) {
			q, _ := bootstrapRouteFixture(t)
			path, mode := q.rootPath, os.FileMode(0700)
			if kind == "executable" {
				path = q.executable.path
			}
			if kind == "input" {
				path = q.files[0].path
				mode = 0600
			}
			if err := os.Chmod(path, 0400); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			if err := q.routes(installedNoDeadline); err == nil {
				t.Fatal("restored metadata admitted", kind)
			}
		})
	}
}

// Actual private files with synthetic expectations. No child or native authority.
func TestBootstrapPrivateDigestOriginalGuards(t *testing.T) {
	content := bytes.Repeat([]byte("private immutable input\n"), 17000)
	for _, kind := range []string{"unchanged", "late-read", "restored-bytes", "missing-guard", "negative-cap", "over-cap"} {
		t.Run(kind, func(t *testing.T) {
			a := bootstrapArtifactFixture(t, content)
			_, err := a.file.Seek(13, io.SeekStart)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			guard := func() error {
				calls++
				if kind == "late-read" && calls == 4 {
					return context.DeadlineExceeded
				}
				if kind == "restored-bytes" && calls == 3 {
					return os.WriteFile(a.path, content, 0700)
				}
				return nil
			}
			cap := int64(64 << 20)
			if kind == "missing-guard" {
				guard = nil
			}
			if kind == "negative-cap" {
				cap = -1
			}
			if kind == "over-cap" {
				cap = (64 << 20) + 1
			}
			digest, err := bootstrapDigest(a.file, cap, guard)
			if kind == "unchanged" {
				if err != nil || digest != sha256.Sum256(content) {
					t.Fatal(digest, err)
				}
			} else {
				if err == nil || digest != ([32]byte{}) {
					t.Fatal("failed private digest admitted", digest, err)
				}
				if kind == "late-read" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			}
			off, e := a.file.Seek(0, io.SeekCurrent)
			if e != nil || off != 13 {
				t.Fatal("offset drift", off, e)
			}
		})
	}
}

func TestBootstrapPrivateOutputGrowthAndCaps(t *testing.T) {
	q, files := bootstrapRouteFixture(t)
	for _, f := range files[1:] {
		if _, err := f.Write([]byte("legitimate output\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.routes(installedNoDeadline); err != nil {
		t.Fatal("output growth rejected", err)
	}
	if err := files[1].Truncate((64 << 10) + 1); err != nil {
		t.Fatal(err)
	}
	if err := q.routes(installedNoDeadline); err == nil {
		t.Fatal("overflow output admitted")
	}
}

func TestBootstrapPrivateFrozenRunInputs(t *testing.T) {
	q, _ := bootstrapRouteFixture(t)
	path := q.executable.path
	q.proof = func(stage string) error {
		if stage == "preflight" {
			data := []byte("replacement private executable")
			if err := os.WriteFile(path, data, 0700); err != nil {
				return err
			}
			current, err := os.Stat(path)
			if err != nil {
				return err
			}
			q.executable.initial = current
			digest := sha256.Sum256(data)
			q.executable.digest = &digest
		}
		return nil
	}
	called := false
	r, err := q.run(context.Background(), "zero", func() (bootstrapOps, error) { called = true; return bootstrapOps{}, errors.New("unexpected queue") }, nil)
	if err == nil || called || r.PID != 0 {
		t.Fatal("callback replaced frozen launch inputs", r.PID, called, err)
	}
}

func TestBootstrapPrivatePreparationCannotRestartAtConstructor(t *testing.T) {
	q, files := bootstrapRouteFixture(t)
	now := time.Unix(1000, 0)
	calls := 0
	p, err := newBootstrapPreparation(func() time.Time {
		calls++
		if calls > 1 {
			return now.Add(120 * time.Second)
		}
		return now
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := openBootstrapQualification(q.executable.path, q.rootPath, *q.executable.digest, files, p, q.proof, q.authorize, q.reservation)
	if err == nil || result != nil || p.jobs != 0 {
		t.Fatal("constructor renewed preparation", p.jobs, err)
	}
	for _, f := range files {
		if _, err := f.Stat(); err != nil {
			t.Fatal("constructor closed borrowed file", err)
		}
	}
}

func TestSupervisorCompletionPreflightOriginalGuard(t *testing.T) {
	for _, when := range []int{1, 6, 12} {
		t.Run(fmt.Sprint(when), func(t *testing.T) {
			s := completionFixtureSpec(t, "complete")
			calls := 0
			routes, err := openCompletionRoutes(s, func() error {
				calls++
				if calls >= when {
					return context.DeadlineExceeded
				}
				return nil
			})
			if err == nil || routes != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("late preflight admitted", calls, err)
			}
			for _, f := range s.Launch.Files {
				if _, err := f.Stat(); err != nil {
					t.Fatal("closed borrowed completion file", err)
				}
			}
		})
	}
}

func TestSupervisorCompletionRejectsUnsealedReadProof(t *testing.T) {
	s := completionFixtureSpec(t, "complete")
	called := false
	s.readGuard = func(string) error { called = true; return nil }
	var runner completionRunner
	out, err := runner.run(context.Background(), completionOrdinary, s, completionCheck)
	if err == nil || out.Outer.PID != 0 || called {
		t.Fatal("unsealed proof accepted", out.Error, err)
	}
}

func TestBootstrapPrivateMetadataRetainsIOAndDeadline(t *testing.T) {
	q, _ := bootstrapRouteFixture(t)
	calls := 0
	err := q.files[0].verify(q.uid, false, func() error {
		calls++
		if calls == 1 {
			return q.files[0].file.Close()
		}
		return context.DeadlineExceeded
	})
	if !errors.Is(err, os.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("lost metadata/deadline original", err)
	}
}

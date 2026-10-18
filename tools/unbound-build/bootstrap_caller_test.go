// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestBootstrapFixedChildActions(t *testing.T) {
	for _, mode := range []bootstrapMode{"zero", "seventeen", "alias256", "negative", "large", "signal", "pending", "unknown"} {
		t.Run(string(mode), func(t *testing.T) {
			var history []string
			var exit int
			a := bootstrapChildActions{stop: func() error { history = append(history, "stop"); return nil }, exit: func(n int) { history = append(history, "exit"); exit = n }, signal: func() error { history = append(history, "signal"); return nil }, pending: func() { history = append(history, "pending") }}
			if e := runBootstrapSelfChild(mode, a); e == nil {
				t.Fatal("returning terminal operation accepted")
			}
			if mode == "unknown" {
				if len(history) != 0 {
					t.Fatal(history)
				}
				return
			}
			expected := []string{"stop", "exit"}
			if mode == "signal" {
				expected[1] = "signal"
			}
			if mode == "pending" {
				expected[1] = "pending"
			}
			if !reflect.DeepEqual(history, expected) {
				t.Fatal(history)
			}
			if n, _ := bootstrapModeStatus(mode); exit != n && expected[1] == "exit" {
				t.Fatal(exit, n)
			}
		})
	}
	t.Run("stop-denied", func(t *testing.T) {
		called := false
		a := bootstrapChildActions{stop: func() error { return syscall.EPERM }, exit: func(int) { called = true }, signal: func() error { called = true; return nil }, pending: func() { called = true }}
		if !errors.Is(runBootstrapSelfChild("zero", a), syscall.EPERM) || called {
			t.Fatal("denied stop crossed")
		}
	})
	t.Run("missing-operation", func(t *testing.T) {
		called := false
		if e := runBootstrapSelfChild("zero", bootstrapChildActions{stop: func() error { called = true; return nil }}); e == nil || called {
			t.Fatal("incomplete child stopped")
		}
	})
}
func TestBootstrapPreparationReservation(t *testing.T) {
	t0 := time.Now()
	now := t0
	p, e := newBootstrapPreparation(func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	if p.reserve() != nil || p.reserve() == nil {
		t.Fatal("serial reservation")
	}
	now = now.Add(74 * time.Second)
	if p.finish() != nil || p.reserve() == nil {
		t.Fatal("cleanup allowance not reserved")
	}
	now = t0
	if p.guard() == nil {
		t.Fatal("inactive/rollback guard")
	}
	p, _ = newBootstrapPreparation(func() time.Time { return now })
	for i := 0; i < 7; i++ {
		if p.reserve() != nil || p.finish() != nil {
			t.Fatal(i)
		}
	}
	if p.reserve() == nil {
		t.Fatal("job inventory cap")
	}
	p, _ = newBootstrapPreparation(func() time.Time { return now })
	_ = p.reserve()
	now = now.Add(120 * time.Second)
	if p.guard() == nil || p.finish() == nil {
		t.Fatal("expired reservation")
	}
	if _, e := newBootstrapPreparation(nil); e == nil {
		t.Fatal("missing clock")
	}
	if _, e := newBootstrapPreparation(func() time.Time { return time.Time{} }); e == nil {
		t.Fatal("zero clock")
	}
}
func bootstrapRouteFixture(t *testing.T) (*bootstrapQualification, [3]*os.File) {
	t.Helper()
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	exe := filepath.Join(root, "executable")
	data := []byte("fixed test executable bytes")
	if e = os.WriteFile(exe, data, 0700); e != nil {
		t.Fatal(e)
	}
	var files [3]*os.File
	for i, n := range []string{"input", "output", "error"} {
		path := filepath.Join(root, n)
		if e = os.WriteFile(path, nil, 0600); e != nil {
			t.Fatal(e)
		}
		flag := os.O_RDWR
		if i == 0 {
			flag = os.O_RDONLY
		}
		files[i], e = os.OpenFile(path, flag, 0)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = files[i].Close() })
	}
	p, _ := newBootstrapPreparation(time.Now)
	q, e := openBootstrapQualification(exe, root, sha256.Sum256(data), files, p, func(string) error { return nil }, func(int, bootstrapMode) error { return nil }, func(string) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = q.close() })
	return q, files
}
func TestBootstrapQualificationRoutes(t *testing.T) {
	for name, change := range map[string]func(*bootstrapQualification, [3]*os.File){
		"exe-content": func(q *bootstrapQualification, _ [3]*os.File) {
			_ = os.WriteFile(q.executable.path, []byte("changed"), 0700)
		},
		"exe-replaced": func(q *bootstrapQualification, _ [3]*os.File) {
			_ = os.Rename(q.executable.path, q.executable.path+".old")
			_ = os.WriteFile(q.executable.path, []byte("fixed test executable bytes"), 0700)
		},
		"exe-linked": func(q *bootstrapQualification, _ [3]*os.File) {
			_ = os.Link(q.executable.path, q.executable.path+".link")
		},
		"exe-writable": func(q *bootstrapQualification, _ [3]*os.File) { _ = os.Chmod(q.executable.path, 0722) },
		"input-content": func(q *bootstrapQualification, _ [3]*os.File) {
			_ = os.WriteFile(q.files[0].path, []byte("untrusted"), 0600)
		},
		"output-replaced": func(q *bootstrapQualification, _ [3]*os.File) {
			_ = os.Rename(q.files[1].path, q.files[1].path+".old")
			_ = os.WriteFile(q.files[1].path, nil, 0600)
		},
		"output-linked": func(q *bootstrapQualification, _ [3]*os.File) { _ = os.Link(q.files[1].path, q.files[1].path+".link") },
		"output-wide":   func(q *bootstrapQualification, f [3]*os.File) { _ = f[1].Truncate((64 << 10) + 1) },
		"output-closed": func(q *bootstrapQualification, f [3]*os.File) { _ = f[1].Close() },
		"output-inheritance": func(q *bootstrapQualification, f [3]*os.File) {
			_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, f[1].Fd(), syscall.F_SETFD, 0)
		},
		"root-mode": func(q *bootstrapQualification, _ [3]*os.File) { _ = os.Chmod(q.rootPath, 0755) },
		"root-replaced": func(q *bootstrapQualification, _ [3]*os.File) {
			_ = os.Rename(q.rootPath, q.rootPath+".old")
			_ = os.Mkdir(q.rootPath, 0700)
			t.Cleanup(func() { _ = os.RemoveAll(q.rootPath + ".old") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			q, f := bootstrapRouteFixture(t)
			if e := q.routes(installedNoDeadline); e != nil {
				t.Fatal(e)
			}
			change(q, f)
			if e := q.routes(installedNoDeadline); e == nil {
				t.Fatal("drift admitted")
			}
		})
	}
	t.Run("offset-independent-digest", func(t *testing.T) {
		q, _ := bootstrapRouteFixture(t)
		_, _ = q.executable.file.Seek(4, 0)
		if e := q.routes(installedNoDeadline); e != nil {
			t.Fatal(e)
		}
		n, _ := q.executable.file.Seek(0, 1)
		if n != 4 {
			t.Fatal("guard changed offset")
		}
	})
	t.Run("closed-caller", func(t *testing.T) {
		q, _ := bootstrapRouteFixture(t)
		if q.close() != nil || q.close() != nil {
			t.Fatal("idempotent release")
		}
	})
	t.Run("bad-digest", func(t *testing.T) {
		q, f := bootstrapRouteFixture(t)
		p, _ := newBootstrapPreparation(time.Now)
		bad := sha256.Sum256([]byte("wrong"))
		v, e := openBootstrapQualification(q.executable.path, q.rootPath, bad, f, p, q.proof, q.authorize, q.reservation)
		if e == nil || v != nil {
			t.Fatal("untrusted digest admitted")
		}
	})
}

func TestBootstrapQualificationConstructionAndPrebirth(t *testing.T) {
	for _, mode := range []string{"missing-proof", "symlink-root", "wrong-access", "nonempty-output", "linked-input", "missing-file", "bad-executable-mode"} {
		t.Run(mode, func(t *testing.T) {
			q, f := bootstrapRouteFixture(t)
			root := q.rootPath
			proof := q.proof
			switch mode {
			case "missing-proof":
				proof = nil
			case "symlink-root":
				root = q.rootPath + ".link"
				if e := os.Symlink(q.rootPath, root); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = os.Remove(root) })
			case "wrong-access":
				v, e := os.Open(q.files[1].path)
				if e != nil {
					t.Fatal(e)
				}
				defer v.Close()
				f[1] = v
			case "nonempty-output":
				_, _ = f[1].WriteString("old evidence")
			case "linked-input":
				_ = os.Link(q.files[0].path, q.files[0].path+".link")
			case "missing-file":
				f[2] = nil
			case "bad-executable-mode":
				_ = os.Chmod(q.executable.path, 0600)
			}
			p, _ := newBootstrapPreparation(time.Now)
			v, e := openBootstrapQualification(q.executable.path, root, *q.executable.digest, f, p, proof, q.authorize, q.reservation)
			if e == nil || v != nil {
				t.Fatal("unsafe initial input accepted")
			}
		})
	}
	for _, mode := range []string{"cancelled", "unknown", "closed", "nil-context"} {
		t.Run(mode, func(t *testing.T) {
			q, _ := bootstrapRouteFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := bootstrapMode("zero")
			if mode == "cancelled" {
				cancel()
			}
			if mode == "unknown" {
				m = "/bin/sh"
			}
			if mode == "closed" {
				_ = q.close()
			}
			if mode == "nil-context" {
				ctx = nil
			}
			called := false
			factory := func() (bootstrapOps, error) { called = true; return bootstrapOps{}, errors.New("unexpected factory") }
			r, e := q.run(ctx, m, factory, nil)
			if e == nil || called || r.PID != 0 || q.preparation.jobs != 0 {
				t.Fatal("prebirth failure attempted work")
			}
		})
	}
}

func TestBootstrapQualificationCancellationInsideLaunchProof(t *testing.T) {
	q, _ := bootstrapRouteFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.proof = func(stage string) error {
		if stage == "launch" {
			cancel()
		}
		return nil
	}
	model := bootstrapTestModel(t)
	closed := false
	model.c.ops.close = func() error { closed = true; return nil }
	r, e := q.run(ctx, "zero", func() (bootstrapOps, error) { return model.c.ops, nil }, nil)
	if !errors.Is(e, context.Canceled) || r.PID != 0 || !closed {
		t.Fatalf("cancelled guard allowed birth: %+v %v closed=%t", r, e, closed)
	}
}

func TestBootstrapQualificationEncodedModeAgreement(t *testing.T) {
	for _, tc := range []struct {
		name string
		m    bootstrapMode
		raw  uint32
		good bool
	}{
		{"zero", "zero", 0, true}, {"nonzero", "seventeen", 17 << 8, true}, {"alias", "alias256", 0, true}, {"negative", "negative", 0xffffff00, true}, {"large", "large", 0xffffff00, true},
		{"signal", "signal", uint32(syscall.SIGKILL), true}, {"wrong-value", "seventeen", 0, false}, {"wrong-signal", "signal", uint32(syscall.SIGTERM), false}, {"unexpected-pending-exit", "pending", 0, false}, {"unknown", "unknown", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bootstrapInventoryModelReceipt(tc.m)
			r.TerminalRaw, r.Event.Data, r.EncodedZero = tc.raw, int64(tc.raw), tc.raw == 0
			if (bootstrapQualificationStatus(tc.m, r) == nil) != tc.good {
				t.Fatal("encoded mode agreement")
			}
			r.Event.Data++
			if bootstrapQualificationStatus(tc.m, r) == nil {
				t.Fatal("raw mismatch accepted")
			}
		})
	}
}

func TestBootstrapQualificationSignedEventRepresentation(t *testing.T) {
	for _, data := range []int64{-256, 0xffffff00} {
		r := bootstrapInventoryModelReceipt("negative")
		r.TerminalRaw, r.Event.Data, r.EncodedZero = 0xffffff00, data, false
		if e := bootstrapQualificationStatus("negative", r); e != nil || r.Event.Data != data {
			t.Fatal("valid encoded representation lost", data, e)
		}
	}
}

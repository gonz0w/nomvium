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
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Actual host outer process only. No C helper, inner compiler or native ABI is run.
func TestSupervisorCompletionFixture(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--completion-fixture" {
		return
	}
	if len(os.Environ()) != 2 || os.Getenv("LC_ALL") != "C" {
		os.Exit(88)
	}
	mode := os.Args[len(os.Args)-1]
	switch mode {
	case "partial-publication-exit", "exact-publication-exit", "oversize-publication":
		n := len("partial-publication\n")
		if mode == "exact-publication-exit" {
			n = 64 << 10
		} else if mode == "oversize-publication" {
			n = (64 << 10) + 23
		}
		fmt.Fprint(os.Stdout, strings.Repeat("p", n))
		fmt.Fprint(os.Stderr, strings.Repeat("e", n))
		if mode != "oversize-publication" {
			os.Exit(17) // Publication failure must not invent completion SIGSTOP.
		}
	case "early-zero":
		os.Exit(0)
	case "early-nonzero":
		os.Exit(17)
	case "hang":
		for {
			time.Sleep(time.Hour)
		}
	case "oversize":
		fmt.Fprint(os.Stdout, strings.Repeat("x", (64<<10)+1))
	case "stderr":
		fmt.Fprint(os.Stdout, "complete\n")
		fmt.Fprint(os.Stderr, "failed\n")
	case "inner-alias":
		// Explicitly synthetic inner facts: full status 256 with raw decoded zero.
		fmt.Fprint(os.Stdout, "NV_STOP_OWNER\t1\t4242\t0\t0\t4242\t20\t42\t1\t256\t0\t0\t4242\t0\t0\t-1\t3\t-1\t3\n")
	default:
		fmt.Fprint(os.Stdout, "complete\n")
	}
	if e := syscall.Kill(os.Getpid(), syscall.SIGSTOP); e != nil {
		os.Exit(89)
	}
	fmt.Fprint(os.Stdout, "unexpected resume\n")
	os.Exit(90)
}
func completionFixtureSpec(t *testing.T, mode string) completionSpec {
	registerPortableFixtureSuite(t)
	t.Helper()
	var files [3]*os.File
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for i, n := range []string{"input", "output", "error"} {
		p := filepath.Join(root, n)
		if e = os.WriteFile(p, nil, 0600); e != nil {
			t.Fatal(e)
		}
		flag := os.O_RDWR
		if i == 0 {
			flag = os.O_RDONLY
		}
		files[i], e = os.OpenFile(p, flag, 0)
		if e != nil {
			t.Fatal(e)
		}
		f := files[i]
		t.Cleanup(func() { _ = f.Close() })
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	exe, e = filepath.EvalSymlinks(exe)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(exe)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	digest, e := bootstrapDigest(f, 64<<20, installedNoDeadline)
	if e != nil {
		t.Fatal(e)
	}
	return completionSpec{Launch: bootstrapLaunch{Path: exe, Dir: root, Args: []string{exe, "-test.run=^TestSupervisorCompletionFixture$", "--", "--completion-fixture", mode}, Files: files, Guard: func(string) error { return nil }}, Expected: digest, Reservation: func(string) error { return nil }}
}
func completionCheck(pid int, out, stderr []byte) error {
	if pid <= 1 || string(out) != "complete\n" || len(stderr) != 0 {
		return errors.New("incomplete fixture output")
	}
	return nil
}
func completionAssertAbsent(t *testing.T, r completionReceipt) {
	t.Helper()
	if !r.Outer.Reaped || !r.Outer.Absent || !errors.Is(syscall.Kill(r.Outer.PID, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-r.Outer.PID, 0), syscall.ESRCH) {
		t.Fatalf("outer absence %+v", r.Outer)
	}
	if r.Outer.Resumed || r.Outer.Registered || r.Outer.Observed {
		t.Fatal("completion entered bootstrap resume/queue path")
	}
}
func TestSupervisorCompletionActualProfiles(t *testing.T) {
	for _, kind := range []completionKind{completionOrdinary, completionCompile} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			s := completionFixtureSpec(t, "complete")
			runner := new(completionRunner)
			s.Launch.Guard = func(stage string) error {
				if stage == "completion-launch" {
					s.Launch.Args[len(s.Launch.Args)-1] = "early-nonzero"
					s.Expected = sha256.Sum256([]byte("mutated caller expected bytes"))
					s.Reservation = func(string) error { return syscall.EACCES }
				}
				return nil
			}
			r, e := runner.run(context.Background(), kind, s, func(pid int, out, stderr []byte) error {
				if _, e := runner.run(context.Background(), kind, s, completionCheck); e == nil {
					t.Fatal("reentrant completion accepted")
				}
				if e := completionCheck(pid, out, stderr); e != nil {
					return e
				}
				out[0] = 'X' // A checker receives a private copy, not retained bytes.
				return nil
			})
			if e != nil || string(r.Output) != "complete\n" || !r.Outer.Stopped || !r.Outer.KillSent || r.Outer.TerminalRaw != uint32(syscall.SIGKILL) || r.Outer.EncodedZero {
				t.Fatalf("completion %+v %v", r, e)
			}
			completionAssertAbsent(t, r)
			if bootstrapQualificationStatus("signal", r.Outer) == nil {
				t.Fatal("completion receipt borrowed bootstrap qualification")
			}
			kill := -1
			reap := -1
			for i, h := range r.Outer.History {
				if h.Stage == "kill" {
					kill = i
				}
				if h.Stage == "reap" && h.Result == r.Outer.PID {
					reap = i
				}
			}
			if kill < 0 || reap <= kill {
				t.Fatal("terminal reap preceded group kill")
			}
			for _, f := range s.Launch.Files {
				if _, e := f.Stat(); e != nil {
					t.Fatal("caller descriptor closed", e)
				}
			}
		})
	}
}
func TestSupervisorCompletionActualFailures(t *testing.T) {
	for _, mode := range []string{"early-zero", "early-nonzero", "hang", "stderr", "oversize", "inner-alias", "checker-denied", "checker-overwrite", "checker-close", "late-check", "late-launch", "guard-denied", "root-drift"} {
		t.Run(mode, func(t *testing.T) {
			fixture := mode
			if strings.HasPrefix(mode, "checker-") || mode == "late-check" || mode == "late-launch" || mode == "guard-denied" || mode == "root-drift" {
				fixture = "complete"
			}
			s := completionFixtureSpec(t, fixture)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			called := false
			s.Launch.Guard = func(stage string) error {
				if mode == "late-launch" && stage == "completion-launched" {
					return syscall.EACCES
				}
				if mode == "hang" && stage == "completion-launched" {
					timer := time.AfterFunc(50*time.Millisecond, cancel)
					t.Cleanup(func() { timer.Stop() })
				}
				if mode == "guard-denied" && stage == "completion-read-before" {
					return syscall.EACCES
				}
				if mode == "root-drift" && stage == "completion-read-before" {
					return os.Chmod(s.Launch.Dir, 0755)
				}
				return nil
			}
			r, e := new(completionRunner).run(ctx, completionCompile, s, func(pid int, out, stderr []byte) error {
				called = true
				switch mode {
				case "checker-denied":
					return syscall.EACCES
				case "checker-overwrite":
					_, e := s.Launch.Files[1].WriteAt([]byte("changed!\n"), 0)
					return e
				case "checker-close":
					return s.Launch.Files[1].Close()
				case "late-check":
					cancel()
					return nil
				case "inner-alias":
					abi := commandOwnerABI{PIDBits: 32, WaitStatusBits: 32, CLDExited: 1, SIGCHLD: 20, ESRCH: 3}
					parsed, e := parseCommandOwner(out, 4242, abi)
					if e != nil {
						return e
					}
					return checkCommandOwner(parsed, 4242, 42, abi)
				}
				return completionCheck(pid, out, stderr)
			})
			if e == nil || r.Error == "" {
				t.Fatal("failed completion accepted", mode)
			}
			completionAssertAbsent(t, r)
			if strings.HasPrefix(mode, "early-") {
				if called || r.Outer.KillAttempted || r.Outer.Stopped {
					t.Fatal("early terminal state repaired/mutated")
				}
				if mode == "early-zero" && r.Outer.TerminalRaw != 0 || mode == "early-nonzero" && r.Outer.TerminalRaw != 17<<8 {
					t.Fatal("early raw state lost")
				}
			}
			if strings.HasPrefix(mode, "checker-") || mode == "late-check" {
				if !called || string(r.Output) != "complete\n" {
					t.Fatal("original bytes replaced")
				}
			}
			if mode == "inner-alias" && (!called || !r.Outer.KillSent || r.Outer.TerminalRaw != uint32(syscall.SIGKILL) || !bytes.Contains(r.Output, []byte("\t256\t"))) {
				t.Fatal("outer SIGKILL substituted for inner status")
			}
		})
	}
}
func TestSupervisorCompletionPrebirthRejection(t *testing.T) {
	for _, mode := range []string{"kind", "context", "checker", "guard", "reservation", "digest", "aliased", "nonfresh", "cancelled", "busy", "controls-without-handoff", "incomplete-controls", "diagnostic-without-qualification"} {
		t.Run(mode, func(t *testing.T) {
			s := completionFixtureSpec(t, "complete")
			kind := completionOrdinary
			runner := new(completionRunner)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			check := completionCheck
			switch mode {
			case "diagnostic-without-qualification":
				s.diagnosticEmptyOutput = true
			case "kind":
				kind = 0
			case "context":
				ctx = nil
			case "checker":
				check = nil
			case "guard":
				s.Launch.Guard = nil
			case "reservation":
				s.Reservation = nil
			case "digest":
				s.Expected = sha256.Sum256([]byte("different independently expected bytes"))
			case "aliased":
				s.Launch.Files[2] = s.Launch.Files[1]
			case "nonfresh":
				_, _ = s.Launch.Files[1].Write([]byte("old"))
			case "cancelled":
				cancel()
			case "controls-without-handoff":
				s.bootstrapFiles = &[2]*os.File{s.Launch.Files[0], s.Launch.Files[1]}
			case "incomplete-controls":
				s.nativeFiles = &[7]*os.File{}
				s.bootstrapFiles = &[2]*os.File{s.Launch.Files[0], nil}
			case "busy":
				runner.mu.Lock()
				defer runner.mu.Unlock()
			}
			r, e := runner.run(ctx, kind, s, check)
			if e == nil || r.Outer.PID != 0 || r.Error == "" {
				t.Fatal("invalid completion birthed child", e, r.Outer.PID)
			}
		})
	}
}
func TestSupervisorCompletionReservationFailureNoMutation(t *testing.T) {
	// Synthetic owner: deliberately losing reservation must not leak a host child.
	m := bootstrapTestModel(t)
	m.c.guard = func(stage string) error {
		if stage == "cleanup-reservation" {
			return syscall.EACCES
		}
		return nil
	}
	r, e := m.c.cleanup()
	if e == nil || !r.OwnershipLost || r.KillAttempted || r.Reaped {
		t.Fatal("denied reservation mutated target", r, e)
	}
}

func TestSupervisorCompletionFailedPublicationOriginals(t *testing.T) {
	for _, mode := range []string{"partial-publication-exit", "exact-publication-exit", "oversize-publication", "denied-before-read", "cancelled-before-read", "namespace-replaced", "unsafe-output", "linked-output", "closed-output", "checker-repair"} {
		t.Run(mode, func(t *testing.T) {
			fixture := mode
			if !strings.HasSuffix(mode, "-exit") && mode != "oversize-publication" {
				fixture = "stderr"
			}
			if mode == "checker-repair" {
				fixture = "complete"
			}
			s := completionFixtureSpec(t, fixture)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			denied := errors.New("original publication guard denied")
			s.Launch.Guard = func(stage string) error {
				if stage != "completion-read-before" || strings.HasSuffix(mode, "-exit") || mode == "oversize-publication" || mode == "checker-repair" {
					return nil
				}
				switch mode {
				case "cancelled-before-read":
					cancel()
				case "namespace-replaced":
					path := filepath.Join(s.Launch.Dir, "output")
					if e := os.Rename(path, path+"-old"); e != nil {
						t.Fatal(e)
					}
					if e := os.WriteFile(path, []byte("unrelated replacement\n"), 0600); e != nil {
						t.Fatal(e)
					}
				case "unsafe-output":
					if e := s.Launch.Files[1].Chmod(0644); e != nil {
						t.Fatal(e)
					}
				case "linked-output":
					if e := os.Link(filepath.Join(s.Launch.Dir, "output"), filepath.Join(s.Launch.Dir, "output-alias")); e != nil {
						t.Fatal(e)
					}
				case "closed-output":
					if e := s.Launch.Files[1].Close(); e != nil {
						t.Fatal(e)
					}
				}
				return denied
			}
			repaired := false
			if mode == "checker-repair" {
				s.Reservation = func(stage string) error {
					if stage == "cleanup-reservation" && !repaired {
						repaired = true
						if e := s.Launch.Files[1].Truncate(0); e != nil {
							t.Fatal(e)
						}
						if _, e := s.Launch.Files[1].WriteAt([]byte("repaired\n"), 0); e != nil {
							t.Fatal(e)
						}
						if _, e := s.Launch.Files[2].WriteAt([]byte("later failure diagnostic\n"), 0); e != nil {
							t.Fatal(e)
						}
					}
					return nil
				}
			}
			called := false
			r, e := new(completionRunner).run(ctx, completionOrdinary, s, func(int, []byte, []byte) error {
				called = true
				return denied
			})
			if e == nil || r.Error == "" || called != (mode == "checker-repair") || !r.OutputReadAttempted || !r.StderrReadAttempted {
				t.Fatalf("failure lost/promoted: %+v %v checker=%v", r, e, called)
			}
			completionAssertAbsent(t, r)
			switch mode {
			case "partial-publication-exit", "exact-publication-exit", "oversize-publication":
				n := len("partial-publication\n")
				if mode == "exact-publication-exit" {
					n = 64 << 10
				} else if mode == "oversize-publication" {
					n = (64 << 10) + 1
				}
				if !bytes.Equal(r.Output, bytes.Repeat([]byte{'p'}, n)) || !bytes.Equal(r.Stderr, bytes.Repeat([]byte{'e'}, n)) ||
					(mode != "oversize-publication" && (r.Outer.Stopped || r.Outer.KillAttempted || r.Outer.TerminalRaw != 17<<8)) ||
					(mode == "oversize-publication" && (!r.Outer.KillSent || r.Outer.TerminalRaw != uint32(syscall.SIGKILL))) {
					t.Fatal("original terminal publication evidence changed")
				}
				if mode == "oversize-publication" && strings.Count(r.Error, "publication output cap") != 2 {
					t.Fatal("both stream overflow failures not retained", r.Error)
				}
			case "checker-repair":
				if !repaired || string(r.Output) != "complete\n" || len(r.Stderr) != 0 || !errors.Is(e, denied) {
					t.Fatal("failed read retried or original prefix replaced", len(r.Output), r.Error)
				}
			case "unsafe-output", "linked-output", "closed-output":
				if r.Output != nil || string(r.Stderr) != "failed\n" || !errors.Is(e, denied) {
					t.Fatal("unsafe output exported or independent stderr lost", r.Error)
				}
			default:
				if string(r.Output) != "complete\n" || string(r.Stderr) != "failed\n" || !errors.Is(e, denied) {
					t.Fatal("original held failure output lost", r.Error)
				}
			}
		})
	}
}

func TestSupervisorCompletionFailureReadHeldOffset(t *testing.T) {
	s := completionFixtureSpec(t, "complete")
	routes, e := openCompletionRoutes(s, installedNoDeadline)
	if e != nil {
		t.Fatal(e)
	}
	defer routes.close()
	file := s.Launch.Files[1]
	if _, e = file.Write([]byte("original held prefix\n")); e != nil {
		t.Fatal(e)
	}
	if _, e = file.Seek(3, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	data, e := completionFailureRead(routes.files[1], routes.uid)
	offset, se := file.Seek(0, io.SeekCurrent)
	if e != nil || se != nil || string(data) != "original held prefix\n" || offset != 3 {
		t.Fatal("failure read changed original offset/data", offset, e, se)
	}
}

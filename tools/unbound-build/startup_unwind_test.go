// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStartupObserverPermissionFailureRetainsCleanup(t *testing.T) {
	log := filepath.Join(t.TempDir(), "stderr")
	f, err := os.OpenFile(log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := portableStartupCommand(t, "quiet", true)
	cmd.Stderr = f
	aborted := false
	out := startupChild(cmd, log, true, time.Second, func() error { return nil }, func(int) (string, error) { return "", syscall.EPERM }, nil, startupLifecycle{Abort: func(cause error) error {
		aborted = errors.Is(cause, syscall.EPERM)
		return syscall.EPERM
	}})
	if !aborted || !out.Reaped || !out.GroupAbsent || !strings.Contains(out.Error, syscall.EPERM.Error()) {
		t.Fatalf("permission error or owned cleanup lost: %+v", out)
	}
}

func TestStartupUnwindCannotSkipOwnedCleanup(t *testing.T) {
	for _, phase := range []string{"guard", "observer", "ready", "started", "terminal", "abort", "final guard"} {
		for _, unwind := range []string{"goexit", "panic"} {
			t.Run(phase+"/"+unwind, func(t *testing.T) {
				log := filepath.Join(t.TempDir(), "stderr")
				f, err := os.OpenFile(log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				mode := "quiet"
				if phase == "terminal" {
					mode = "early"
				}
				cmd := portableStartupCommand(t, mode, true)
				cmd.Stderr = f
				interrupt := func() {
					if unwind == "goexit" {
						runtime.Goexit()
					}
					panic("fixture callback panic")
				}
				guards := 0
				guard := func() error {
					guards++
					if phase == "guard" && guards == 1 || phase == "final guard" && guards == 2 {
						interrupt()
					}
					return nil
				}
				state := func(pid int) (string, error) {
					if phase == "observer" {
						interrupt()
					}
					if phase == "abort" || phase == "final guard" {
						return "", syscall.EPERM
					}
					return hostState(pid)
				}
				ready := func(int) (bool, startupObservation, error) {
					if phase == "ready" {
						interrupt()
					}
					return true, startupObservation{}, nil
				}
				aborted := false
				hooks := startupLifecycle{
					Started: func() error {
						if phase == "started" {
							interrupt()
						}
						return nil
					},
					Terminal: func() error {
						if phase == "terminal" {
							interrupt()
						}
						return nil
					},
					Abort: func(error) error {
						aborted = true
						if phase == "abort" {
							interrupt()
						}
						return nil
					},
				}
				done := make(chan struct{})
				var caught any
				go func() {
					defer close(done)
					defer func() { caught = recover() }()
					startupChild(cmd, log, phase == "terminal" || phase == "abort" || phase == "final guard", time.Second, guard, state, ready, hooks)
				}()
				select {
				case <-done:
				case <-time.After(8 * time.Second):
					t.Fatal("owned cleanup did not complete; fixed fixture independently expires")
				}
				if !aborted {
					t.Fatal("interrupted lifecycle skipped collector abort")
				}
				if (caught != nil) != (unwind == "panic") {
					t.Fatal("callback unwind was not preserved", caught)
				}
				// The parent stays alive. Independent ESRCH for the exact child and
				// detached group proves the interrupted owner reaped it; no second
				// waiter or post-wait positive signal is used by this audit.
				if cmd.Process == nil || !errors.Is(syscall.Kill(cmd.Process.Pid, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-cmd.Process.Pid, 0), syscall.ESRCH) {
					t.Fatal("callback unwind left an owned child/group")
				}
			})
		}
	}
}

func TestStartupRejectsUnownedSessionBeforeBirth(t *testing.T) {
	for _, mutate := range []string{"missing session", "existing process"} {
		t.Run(mutate, func(t *testing.T) {
			cmd := portableStartupCommand(t, "quiet", true)
			if mutate == "missing session" {
				cmd.SysProcAttr = nil
			} else {
				cmd.ProcessState = &os.ProcessState{}
			}
			out := startupChild(cmd, "unused", true, time.Second, func() error { return nil }, hostState, nil)
			if out.Error == "" || out.PID != 0 || cmd.Process != nil {
				t.Fatal("unowned launch accepted", out)
			}
		})
	}
}

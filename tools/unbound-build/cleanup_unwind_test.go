// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func ownedUnwind(t *testing.T, unwind string, body func(func())) {
	t.Helper()
	done := make(chan struct{})
	var caught any
	go func() {
		defer close(done)
		defer func() { caught = recover() }()
		body(func() {
			if unwind == "goexit" {
				runtime.Goexit()
			}
			panic("owned callback panic")
		})
	}()
	select {
	case <-done:
	case <-time.After(9 * time.Second):
		t.Fatal("owned callback unwind deadline")
	}
	if (caught != nil) != (unwind == "panic") {
		t.Fatal("unwind not preserved", caught)
	}
}

func TestStoppedCleanupUnwindCompletesReservedCore(t *testing.T) {
	for _, phase := range []string{"guard", "terminal", "before reap"} {
		for _, unwind := range []string{"goexit", "panic"} {
			t.Run(phase+"/"+unwind, func(t *testing.T) {
				c, _ := stoppedTestChild(t, "block")
				if err := c.waitStopped(stoppedTestContext(t)); err != nil {
					t.Fatal(err)
				}
				ownedUnwind(t, unwind, func(interrupt func()) {
					hooks := stoppedCleanup{}
					switch phase {
					case "guard":
						c.guard = func() error { interrupt(); return nil }
					case "terminal":
						hooks.Terminal = func(int) (bool, error) { interrupt(); return false, nil }
					case "before reap":
						hooks.BeforeReap = func(int) error { interrupt(); return nil }
					}
					_, _ = c.cleanup(hooks)
				})
				stoppedTestAbsent(t, c.result)
				if !c.finished || !strings.Contains(c.result.Error, "callback interrupted") {
					t.Fatal("unwind was admitted", c.result)
				}
			})
		}
	}
}

func TestBootstrapCleanupUnwindCannotAdmitOrRetry(t *testing.T) {
	for _, phase := range []string{"cleanup-reservation", "reap-reservation", "after-close"} {
		for _, unwind := range []string{"goexit", "panic"} {
			t.Run(phase+"/"+unwind, func(t *testing.T) {
				m := bootstrapTestModel(t)
				closed := 0
				originalClock := m.c.ops.now
				ownedUnwind(t, unwind, func(interrupt func()) {
					m.c.ops.close = func() error { closed++; return nil }
					if phase == "after-close" {
						m.c.ops.now = func() time.Time {
							if closed > 0 {
								interrupt()
							}
							return originalClock()
						}
					} else {
						m.c.guard = func(stage string) error {
							if stage == phase {
								interrupt()
							}
							return nil
						}
					}
					_, _ = m.c.cleanup()
				})
				if !m.c.finished || m.c.failure == nil || m.c.result.EncodedZero || closed != 1 {
					t.Fatal("interruption lost or close repeated", m.c.result, closed)
				}
				if phase == "cleanup-reservation" && m.killed || phase == "reap-reservation" && m.reaped {
					t.Fatal("unknown reservation authorized mutation")
				}
				calls := len(m.calls)
				if _, err := m.c.cleanup(); err == nil || len(m.calls) != calls || closed != 1 {
					t.Fatal("interrupted cleanup retried")
				}
			})
		}
	}
}

func TestSuperviseGuardUnwindStillReaps(t *testing.T) {
	for _, unwind := range []string{"goexit", "panic"} {
		t.Run(unwind, func(t *testing.T) {
			root := t.TempDir()
			cmd := portableStartupCommand(t, "quiet", true, "supervise")
			ownedUnwind(t, unwind, func(interrupt func()) {
				_ = supervise(cmd, discardWriter{}, root, 2*time.Second, func() error { interrupt(); return nil })
			})
			if cmd.Process == nil || !errors.Is(syscall.Kill(cmd.Process.Pid, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-cmd.Process.Pid, 0), syscall.ESRCH) {
				t.Fatal("guard unwind leaked session")
			}
		})
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

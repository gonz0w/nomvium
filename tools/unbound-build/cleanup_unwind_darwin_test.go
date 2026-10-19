// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

func newFixturePIDSince(offset int64) (int, error) {
	f, err := os.Open(portableRegistry.Ledger)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	decoder := json.NewDecoder(io.LimitReader(f, 64<<10))
	for {
		var event portableChildEvent
		err := decoder.Decode(&event)
		if err != nil {
			return 0, err
		}
		if event.Event == "session-started" && event.Parent == os.Getpid() {
			return event.PID, nil
		}
	}
}
func awaitNewFixturePID(t *testing.T, offset int64) int {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for {
		pid, err := newFixturePIDSince(offset)
		if err == nil {
			return pid
		}
		if !time.Now().Before(until) {
			t.Fatal("missing independently registered fixture birth", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func fixtureLedgerOffset(t *testing.T) int64 {
	t.Helper()
	registerPortableFixtureSuite(t)
	st, err := os.Stat(portableRegistry.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}
func assertUnwoundFixtureAbsent(t *testing.T, pid int) {
	t.Helper()
	if pid <= 1 || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) {
		t.Fatal("unwound fixture PID/group remains", pid)
	}
}

func TestOwnedConstructorsUnwindBeforeReturn(t *testing.T) {
	for _, owner := range []string{"stopped", "bootstrap"} {
		for _, unwind := range []string{"goexit", "panic"} {
			t.Run(owner+"/"+unwind, func(t *testing.T) {
				offset := fixtureLedgerOffset(t)
				pid := 0
				ownedUnwind(t, unwind, func(interrupt func()) {
					if owner == "stopped" {
						spec, _ := stoppedTestLaunch(t, "hang")
						calls := 0
						spec.Guard = func() error {
							calls++
							if calls == 2 {
								pid = awaitNewFixturePID(t, offset)
								interrupt()
							}
							return nil
						}
						_, _ = startStoppedChild(spec)
					} else {
						_, _ = bootstrapHostStart(t, "hang", func(stage string) error {
							if stage == "launched" {
								pid = awaitNewFixturePID(t, offset)
								interrupt()
							}
							return nil
						})
					}
				})
				assertUnwoundFixtureAbsent(t, pid)
			})
		}
	}
}
func TestBootstrapCallerUnwindStillCleansOwner(t *testing.T) {
	for _, unwind := range []string{"goexit", "panic"} {
		t.Run(unwind, func(t *testing.T) {
			q := bootstrapQualificationHost(t)
			pid := 0
			ownedUnwind(t, unwind, func(interrupt func()) {
				q.authorize = func(child int, _ bootstrapMode) error { pid = child; interrupt(); return nil }
				_, _ = q.run(context.Background(), "zero", bootstrapQualificationHostQueue, bootstrapQualificationHostArgs)
			})
			assertUnwoundFixtureAbsent(t, pid)
			if q.active {
				t.Fatal("interrupted caller stayed active")
			}
		})
	}
}
func TestCompletionPrepareUnwindUnlocksForCleanup(t *testing.T) {
	for _, unwind := range []string{"goexit", "panic"} {
		t.Run(unwind, func(t *testing.T) {
			spec := completionFixtureSpec(t, "complete")
			offset := fixtureLedgerOffset(t)
			pid := 0
			ownedUnwind(t, unwind, func(interrupt func()) {
				spec.Launch.Guard = func(stage string) error {
					if stage == "stop-before" {
						pid = awaitNewFixturePID(t, offset)
						interrupt()
					}
					return nil
				}
				_, _ = new(completionRunner).run(context.Background(), completionOrdinary, spec, completionCheck)
			})
			assertUnwoundFixtureAbsent(t, pid)
		})
	}
}

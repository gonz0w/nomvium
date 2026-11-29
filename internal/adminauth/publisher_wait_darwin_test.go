// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Every kernel operation is substituted. The synthetic Process object has no
// native child/handle and must never reach an os.Process method or live signal.
func syntheticPublisherChild() *publisherOSChild {
	return &publisherOSChild{process: &os.Process{Pid: 12345},
		wait4: func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error) {
			panic("unconfigured synthetic wait")
		},
		kill:    func() error { panic("unconfigured synthetic signal") },
		release: func() error { panic("unconfigured synthetic release") }}
}

func TestPublisherNonblockingKernelReceipt(t *testing.T) {
	for _, fault := range []string{"success", "nonzero", "signal", "wrong-pid", "stopped", "echild", "eintr", "release"} {
		t.Run(fault, func(t *testing.T) {
			p := syntheticPublisherChild()
			waits, releases, kills := 0, 0, 0
			p.wait4 = func(pid int, s *syscall.WaitStatus, flags int, _ *syscall.Rusage) (int, error) {
				waits++
				if pid != 12345 || flags != syscall.WNOHANG {
					t.Fatal("not exact nonblocking child wait")
				}
				switch fault {
				case "nonzero":
					*s = syscall.WaitStatus(1 << 8)
				case "signal":
					*s = syscall.WaitStatus(syscall.SIGKILL)
				case "wrong-pid":
					return 12346, nil
				case "stopped":
					*s = syscall.WaitStatus(uint32(syscall.SIGSTOP)<<8 | 0x7f)
				case "echild":
					return -1, syscall.ECHILD
				case "eintr":
					return -1, syscall.EINTR
				}
				return pid, nil
			}
			p.kill = func() error { kills++; return nil }
			p.release = func() error {
				releases++
				if !p.reaped {
					t.Fatal("release before consuming terminal receipt")
				}
				if fault == "release" {
					return ErrUnavailable
				}
				return nil
			}
			s, done, err := p.poll()
			known := fault == "success" || fault == "nonzero" || fault == "signal"
			if s.known != known || (err == nil) != known || s.success != (fault == "success") {
				t.Fatal("terminal/unknown classification")
			}
			if done != (known || fault == "release") {
				t.Fatal("unconsumed receipt called reaped")
			}
			if p.stop() == nil || kills != 0 {
				t.Fatal("signal after reap or uncertainty")
			}
			_, _, _ = p.poll()
			if waits != 1 || releases != boolInt(known || fault == "release") {
				t.Fatal("wait/release retried after terminal or unknown")
			}
		})
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestPublisherWaitAndSignalShareKernelExclusion(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "live-first", true: "terminal-first"}[terminal], func(t *testing.T) {
			p := syntheticPublisherChild()
			entered, allow := make(chan struct{}), make(chan struct{})
			pollDone, stopDone := make(chan struct{}), make(chan error, 1)
			var waitFinished atomic.Bool
			var kills atomic.Int32
			p.wait4 = func(pid int, _ *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
				close(entered)
				<-allow
				waitFinished.Store(true)
				if terminal {
					return pid, nil
				}
				return 0, nil
			}
			p.release = func() error { return nil }
			p.kill = func() error {
				if !waitFinished.Load() {
					t.Error("signal overlapped reaping")
				}
				kills.Add(1)
				return nil
			}
			go func() { _, _, _ = p.poll(); close(pollDone) }()
			<-entered
			go func() { stopDone <- p.stop() }()
			close(allow)
			<-pollDone
			err := <-stopDone
			wantKills := int32(boolInt(!terminal))
			if (err == nil) == terminal || kills.Load() != wantKills || p.stop() == nil || kills.Load() != wantKills {
				t.Fatal("stop not serialized and one-shot")
			}
		})
	}
}

func TestPublisherTerminalPollCrossesDeadline(t *testing.T) {
	for _, noApply := range []bool{false, true} {
		p := syntheticPublisherChild()
		until := time.Now().Add(time.Second)
		p.wait4 = func(pid int, _ *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
			if !time.Now().Before(until) {
				t.Fatal("fixture failed to enter before deadline")
			}
			time.Sleep(time.Until(until) + time.Millisecond)
			return pid, nil
		}
		releases := 0
		p.release = func() error { releases++; return nil }
		lease := &publisherLeaseFixture{}
		c := publisherOwnedChild{started: true, process: p, lease: lease}
		if c.finishBefore(noApply, until, time.Millisecond) == nil || !p.reaped || releases != 1 || lease.calls != 1 || c.stop() == nil {
			t.Fatal("late terminal poll became completion or lost known cleanup")
		}
	}
}

func TestPublisherFiniteTerminalOwnership(t *testing.T) {
	for _, noApply := range []bool{false, true} {
		for _, outcome := range []string{"timely", "late", "killed", "stuck", "stop-error"} {
			t.Run(outcome+map[bool]string{false: "/complete", true: "/noapply"}[noApply], func(t *testing.T) {
				p := syntheticPublisherChild()
				polls, kills, releases := 0, 0, 0
				p.wait4 = func(pid int, s *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
					polls++
					if outcome == "timely" || outcome == "late" || outcome == "killed" && kills == 1 {
						*s = 0
						return pid, nil
					}
					return 0, nil
				}
				p.kill = func() error {
					kills++
					if outcome == "stop-error" {
						return ErrUnavailable
					}
					return nil
				}
				p.release = func() error { releases++; return nil }
				lease := &publisherLeaseFixture{}
				c := publisherOwnedChild{started: true, process: p, lease: lease}
				deadline := time.Now().Add(-time.Second)
				if outcome == "timely" {
					deadline = time.Now().Add(time.Second)
				}
				err := c.finishBefore(noApply, deadline, time.Millisecond)
				if (err == nil) != (outcome == "timely") {
					t.Fatal("deadline became successful Complete/NoApply")
				}
				clean := outcome == "timely" || outcome == "late" || outcome == "killed"
				if lease.calls != boolInt(clean) || releases != boolInt(clean) || c.uncertain == clean {
					t.Fatal("terminal proof released unknown child or lost known cleanup")
				}
				if kills != boolInt(outcome == "killed" || outcome == "stuck" || outcome == "stop-error") {
					t.Fatal("wrong stop count")
				}
				before := polls
				if c.finish(noApply) == nil || c.stop() == nil || polls != before || c.start(nil, publisherProcessSpec{}, lease) == nil {
					t.Fatal("timeout refunded or repeated owned lifetime")
				}
			})
		}
	}
}

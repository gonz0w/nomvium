// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type traceFixture struct {
	collector *startupTrace
	cmd       *exec.Cmd
	log       *os.File
	tick      time.Time
	attached  bool
	calls     [][]string
}

// A real owned session leader supplies reap/absence behavior. Only native ps,
// fstat and ktrace/kdump observations are synthetic; no resolver runs here.
func newTraceFixture(t *testing.T, mode udpprobe.Mode) *traceFixture {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0755); e != nil {
		t.Fatal(e)
	}
	log, e := os.OpenFile(filepath.Join(root, "off.stderr"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/bin/sh", "-c", `while :; do :; done`)
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	f := &traceFixture{cmd: cmd, log: log, tick: time.Now()}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
		}
		_ = log.Close()
		if !errors.Is(syscall.Kill(-cmd.Process.Pid, 0), syscall.ESRCH) || !errors.Is(syscall.Kill(cmd.Process.Pid, 0), syscall.ESRCH) {
			t.Error("test fixture child/group remains")
		}
	})
	value := "off"
	if mode == udpprobe.Enabled {
		value = "on"
	}
	arm := startupArm{Name: "traced-" + value, Binary: "/fixture/unbound", Present: true, Value: value, Mode: mode}
	c, e := newStartupTrace(cmd, arm, root, log, 59, 59, func(pid int) (traceSnapshot, error) { return f.snapshot(pid), nil })
	if e != nil {
		t.Fatal(e)
	}
	f.collector = c
	c.now = func() time.Time { return f.tick }
	c.run = f.run
	return f
}
func (f *traceFixture) snapshot(pid int) traceSnapshot {
	c := f.collector
	o := startupTestObservation()
	o.Identity = fmt.Sprintf("%d %d %d 59 59 59 59 59 59 59 12 %x 1971564 S", pid, os.Getpid(), pid, map[bool]uint64{false: 0, true: traceFlags}[f.attached])
	o.Command = c.arm.Binary + " -d -c " + c.root + "/daemon/unbound.conf"
	o.Fstat = strings.ReplaceAll(o.Fstat, "unbound 123", "unbound "+strconv.Itoa(pid))
	st, _ := f.log.Stat()
	ino := uint64(st.Sys().(*syscall.Stat_t).Ino)
	child := fmt.Sprintf("_unbound unbound %d 2 4,4 %d 100600 w %d", pid, ino, st.Size())
	o.Fstat += "\n" + child
	parent := fmt.Sprintf("cam builder %d %d 4,4 %d 100600 we %d", os.Getpid(), f.log.Fd(), ino, st.Size())
	return traceSnapshot{o, fmt.Sprintf("%d %d 456", pid, os.Getpid()), parent}
}
func (f *traceFixture) run(args []string) traceHelperReceipt {
	f.calls = append(f.calls, append([]string(nil), args...))
	r := traceHelperReceipt{Args: args, PID: 2000 + len(f.calls), Exit: 0, Reaped: true, GroupAbsent: true}
	switch {
	case args[0] == "/usr/bin/kdump":
		r.Stdout = f.trace()
	case args[1] == "-a":
		f.attached = true
		_ = os.WriteFile(f.collector.raw, []byte("synthetic raw trace"), 0600)
	case args[1] == "-c":
		f.attached = false
	}
	return r
}
func (f *traceFixture) trace() []byte {
	pid := f.cmd.Process.Pid
	header := func(kind, body string) string {
		return fmt.Sprintf("  %d/456 unbound 1791600000.000001 %s %s\n", pid, kind, body)
	}
	line := []byte(fmt.Sprintf("NV_UDP_SUMMARY 1 %d 0 0 0 0 0 0 0 0\n", f.collector.arm.Mode))
	var hex strings.Builder
	hex.WriteByte('\t')
	for i, b := range line {
		if i > 0 {
			hex.WriteByte(' ')
		}
		fmt.Fprintf(&hex, "%02x", b)
	}
	hex.WriteByte('\n')
	return []byte(header("RET", "poll -1 errno 4") + header("CALL", fmt.Sprintf("write(2,1234,%d)", len(line))) + header("GIO", fmt.Sprintf("fd 2 wrote %d bytes", len(line))) + hex.String() + header("RET", fmt.Sprintf("write %d", len(line))) + header("CALL", "exit(0)"))
}
func (f *traceFixture) terminal(t *testing.T) {
	t.Helper()
	if _, e := f.log.WriteString(fmt.Sprintf("started\nstopped\nNV_UDP_SUMMARY 1 %d 0 0 0 0 0 0 0 0\n", f.collector.arm.Mode)); e != nil {
		t.Fatal(e)
	}
	if e := f.cmd.Process.Signal(syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		s, e := startupState(f.cmd.Process.Pid)
		if e == nil && strings.HasPrefix(s, "Z") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("fixture did not reach unreaped zombie")
}
func assertTraceFailure(t *testing.T, r startupTraceReceipt) {
	t.Helper()
	if r.Passed || r.Error == "" {
		t.Fatal("failure promoted to acceptance", r)
	}
}

func TestStartupTraceModesAttachJoinClearKeepOwnedChild(t *testing.T) {
	for _, mode := range []udpprobe.Mode{udpprobe.Disabled, udpprobe.Enabled} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			f := newTraceFixture(t, mode)
			c := f.collector
			if e := c.Attach(); e != nil {
				t.Fatal(e)
			}
			f.tick = f.tick.Add(100 * time.Millisecond)
			if e := c.Guard(); e != nil {
				t.Fatal(e)
			}
			f.terminal(t)
			r := c.Finish()
			if !r.Passed || r.Error != "" || !r.Cleared || !r.Attempted || r.TID != 456 || r.Polls != 1 || len(r.Helpers) != 3 || f.cmd.ProcessState != nil {
				t.Fatal(r)
			}
			if string(r.Raw) != "synthetic raw trace" || !bytes.Equal(r.Decoded, f.trace()) || r.RawSHA256 == "" || r.StderrSHA256 == "" {
				t.Fatal("capture not preserved")
			}
			expected := [][]string{{"/usr/bin/ktrace", "-a", "-t", "cui", "-f", c.raw, "-p", strconv.Itoa(r.PID)}, {"/usr/bin/ktrace", "-c", "-f", c.raw}, {"/usr/bin/kdump", "-H", "-T", "-n", "-d", "-x", "-m", "128", "-t", "cui", "-f", c.raw}}
			if fmt.Sprint(f.calls) != fmt.Sprint(expected) {
				t.Fatal(f.calls)
			}
			if _, e := os.Stat(c.raw); e != nil {
				t.Fatal("evidence removed", e)
			}
			if e := c.Attach(); e == nil {
				t.Fatal("reattachment allowed")
			}
		})
	}
}
func TestStartupTraceRejectsOwnershipThreadProfileAndStderrRouting(t *testing.T) {
	changes := map[string]func(*traceSnapshot){
		"parent": func(s *traceSnapshot) {
			s.Observation.Identity = strings.Replace(s.Observation.Identity, " "+strconv.Itoa(os.Getpid())+" ", " 1 ", 1)
		},
		"credentials": func(s *traceSnapshot) {
			s.Observation.Identity = strings.Replace(s.Observation.Identity, "59 59 59", "60 60 60", 1)
		},
		"extra thread":   func(s *traceSnapshot) { s.Threads += "\n" + s.Threads },
		"unknown thread": func(s *traceSnapshot) { s.Threads = strings.Replace(s.Threads, "456", "0", 1) },
		"pledge":         func(s *traceSnapshot) { s.Observation.Pledge = "stdio" },
		"wrong argv":     func(s *traceSnapshot) { s.Observation.Command += " --extra" },
		"trace active": func(s *traceSnapshot) {
			s.Observation.Identity = strings.Replace(s.Observation.Identity, "12 0", "12 216", 1)
		},
		"different file": func(s *traceSnapshot) {
			s.Observation.Fstat = strings.Replace(s.Observation.Fstat, "2 4,4", "2 4,5", 1)
		},
		"missing fd2": func(s *traceSnapshot) {
			lines := strings.Split(s.Observation.Fstat, "\n")
			s.Observation.Fstat = strings.Join(lines[:len(lines)-1], "\n")
		},
		"parent lacks close-on-exec": func(s *traceSnapshot) { s.ParentFiles = strings.Replace(s.ParentFiles, "100600 we", "100600 w", 1) },
		"child retained close-on-exec": func(s *traceSnapshot) {
			s.Observation.Fstat = strings.Replace(s.Observation.Fstat, "100600 w", "100600 we", 1)
		},
		"parent fd absent": func(s *traceSnapshot) { s.ParentFiles = "" },
		"duplicate fd2": func(s *traceSnapshot) {
			lines := strings.Split(s.Observation.Fstat, "\n")
			s.Observation.Fstat += "\n" + lines[len(lines)-1]
		},
		"huge metadata": func(s *traceSnapshot) { s.Threads = strings.Repeat("x", 65536) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Disabled)
			f.collector.observe = func(pid int) (traceSnapshot, error) { s := f.snapshot(pid); change(&s); return s, nil }
			if e := f.collector.Attach(); e == nil {
				t.Fatal("bad precondition admitted")
			}
			if len(f.calls) != 0 {
				t.Fatal("trace attached before admission")
			}
			assertTraceFailure(t, f.collector.Abort(errors.New("fixture")))
		})
	}
	for name, change := range map[string]func(*traceSnapshot){
		"inheritance": func(s *traceSnapshot) {
			s.Observation.Identity = strings.Replace(s.Observation.Identity, "80000216", "c0000216", 1)
		},
		"thread swap": func(s *traceSnapshot) { s.Threads = strings.Replace(s.Threads, "456", "457", 1) },
		"memory drift": func(s *traceSnapshot) {
			s.Observation.Identity = strings.Replace(s.Observation.Identity, "1971564", "1", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Enabled)
			f.collector.observe = func(pid int) (traceSnapshot, error) {
				s := f.snapshot(pid)
				if f.attached {
					change(&s)
				}
				return s, nil
			}
			if e := f.collector.Attach(); e == nil {
				t.Fatal("bad attachment admitted")
			}
			r := f.collector.Abort(errors.New("fixture"))
			assertTraceFailure(t, r)
			if !r.Cleared || len(f.calls) != 2 {
				t.Fatal("attempted attachment not cleared", r)
			}
		})
	}
}
func TestStartupTraceGuardAndNamespaceFailuresRetainPartialEvidence(t *testing.T) {
	for _, name := range []string{"deadline", "poll", "clock", "raw cap", "raw swap", "stderr symlink", "stderr link", "directory mode", "root mode"} {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Disabled)
			c := f.collector
			if e := c.Attach(); e != nil {
				t.Fatal(e)
			}
			switch name {
			case "deadline":
				f.tick = f.tick.Add(traceBudget)
			case "poll":
				c.receipt.Polls = tracePollCap - 1
				f.tick = f.tick.Add(100 * time.Millisecond)
			case "clock":
				f.tick = f.tick.Add(-time.Second)
			case "raw cap":
				if e := os.Truncate(c.raw, traceRawCap); e != nil {
					t.Fatal(e)
				}
			case "raw swap":
				if e := os.Rename(c.raw, c.raw+".original"); e != nil {
					t.Fatal(e)
				}
				_ = os.WriteFile(c.raw, []byte("swapped"), 0600)
			case "stderr symlink":
				_ = os.Rename(c.stderr.Name(), c.stderr.Name()+".original")
				_ = os.Symlink(c.stderr.Name()+".original", c.stderr.Name())
			case "stderr link":
				_ = os.Link(c.stderr.Name(), c.stderr.Name()+".link")
			case "directory mode":
				_ = os.Chmod(c.directory, 0755)
			case "root mode":
				_ = os.Chmod(c.root, 0777)
			}
			if e := c.Guard(); e == nil {
				t.Fatal("guard did not reject")
			}
			r := c.Abort(errors.New("guarded fixture"))
			assertTraceFailure(t, r)
			if name == "deadline" || name == "poll" || name == "clock" || name == "raw cap" {
				if !r.Cleared || len(r.Raw) == 0 {
					t.Fatal("bounded partial evidence or clear missing", r)
				}
			} else {
				if r.Cleared || len(f.calls) != 1 {
					t.Fatal("clear targeted changed namespace", r)
				}
			}
		})
	}
}
func TestStartupTraceFailedHelpersCannotHideFailureOrLoseCleanup(t *testing.T) {
	for _, name := range []string{"attach failed", "clear failed", "decode failed", "helper unreaped", "helper group remains", "helper log", "command swap", "raw drift", "stderr drift", "decode partial", "late decode", "wrong writer", "no exit", "USER", "fd2 closed", "fd2 replaced", "fd2 range", "new process"} {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Enabled)
			c := f.collector
			c.run = func(args []string) traceHelperReceipt {
				r := f.run(args)
				if args[1] == "-a" && name == "attach failed" {
					r.Error = "retained attach failure"
					r.Exit = 1
				}
				if args[1] == "-c" && name == "clear failed" {
					r.Exit = 1
					r.Stderr = []byte("partial clear error\n")
				}
				if args[0] == "/usr/bin/kdump" {
					switch name {
					case "decode failed":
						r.Exit = 1
						r.Error = "decoder error"
						r.Stdout = []byte("partial native text\n")
					case "helper unreaped":
						r.Reaped = false
					case "helper group remains":
						r.GroupAbsent = false
					case "helper log":
						r.Stderr = []byte("diagnostic\n")
					case "command swap":
						r.Args = []string{"/usr/bin/kdump", "-u", "nv_udp"}
					case "raw drift":
						_ = os.WriteFile(c.raw, []byte("changed after clear"), 0600)
					case "stderr drift":
						_, _ = f.log.WriteString("later\n")
					case "decode partial":
						r.Stdout = r.Stdout[:len(r.Stdout)-1]
					case "late decode":
						f.tick = f.tick.Add(traceBudget)
					case "wrong writer":
						r.Stdout = bytes.Replace(r.Stdout, []byte("write(2,"), []byte("write(1,"), 1)
					case "no exit":
						r.Stdout = r.Stdout[:bytes.LastIndex(r.Stdout, []byte("  "+strconv.Itoa(c.receipt.PID)+"/456 unbound"))]
					case "fd2 closed", "fd2 replaced", "fd2 range", "new process":
						body := "close(2)"
						ret := "close 0"
						if name == "fd2 replaced" {
							body = "dup2(1,2)"
							ret = "dup2 2"
						}
						if name == "fd2 range" {
							body = "closefrom(0)"
							ret = "closefrom 0"
						}
						if name == "new process" {
							body = "fork()"
							ret = "fork 345"
						}
						boundary := fmt.Sprintf("  %d/456 unbound 1791600000.000001 CALL %s\n  %d/456 unbound 1791600000.000001 RET %s\n", c.receipt.PID, body, c.receipt.PID, ret)
						marker := fmt.Sprintf("  %d/456 unbound 1791600000.000001 CALL write", c.receipt.PID)
						changed := bytes.Replace(r.Stdout, []byte(marker), []byte(boundary+marker), 1)
						if bytes.Equal(changed, r.Stdout) {
							t.Fatal("route mutation did not apply")
						}
						r.Stdout = changed
					case "USER":
						r.Stdout = append(r.Stdout, []byte("unexpected USER\n")...)
					}
				}
				return r
			}
			e := c.Attach()
			var r startupTraceReceipt
			if name == "attach failed" {
				if e == nil {
					t.Fatal("attach failure lost")
				}
				r = c.Abort(e)
				if !r.Cleared {
					t.Fatal("uncertain attach not cleared")
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				f.terminal(t)
				r = c.Finish()
			}
			assertTraceFailure(t, r)
			if len(r.Raw) == 0 || len(r.Helpers) < 2 {
				t.Fatal("partial raw/helper evidence lost", r)
			}
			if name == "raw drift" && (string(r.Raw) != "synthetic raw trace" || string(r.RawAfter) != "changed after clear") {
				t.Fatal("original raw capture lost")
			}
			if name == "decode failed" && string(r.Helpers[2].Stdout) != "partial native text\n" {
				t.Fatal("partial decoder output lost")
			}
		})
	}
}
func TestStartupTraceFinishBeforeTerminalAndMissingSummaryCannotPass(t *testing.T) {
	f := newTraceFixture(t, udpprobe.Disabled)
	c := f.collector
	if e := c.Attach(); e != nil {
		t.Fatal(e)
	}
	r := c.Finish()
	assertTraceFailure(t, r)
	if !r.Cleared || len(f.calls) != 2 {
		t.Fatal("failed run not cleared", r)
	}
	f2 := newTraceFixture(t, udpprobe.Enabled)
	c2 := f2.collector
	if e := c2.Attach(); e != nil {
		t.Fatal(e)
	}
	f2.terminal(t)
	_ = f2.log.Truncate(0)
	r = c2.Finish()
	assertTraceFailure(t, r)
	if !r.Cleared || len(f2.calls) != 2 {
		t.Fatal("missing summary decoded", r)
	}
	f3 := newTraceFixture(t, udpprobe.Disabled)
	c3 := f3.collector
	if e := c3.Attach(); e != nil {
		t.Fatal(e)
	}
	f3.terminal(t)
	_ = f3.cmd.Wait()
	r = c3.Finish()
	assertTraceFailure(t, r)
	if len(f3.calls) != 1 {
		t.Fatal("command after reaping", r)
	}
}
func TestStartupTraceHelperSupervisionBoundsAndAbsence(t *testing.T) {
	for _, name := range []string{"success", "failed", "deadline", "stdout cap", "stderr cap", "descendant"} {
		t.Run(name, func(t *testing.T) {
			body := `printf 'decoded\n'`
			budget := time.Second
			switch name {
			case "failed":
				body = `printf 'partial\n'; printf 'error\n' >&2; exit 7`
			case "deadline":
				body = `printf 'partial\n'; while :; do :; done`
				budget = 100 * time.Millisecond
			case "stdout cap":
				body = `yes x | head -c 16777216`
			case "stderr cap":
				body = `yes x | head -c 65536 >&2`
			case "descendant":
				body = `sleep 30 & printf 'helper %s\n' "$!"; exit 0`
			}
			cmd := exec.Command("/bin/sh", "-c", body)
			log := filepath.Join(t.TempDir(), "helper.stderr")
			r := runTraceHelper(cmd, log, budget)
			info, e := os.Stat(log)
			if e != nil || info.Size() >= traceHelperCap || len(r.Stdout) >= traceTextCap {
				t.Fatal("helper retained output exceeded bound", e)
			}
			if !r.Reaped || !r.GroupAbsent || r.PID <= 0 || cmd.WaitDelay != time.Second {
				t.Fatal("helper cleanup unproven", r)
			}
			if name == "success" && (r.Error != "" || r.Exit != 0 || string(r.Stdout) != "decoded\n") {
				t.Fatal(r)
			}
			if name == "failed" && (r.Exit != 7 || string(r.Stdout) != "partial\n" || string(r.Stderr) != "error\n") {
				t.Fatal(r)
			}
			if name == "deadline" || name == "stdout cap" || name == "stderr cap" {
				if r.Error == "" {
					t.Fatal("budget failure lost")
				}
			}
			if name == "descendant" {
				fields := strings.Fields(string(r.Stdout))
				if len(fields) != 2 {
					t.Fatal(fields)
				}
				pid, e := strconv.Atoi(fields[1])
				if e != nil || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
					t.Fatal("helper descendant remains", pid, e)
				}
			}
		})
	}
}
func FuzzStartupTraceThreadAndRoute(f *testing.F) {
	path := filepath.Join(f.TempDir(), "stderr")
	held, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		f.Fatal(e)
	}
	f.Cleanup(func() { _ = held.Close() })
	st, e := held.Stat()
	if e != nil {
		f.Fatal(e)
	}
	ino := uint64(st.Sys().(*syscall.Stat_t).Ino)
	parent := fmt.Sprintf("root builder 99 %d 4,4 %d 100600 we 35", held.Fd(), ino)
	f.Add("123 99 456", fmt.Sprintf("_unbound unbound 123 2 4,4 %d 100600 w 35", ino))
	f.Fuzz(func(t *testing.T, threads, rows string) {
		if len(threads)+len(rows) > 65536 {
			t.Skip()
		}
		before := sha256.Sum256([]byte(threads + rows))
		a, ae := traceThread(threads, 123, 99)
		b, be := traceThread(threads, 123, 99)
		s := traceSnapshot{Observation: startupObservation{Fstat: rows}, ParentFiles: parent}
		ra, rb := stderrRoute(s, 123, 99, held), stderrRoute(s, 123, 99, held)
		if a != b || fmt.Sprint(ae) != fmt.Sprint(be) || fmt.Sprint(ra) != fmt.Sprint(rb) || before != sha256.Sum256([]byte(threads+rows)) {
			t.Fatal("parser nondeterminism/mutation")
		}
		if ae == nil && (a <= 0 || a > 0x7fffffff) {
			t.Fatal("invalid thread admitted")
		}
	})
}

func TestStartupTraceClearRetriesAndRepeatedFinishRemainFailed(t *testing.T) {
	f := newTraceFixture(t, udpprobe.Disabled)
	c := f.collector
	c.run = func(args []string) traceHelperReceipt {
		r := f.run(args)
		if args[1] == "-c" {
			r.Exit = 1
			r.Error = "original clear failure"
		}
		return r
	}
	if e := c.Attach(); e != nil {
		t.Fatal(e)
	}
	f.terminal(t)
	r := c.Finish()
	assertTraceFailure(t, r)
	for i := 0; i < 3; i++ {
		r = c.Abort(errors.New("retained aborted result"))
		assertTraceFailure(t, r)
	}
	if len(f.calls) != 3 || c.clearAttempts != 2 || r.Cleared || !strings.Contains(r.Error, "original clear") {
		t.Fatal("clear retries unbounded or failure hidden", r)
	}
	good := newTraceFixture(t, udpprobe.Enabled)
	if e := good.collector.Attach(); e != nil {
		t.Fatal(e)
	}
	good.terminal(t)
	if r := good.collector.Finish(); !r.Passed {
		t.Fatal(r)
	}
	assertTraceFailure(t, good.collector.Finish())
}
func TestStartupTraceRejectsInvalidInputsAndBorrowedArtifacts(t *testing.T) {
	for _, name := range []string{"nil child", "reaped", "not session", "absent", "invalid", "empty", "wrong mode", "preexisting directory", "nonempty raw", "closed file"} {
		t.Run(name, func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Disabled)
			c := f.collector
			switch name {
			case "nil child":
				c.child = nil
			case "reaped":
				f.terminal(t)
				_ = f.cmd.Wait()
			case "not session":
				c.child.SysProcAttr.Setsid = false
			case "absent":
				c.arm.Present = false
			case "invalid":
				c.arm.Invalid = true
			case "empty":
				c.arm.Value = ""
			case "wrong mode":
				c.arm.Mode = udpprobe.Enabled
			case "closed file":
				_ = f.log.Close()
			case "nonempty raw":
				_ = os.WriteFile(c.raw, []byte("foreign trace"), 0600)
				if e := c.Attach(); e == nil {
					t.Fatal("foreign trace admitted")
				}
				return
			}
			if name != "preexisting directory" {
				if e := os.Remove(c.raw); e != nil {
					t.Fatal(e)
				}
				if e := os.Remove(c.directory); e != nil {
					t.Fatal(e)
				}
			}
			_, e := newStartupTrace(c.child, c.arm, c.root, c.stderr, c.uid, c.gid, c.observe)
			if e == nil {
				t.Fatal("invalid constructor input admitted")
			}
		})
	}
}

func TestStartupTraceHelperWindowGuardRunsDuringWaitAndFinalCheck(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", `printf 'partial\n'; while :; do :; done`)
	calls := 0
	r := runTraceHelper(cmd, filepath.Join(t.TempDir(), "stderr"), time.Second, func() error {
		calls++
		if calls >= 2 {
			return errors.New("original collector window failure")
		}
		return nil
	})
	if r.Error == "" || !strings.Contains(r.Error, "original collector window failure") || !r.Reaped || !r.GroupAbsent || calls < 2 {
		t.Fatal("collector guard lost during helper wait", r, calls)
	}
}

// Model the native utility's file behavior with an owned helper. Default
// creation replaces the capture; append must retain the exclusive empty inode.
func TestStartupTraceAttachmentRetainsExclusiveCapture(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint("replace=", replace), func(t *testing.T) {
			f := newTraceFixture(t, udpprobe.Disabled)
			c := f.collector
			c.run = func(args []string) traceHelperReceipt {
				if args[1] != "-a" {
					return f.run(args)
				}
				if len(args) != 8 || args[2] != "-t" || args[3] != "cui" || args[4] != "-f" || args[5] != c.raw {
					t.Fatal("attachment did not select append on the owned capture", args)
				}
				behavior := "append"
				if replace {
					behavior = "replace"
				}
				cmd := exec.Command("/bin/sh", "-c", `if [ "$2" = replace ]; then mv "$1" "$1.original"; fi; printf 'synthetic raw trace' >> "$1"`, "fixture", c.raw, behavior)
				r := runTraceHelper(cmd, filepath.Join(c.directory, "attachment.stderr"), time.Second, c.windowCheck)
				r.Args = append([]string(nil), args...)
				f.attached = true
				return r
			}
			e := c.Attach()
			if replace {
				if e == nil || !strings.Contains(e.Error(), "trace namespace/type/mode changed") {
					t.Fatal("replaced capture identity admitted", e)
				}
				return
			}
			if e != nil {
				t.Fatal("append helper failed", e)
			}
			if e := samePrivateFile(c.raw, c.rawIdentity, 0600); e != nil {
				t.Fatal("append replaced the capture", e)
			}
		})
	}
}

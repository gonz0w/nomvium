// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

func TestStartupFailureControlSelection(t *testing.T) {
	baseline := startupArms("/fixture")
	for _, p := range []startupFailureProfile{failureInterruption, failureRawGuard} {
		arms, e := startupControlArms("/fixture", true, p)
		if e != nil || len(arms) != 9 || !reflect.DeepEqual(arms[:8], baseline) {
			t.Fatal(arms, e)
		}
		want := "traced-off"
		if p == failureRawGuard {
			want = "traced-on"
		}
		if arms[8].Name != want {
			t.Fatal(arms[8])
		}
		if _, e = startupControlArms("/fixture", false, p); e == nil {
			t.Fatal("untraced failure admitted")
		}
	}
	normal, e := startupControlArms("/fixture", true, "")
	if e != nil || len(normal) != 10 || !reflect.DeepEqual(normal[:8], baseline) {
		t.Fatal(normal, e)
	}
	if _, e = startupControlArms("/fixture", true, "operator PID"); e == nil {
		t.Fatal("arbitrary profile admitted")
	}
}

func TestStartupFailureIntegratedCallbacksBeforeReap(t *testing.T) {
	for _, p := range []startupFailureProfile{failureInterruption, failureRawGuard} {
		t.Run(string(p), func(t *testing.T) {
			root := t.TempDir()
			if e := os.Chmod(root, 0755); e != nil {
				t.Fatal(e)
			}
			log, e := os.OpenFile(filepath.Join(root, "stderr"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer log.Close()
			cmd := exec.Command("/bin/sh", "-c", `trap 'printf "normal shutdown\n" >&2; exit 0' TERM
printf 'start of service (unbound 1.26.1)\n' >&2
while :; do :; done`)
			cmd.Stderr = log
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			mode := udpprobe.Disabled
			value := "off"
			if p == failureRawGuard {
				mode = udpprobe.Enabled
				value = "on"
			}
			control := &startupTraceControl{Mode: mode}
			f := &traceFixture{cmd: cmd, log: log, tick: time.Now()}
			factory := func() (*startupTrace, error) {
				c, e := newStartupTrace(cmd, startupArm{Name: "traced-" + value, Binary: "/fixture/unbound", Present: true, Value: value, Mode: mode}, root, log, 59, 59, func(pid int) (traceSnapshot, error) { return f.snapshot(pid), nil })
				if e != nil {
					return nil, e
				}
				f.collector = c
				c.now = func() time.Time { return f.tick }
				c.run = func(args []string) traceHelperReceipt {
					if cmd.ProcessState != nil {
						t.Error("helper ran after reap")
					}
					r := f.run(args)
					if args[1] == "-a" && p == failureRawGuard {
						if e := os.Truncate(c.raw, 64); e != nil {
							t.Fatal(e)
						}
					}
					if args[0] == "/usr/bin/kdump" {
						r.Stdout = []byte(fmt.Sprintf(" %d/456 unbound 1791600000.000001 RET poll -1 errno 4\n", cmd.Process.Pid))
					}
					return r
				}
				return c, nil
			}
			ready := func(pid int) (bool, startupObservation, error) {
				b, e := readStartupLog(log.Name())
				return bytes.Contains(b, []byte("start of service")), startupObservation{}, e
			}
			out := startupChild(cmd, log.Name(), false, 2*time.Second, func() error { return nil }, hostState, ready, control.hooks(cmd, p, factory))
			if !out.Started || !out.Reaped || !out.GroupAbsent || out.Exit != -1 || out.Signal != 9 || bytes.Contains(out.Stderr, []byte("normal shutdown")) {
				t.Fatal(out)
			}
			if !control.collected || control.failure == nil || control.trace.Passed || !control.trace.Cleared || !control.failure.DecodedComplete || !bytes.Equal(control.failure.Stderr, out.Stderr) || len(f.calls) != 3 {
				t.Fatal(control, out)
			}
			if !strings.Contains(out.Error, control.failure.Trigger.Cause) {
				t.Fatal(out.Error)
			}
			if _, e := checkFailedDecoder(control.trace.Decoded, out.PID, 456); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestStartupFailurePartialDecoder(t *testing.T) {
	h := func(body string) string { return " 700/800 unbound 1791600000.000001 " + body + "\n" }
	for _, s := range []string{"", h("RET poll -1 errno 4"), h("CALL poll(0,1,10)"), h("GIO fd 2 wrote 2 bytes") + "\t01 02\n", h("CALL write(2,123,200)") + h("GIO fd 2 wrote 200 bytes") + "\t" + strings.TrimSpace(strings.Repeat("01 ", 128)) + "\n"} {
		if _, e := checkFailedDecoder([]byte(s), 700, 800); e != nil {
			t.Fatal(s, e)
		}
	}
	for _, s := range []string{h("CALL exit(0)"), h("CALL utrace(0,0)"), h("USER 128 bytes"), h("CALL close(2)"), h("CALL dup2(3,2)"), h("CALL closefrom(2)"), h("CALL fork()"), h("GIO fd 2 wrote 2 bytes") + "\t01\n", h("GIO fd 2 wrote 1 bytes") + "\t01 02\n", h("RET poll 0") + "filtered\n", strings.ReplaceAll(h("RET poll 0"), "700/800", "701/800"), strings.TrimSuffix(h("RET poll 0"), "\n"), h("RET poll 0") + strings.ReplaceAll(h("RET poll 0"), "1791600000", "1791599999"), h("RET poll 0") + "\r\n", h("CALL poll(" + strings.Repeat("0", 4096) + ")")} {
		if _, e := checkFailedDecoder([]byte(s), 700, 800); e == nil {
			t.Fatal("bad partial decoder admitted", s)
		}
	}
}

func FuzzStartupFailureDecode(f *testing.F) {
	for _, s := range []string{"", " 700/800 unbound 1791600000.000001 RET poll -1 errno 4\n", " 700/800 unbound 1791600000.000001 GIO fd 2 wrote 2 bytes\n\t01 02\n", "filtered\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		n, e := checkFailedDecoder(b, 700, 800)
		if e != nil && n != 0 {
			t.Fatal("partial evidence on rejection")
		}
		if n < 0 || n > udpprobe.MaxTraceHeaders {
			t.Fatal(n)
		}
	})
}

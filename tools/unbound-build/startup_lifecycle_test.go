// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStartupLifecycleReservesLeaderThroughCollectionAndAbort(t *testing.T) {
	for _, failure := range []string{"", "attach", "finish", "guard"} {
		t.Run(failure, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "stderr")
			f, e := os.OpenFile(log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			cmd := exec.Command("/bin/sh", "-c", `trap 'printf "stopped\n" >&2; exit 0' TERM
printf 'started\n' >&2
while :; do :; done`)
			cmd.Stderr = f
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			var events []string
			active := false
			reserved := func() {
				t.Helper()
				if cmd.Process == nil || cmd.ProcessState != nil {
					t.Fatal("callback after reap")
				}
				if _, e := hostState(cmd.Process.Pid); e != nil {
					t.Fatal("owned child missing", e)
				}
			}
			guard := func() error {
				if active && failure == "guard" {
					return errors.New("fixture guard")
				}
				return nil
			}
			ready := func(pid int) (bool, startupObservation, error) {
				b, e := readStartupLog(log)
				return bytes.Contains(b, []byte("started\n")), startupObservation{}, e
			}
			hooks := startupLifecycle{
				Started: func() error {
					reserved()
					events = append(events, "attach")
					active = true
					if failure == "attach" {
						return errors.New("fixture attach")
					}
					return nil
				},
				Terminal: func() error {
					reserved()
					s, e := hostState(cmd.Process.Pid)
					if e != nil || !strings.HasPrefix(s, "Z") {
						t.Fatal("collection without reserved terminal child", s, e)
					}
					events = append(events, "finish")
					active = false
					if failure == "finish" {
						return errors.New("fixture finish")
					}
					return nil
				},
				Abort: func(cause error) error {
					reserved()
					events = append(events, "abort")
					active = false
					if cause == nil {
						t.Fatal("lost original failure")
					}
					return errors.New("retained collector failure")
				},
			}
			out := startupChild(cmd, log, false, 2*time.Second, guard, hostState, ready, hooks)
			if !out.Reaped || !out.GroupAbsent {
				t.Fatal(out)
			}
			expected := []string{"attach", "finish"}
			if failure == "finish" {
				expected = append(expected, "abort")
			} else if failure != "" {
				expected = []string{"attach", "abort"}
			}
			if !reflect.DeepEqual(events, expected) {
				t.Fatal(events, expected)
			}
			if failure == "" {
				if out.Exit != 0 || out.Error != "" {
					t.Fatal(out)
				}
			} else if !strings.Contains(out.Error, "fixture "+failure) || !strings.Contains(out.Error, "retained collector failure") {
				t.Fatal(out)
			}
		})
	}
}

func TestTracedStartupArmsReuseDiagnosticExecutable(t *testing.T) {
	a := tracedStartupArms("/var/dns-lab-source.abcdefgh")
	if len(a) != 2 || a[0].Name != "traced-off" || a[1].Name != "traced-on" || a[0].Binary != a[1].Binary || !a[0].Present || !a[1].Present || a[0].Value != "off" || a[1].Value != "on" || a[0].Invalid || a[1].Invalid {
		t.Fatal(a)
	}
}

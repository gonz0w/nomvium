// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStartupArmsScrubEnvironmentAndKeepExecutable(t *testing.T) {
	t.Setenv("NOMVIUM_UDP_PROBE", "on")
	arms := startupArms("/var/dns-lab-source.abcdefgh")
	if len(arms) != 8 {
		t.Fatal(arms)
	}
	for i, a := range arms {
		cmd := startupCommand(a, "/var/dns-lab-startup.abcdefgh", nil)
		if len(cmd.Args) != 4 || cmd.Args[1] != "-d" || cmd.Args[3] != "/var/dns-lab-startup.abcdefgh/daemon/unbound.conf" || len(cmd.Env) != 2+map[bool]int{false: 0, true: 1}[a.Present] || !cmd.SysProcAttr.Setsid {
			t.Fatal(cmd.Args, cmd.Env)
		}
		if i >= 2 && a.Binary != arms[2].Binary {
			t.Fatal("mode swapped executable")
		}
		if i >= 3 && cmd.Env[2] != "NOMVIUM_UDP_PROBE="+a.Value {
			t.Fatal(cmd.Env)
		}
		if a.Present != (i >= 3) || a.Invalid != (i >= 5) {
			t.Fatal(a)
		}
	}
	if arms[5].Value != "" || arms[2].Present {
		t.Fatal("unset/empty collapsed")
	}
}

func startupTestObservation() startupObservation {
	return startupObservation{Identity: "123 99 123 59 59 59 59 59 59 59 0 0 xx S", Command: "/fixture/unbound -d -c /root/daemon/unbound.conf", Fstat: "USER CMD PID FD DEV INUM MODE R/W SZ|DV\n_unbound unbound 123 3* internet stream tcp 0x123 127.0.0.1:15359\n_unbound unbound 123 4* internet dgram udp 127.0.0.1:15359\n_unbound unbound 123 5* internet6 stream tcp 0x124 [::1]:15359\n_unbound unbound 123 6* internet6 dgram udp [::1]:15359"}
}
func TestStartupObservationsRejectOwnershipAndListeners(t *testing.T) {
	good := startupTestObservation()
	a := startupArm{Binary: "/fixture/unbound"}
	if e := checkStartupObservation(good, 123, 99, 59, 59, a, "/root"); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*startupObservation){
		func(o *startupObservation) { o.Identity = strings.Replace(o.Identity, "123 99", "123 98", 1) },
		func(o *startupObservation) { o.Identity = strings.Replace(o.Identity, "59 59 59", "0 59 59", 1) },
		func(o *startupObservation) { o.Identity = strings.Replace(o.Identity, "0 0 xx", "100000 0 xx", 1) },
		func(o *startupObservation) { o.Identity = strings.Replace(o.Identity, "0 0 xx", "0 1 xx", 1) },
		func(o *startupObservation) { o.Identity = strings.Replace(o.Identity, "xx S", "xx Z", 1) },
		func(o *startupObservation) { o.Pledge = "stdio" },
		func(o *startupObservation) { o.Command += " --extra" },
		func(o *startupObservation) { o.Fstat = strings.ReplaceAll(o.Fstat, "15359", "53") },
		func(o *startupObservation) { o.Fstat = strings.Replace(o.Fstat, "unbound 123 3", "unbound 124 3", 1) },
		func(o *startupObservation) { o.Fstat = strings.Replace(o.Fstat, "3* internet", "3 * internet", 1) },
		func(o *startupObservation) { o.Fstat = strings.Replace(o.Fstat, "4* internet", "3* internet", 1) },
		func(o *startupObservation) { o.Fstat = strings.Replace(o.Fstat, "internet6", "internet", 1) },
		func(o *startupObservation) { o.Fstat = strings.Replace(o.Fstat, "stream tcp", "dgram tcp", 1) },

		func(o *startupObservation) {
			o.Fstat += "\n_unbound unbound 123 9* internet dgram udp 127.0.0.1:15359"
		},
	} {
		o := good
		mutate(&o)
		if checkStartupObservation(o, 123, 99, 59, 59, a, "/root") == nil {
			t.Fatal("mutated observation passed", o)
		}
	}
}

func hostState(pid int) (string, error) {
	data, e := exec.Command("/bin/ps", "-p", fmt.Sprint(pid), "-o", "state=").Output()
	return strings.TrimSpace(string(data)), e
}
func startupSupervised(t *testing.T, body string, invalid bool, budget time.Duration, failGuard bool) startupResult {
	t.Helper()
	log := filepath.Join(t.TempDir(), "stderr")
	f, e := os.OpenFile(log, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	cmd := exec.Command("/bin/sh", "-c", body)
	cmd.Stderr = f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	guard := func() error {
		if failGuard {
			return errors.New("fixture guard")
		}
		_, e := readStartupLog(log)
		return e
	}
	ready := func(pid int) (bool, startupObservation, error) {
		data, e := readStartupLog(log)
		return bytes.Contains(data, []byte("started\n")), startupObservation{}, e
	}
	return startupChild(cmd, log, invalid, budget, guard, hostState, ready)
}
func TestStartupOwnedSignalExitAndRetainedFailure(t *testing.T) {
	good := startupSupervised(t, `trap 'printf "stopped\n" >&2; exit 0' TERM
printf 'started\n' >&2
while :; do :; done`, false, 2*time.Second, false)
	if good.Error != "" || good.Exit != 0 || !good.Started || !good.Reaped || !good.GroupAbsent || string(good.Stderr) != "started\nstopped\n" {
		t.Fatal(good)
	}
	early := startupSupervised(t, `printf 'rejected\n' >&2; exit 1`, true, time.Second, false)
	if early.Error != "" || early.Exit != 1 || early.Started || !early.GroupAbsent || string(early.Stderr) != "rejected\n" {
		t.Fatal(early)
	}
	for _, fixture := range []struct {
		body           string
		invalid, guard bool
	}{
		{`printf 'partial\n' >&2; while :; do :; done`, false, false},
		{`printf 'partial\n' >&2; while :; do :; done`, true, false},
		{`while :; do :; done`, false, true},
		{`printf 'early\n' >&2; exit 0`, false, false},
	} {
		out := startupSupervised(t, fixture.body, fixture.invalid, 100*time.Millisecond, fixture.guard)
		if out.Error == "" || !out.Reaped || !out.GroupAbsent {
			t.Fatal("failure/cleanup lost", out)
		}
	}
}
func TestStartupCaptureBoundsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "stderr")
	if e := os.WriteFile(path, []byte("partial\n"), 0600); e != nil {
		t.Fatal(e)
	}
	data, e := readStartupLog(path)
	if e != nil || string(data) != "partial\n" {
		t.Fatal(data, e)
	}
	if e := os.WriteFile(path, make([]byte, 2<<20), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readStartupLog(path); e == nil {
		t.Fatal("exclusive bound admitted")
	}
	link := filepath.Join(root, "link")
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readStartupLog(link); e == nil {
		t.Fatal("symlink capture admitted")
	}
}

func TestStartupSessionCleanupKillsUnexpectedDescendantBeforeReap(t *testing.T) {
	out := startupSupervised(t, `trap 'exit 0' TERM
sleep 30 &
printf 'helper %s\nstarted\n' "$!" >&2
wait`, false, 2*time.Second, false)
	if out.Error != "" || !out.Started || !out.Reaped || !out.GroupAbsent || out.Exit != 0 {
		t.Fatal("unexpected descendant cleanup not established", out)
	}
	f := strings.Fields(string(out.Stderr))
	if len(f) != 3 || f[0] != "helper" || f[2] != "started" {
		t.Fatal("missing helper receipt", f)
	}
	pid, e := strconv.Atoi(f[1])
	if e != nil || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		t.Fatal("helper remains", pid, e)
	}
}
func FuzzStartupObservation(f *testing.F) {
	o := startupTestObservation()
	f.Add(o.Identity, o.Command, o.Pledge, o.Fstat)
	f.Fuzz(func(t *testing.T, identity, command, pledge, fstat string) {
		if len(identity)+len(command)+len(pledge)+len(fstat) > 65536 {
			t.Skip()
		}
		o := startupObservation{identity, command, pledge, fstat}
		before := o
		a := checkStartupObservation(o, 123, 99, 59, 59, startupArm{Binary: "/fixture/unbound"}, "/root")
		b := checkStartupObservation(o, 123, 99, 59, 59, startupArm{Binary: "/fixture/unbound"}, "/root")
		if fmt.Sprint(a) != fmt.Sprint(b) || o != before {
			t.Fatal("nondeterminism or mutation")
		}
	})
}

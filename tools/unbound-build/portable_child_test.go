// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var portableChildSequence atomic.Uint64

type portableChildEvent struct {
	WaitOwner          string
	Event, ID, Test    string
	PID, Parent, Group int
	Reaped, Absent     bool
	LifetimeSeconds    int
}

func writePortableChildEvent(f *os.File, event portableChildEvent) error {
	return errors.Join(json.NewEncoder(f).Encode(event), f.Sync())
}

// Registration precedes Start, including tests whose actual start/wait owner is
// startupChild. The lease is not a wait owner. It bounds parent failure without
// a second waiter or a later positive signal to a possibly reused PID.
func portableStartupCommand(t *testing.T, mode string, ownerWait bool, ownerName ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lease, held, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ledgerPath, err := portableLedgerPath()
	if err != nil {
		_ = lease.Close()
		_ = held.Close()
		t.Fatal(err)
	}
	ledger, err := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		_ = lease.Close()
		_ = held.Close()
		t.Fatal(err)
	}
	waitOwner := map[bool]string{true: "startupChild", false: "fixture"}[ownerWait]
	if len(ownerName) > 1 {
		t.Fatal("ambiguous fixture wait owner")
	}
	if len(ownerName) == 1 {
		if !ownerWait || ownerName[0] != "supervise" {
			t.Fatal("invalid fixture wait owner")
		}
		waitOwner = ownerName[0]
	}
	id := fmt.Sprintf("%d-%d", os.Getpid(), portableChildSequence.Add(1))
	event := portableChildEvent{Event: "registered", ID: id, Test: t.Name(), Parent: os.Getpid(), LifetimeSeconds: 5, WaitOwner: waitOwner}
	if err := writePortableChildEvent(ledger, event); err != nil {
		_ = ledger.Close()
		_ = lease.Close()
		_ = held.Close()
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPortableStartupFixture$", "--", mode, id, t.Name())
	// Keep race reporting enabled without its default one-second exit sleep
	// consuming the fixed fixture startup/termination budget.
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C", "GORACE=atexit_sleep_ms=0"}
	cmd.ExtraFiles = []*os.File{lease, ledger}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	t.Cleanup(func() {
		_ = held.Close() // EOF is independently bounded inside the fixed child.
		_ = lease.Close()
		defer ledger.Close()
		if cmd.Process == nil {
			event.Event = "not-started"
			if err := writePortableChildEvent(ledger, event); err != nil {
				t.Error(err)
			}
			return
		}
		event.PID, event.Group = cmd.Process.Pid, cmd.Process.Pid
		if !ownerWait && cmd.ProcessState == nil {
			// This fixture is the sole waiter. The direct child is still unreaped,
			// reserving the PID/group; no ps permission is needed to clean it up.
			_ = syscall.Kill(-event.PID, syscall.SIGKILL)
			wait := make(chan error, 1)
			go func() { wait <- cmd.Wait() }()
			select {
			case <-wait:
			case <-time.After(2 * time.Second):
				t.Error("portable fixture sole wait deadline")
				// No second Wait and no positive signal after a wait was started.
				event.Event = "terminal-unproven"
				_ = writePortableChildEvent(ledger, event)
				return
			}
		}
		if !ownerWait {
			event.Reaped = cmd.ProcessState != nil
		}
		until := time.Now().Add(2 * time.Second)
		for {
			event.Absent = errors.Is(syscall.Kill(event.PID, 0), syscall.ESRCH) && errors.Is(syscall.Kill(-event.Group, 0), syscall.ESRCH)
			if event.Absent || !time.Now().Before(until) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		event.Event = "terminal"
		if err := writePortableChildEvent(ledger, event); err != nil {
			t.Error(err)
		}
		if (!ownerWait && !event.Reaped) || !event.Absent {
			t.Errorf("portable child cleanup unproven: %+v", event)
		}
	})
	return cmd
}

// Fixed, non-busy helpers self-expire after five seconds and exit on parent EOF.
// This bound is independent of the code under test, its observers and t.Cleanup.
// No network, native daemon, credentials or external supplied command is used.
func TestPortableStartupFixture(t *testing.T) {
	var mode, id, name string
	for i, arg := range os.Args {
		if arg == "--" && i+3 < len(os.Args) {
			mode, id, name = os.Args[i+1], os.Args[i+2], os.Args[i+3]
			break
		}
	}
	if mode == "" {
		return
	}
	lease, ledger := os.NewFile(3, "parent-lease"), os.NewFile(4, "child-ledger")
	go func() { time.Sleep(5 * time.Second); os.Exit(90) }()
	go func() { _, _ = io.Copy(io.Discard, lease); os.Exit(89) }()
	if err := writePortableChildEvent(ledger, portableChildEvent{Event: "started", ID: id, Test: name, PID: os.Getpid(), Parent: os.Getppid(), Group: syscall.Getpgrp(), LifetimeSeconds: 5}); err != nil {
		os.Exit(91)
	}
	var signals chan os.Signal
	if mode == "grace" || mode == "service" || mode == "descendant" {
		signals = make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
	}
	switch mode {
	case "grace", "started":
		fmt.Fprintln(os.Stderr, "started")
	case "service":
		fmt.Fprintln(os.Stderr, "start of service (unbound 1.26.1)")
	case "partial":
		fmt.Fprintln(os.Stderr, "partial")
	case "partial-output":
		fmt.Fprintln(os.Stdout, "partial")
	case "rejected":
		fmt.Fprintln(os.Stderr, "rejected")
		os.Exit(1)
	case "early":
		fmt.Fprintln(os.Stderr, "early")
		os.Exit(0)
	case "decoded":
		fmt.Fprintln(os.Stdout, "decoded")
		os.Exit(0)
	case "failed":
		fmt.Fprintln(os.Stdout, "partial")
		fmt.Fprintln(os.Stderr, "error")
		os.Exit(7)
	case "stdout-cap":
		_, _ = os.Stdout.Write(make([]byte, 16777216))
		os.Exit(0)
	case "stderr-cap":
		_, _ = os.Stderr.Write(make([]byte, 65536))
		os.Exit(0)
	case "descendant", "helper-descendant":
		if err := writePortableChildEvent(ledger, portableChildEvent{Event: "descendant-intent", ID: id, Test: name, Group: syscall.Getpgrp(), LifetimeSeconds: 4, WaitOwner: "init-after-group-cleanup"}); err != nil {
			os.Exit(91)
		}
		cmd := exec.Command("/bin/sleep", "4") // Same group and independently finite.
		if err := cmd.Start(); err != nil {
			os.Exit(92)
		}
		if err := writePortableChildEvent(ledger, portableChildEvent{Event: "descendant", ID: id, Test: name, PID: cmd.Process.Pid, Parent: os.Getpid(), Group: syscall.Getpgrp(), LifetimeSeconds: 4, WaitOwner: "init-after-group-cleanup"}); err != nil {
			os.Exit(91)
		}
		if mode == "helper-descendant" {
			fmt.Fprintf(os.Stdout, "helper %d\n", cmd.Process.Pid)
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "helper %d\nstarted\n", cmd.Process.Pid)
	case "build-good", "build-failed", "build-deadline", "build-diagnostic", "build-serving":
		text, status := "failed\n", "1\n"
		if mode == "build-good" {
			text, status = "retained\n", "0\n"
		}
		if mode == "build-serving" {
			text, status = "retained serving failure\n", "0\n"
		}
		if mode == "build-diagnostic" {
			text, status = "diagnostic\n", "0\n"
		}
		fmt.Fprint(os.Stdout, text)
		if mode != "build-deadline" {
			if os.WriteFile(os.Args[len(os.Args)-1], []byte(status), 0600) != nil {
				os.Exit(94)
			}
		}
		if mode == "build-good" {
			cmd := exec.Command("/bin/sleep", "4")
			if writePortableChildEvent(ledger, portableChildEvent{Event: "descendant-intent", ID: id, Test: name, Group: syscall.Getpgrp(), LifetimeSeconds: 4, WaitOwner: "init-after-group-cleanup"}) != nil {
				os.Exit(91)
			}
			if cmd.Start() != nil {
				os.Exit(92)
			}
			if writePortableChildEvent(ledger, portableChildEvent{Event: "descendant", ID: id, Test: name, PID: cmd.Process.Pid, Parent: os.Getpid(), Group: syscall.Getpgrp(), LifetimeSeconds: 4, WaitOwner: "init-after-group-cleanup"}) != nil {
				os.Exit(91)
			}
		}
	case "quiet":
	case "guardian-stopped":
		registry, err := fixtureRegistryForParent()
		if err != nil {
			os.Exit(95)
		}
		if err := startPortableFixtureGuardian(registry); err != nil {
			os.Exit(96)
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGSTOP); err != nil {
			os.Exit(97)
		}
		os.Exit(98)
	default:
		os.Exit(93)
	}
	<-signals // A nil channel blocks without consuming CPU; TTL/EOF remain active.
	if mode == "grace" {
		fmt.Fprintln(os.Stderr, "stopped")
	}
	if mode == "service" {
		fmt.Fprintln(os.Stderr, "normal shutdown")
	}
	os.Exit(0)
}

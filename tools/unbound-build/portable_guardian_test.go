// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type portableFixtureRegistry struct {
	Parent          int
	LifetimeSeconds int
	Ledger, ID      string
}

var portableRegistryOnce sync.Once
var portableRegistry portableFixtureRegistry
var portableRegistryError error

func portableRegistryPath(parent int, exe string) (string, error) {
	// Fixtures may execute a private byte-identical copy. Bind the registry to
	// bounded executable content rather than an alias or pathname identity.
	f, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<20 {
		return "", errors.Join(err, errors.New("portable fixture executable bound"))
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, (64<<20)+1))
	if err != nil || n != st.Size() {
		return "", errors.Join(err, errors.New("portable fixture executable read"))
	}
	return filepath.Join("/tmp", fmt.Sprintf("nomvium-fixtures-%d-%d-%x.json", os.Getuid(), parent, digest.Sum(nil))), nil
}

func portableLedgerPath() (string, error) {
	if path := os.Getenv("NOMVIUM_TEST_CHILD_LEDGER"); path != "" {
		return filepath.Abs(path)
	}
	root, err := filepath.Abs("../../.tools/portable-children")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(root, fmt.Sprintf("%d-%d.jsonl", os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	// The parent test process only. Exact two-variable fixture environments are
	// preserved; their registry is found using their actual parent's immutable ID.
	if err := os.Setenv("NOMVIUM_TEST_CHILD_LEDGER", path); err != nil {
		return "", err
	}
	return path, nil
}

func registerPortableFixtureSuite(t *testing.T) {
	t.Helper()
	portableRegistryOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			portableRegistryError = err
			return
		}
		ledger, err := portableLedgerPath()
		if err != nil {
			portableRegistryError = err
			return
		}
		portableRegistry = portableFixtureRegistry{Parent: os.Getpid(), Ledger: ledger, ID: fmt.Sprintf("sessions-%d", os.Getpid())}
		registryPath, err := portableRegistryPath(os.Getpid(), exe)
		if err != nil {
			portableRegistryError = err
			return
		}
		f, err := os.OpenFile(registryPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			portableRegistryError = err
			return
		}
		portableRegistryError = errors.Join(json.NewEncoder(f).Encode(portableRegistry), f.Close())
		if portableRegistryError != nil {
			return
		}
		f, err = os.OpenFile(ledger, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			portableRegistryError = err
			return
		}
		portableRegistryError = errors.Join(writePortableChildEvent(f, portableChildEvent{Event: "session-suite-registered", ID: portableRegistry.ID, Parent: os.Getpid(), LifetimeSeconds: 10, WaitOwner: "fixture-owner"}), f.Close())
	})
	if portableRegistryError != nil {
		t.Fatal(portableRegistryError)
	}
}

func fixtureRegistryForParent() (portableFixtureRegistry, error) {
	var registry portableFixtureRegistry
	exe, err := os.Executable()
	if err != nil {
		return registry, err
	}
	path, err := portableRegistryPath(os.Getppid(), exe)
	if err != nil {
		return registry, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return registry, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || st.Size() > 4096 {
		return registry, errors.New("untrusted portable fixture registry")
	}
	f, err := os.Open(path)
	if err != nil {
		return registry, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return registry, errors.New("portable fixture registry changed")
	}
	if err := json.NewDecoder(io.LimitReader(f, 4096)).Decode(&registry); err != nil {
		return registry, err
	}
	if registry.Parent != os.Getppid() || !filepath.IsAbs(registry.Ledger) || registry.ID == "" {
		return registry, errors.New("portable fixture parent mismatch")
	}
	return registry, nil
}

func startPortableFixtureGuardian(registry portableFixtureRegistry) error {
	if registry.LifetimeSeconds == 0 {
		registry.LifetimeSeconds = 10
	}
	if registry.LifetimeSeconds != 10 && registry.LifetimeSeconds != 40 {
		return errors.New("invalid fixed guardian profile")
	}
	if syscall.Getpgrp() != os.Getpid() {
		return errors.New("portable fixture must own its session")
	}
	ledger, err := os.OpenFile(registry.Ledger, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer ledger.Close()
	if err := writePortableChildEvent(ledger, portableChildEvent{Event: "session-started", ID: registry.ID, PID: os.Getpid(), Parent: os.Getppid(), Group: syscall.Getpgrp(), LifetimeSeconds: registry.LifetimeSeconds, WaitOwner: "fixture-owner"}); err != nil {
		return err
	}
	read, held, err := os.Pipe()
	if err != nil {
		return err
	}
	ackRead, ackWrite, err := os.Pipe()
	if err != nil {
		_ = read.Close()
		_ = held.Close()
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		_ = read.Close()
		_ = held.Close()
		_ = ackRead.Close()
		_ = ackWrite.Close()
		return err
	}
	cmd := exec.Command(exe, "--portable-group-guardian", strconv.Itoa(os.Getpid()), registry.ID, strconv.Itoa(registry.LifetimeSeconds))
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{read, ledger, ackWrite}
	// Inherit the fixture's reserved group. The guardian never adopts a PID/group
	// and uses Kill(0), its own kernel-held group, only at the fixed deadline.
	if err := cmd.Start(); err != nil {
		_ = read.Close()
		_ = held.Close()
		_ = ackRead.Close()
		_ = ackWrite.Close()
		return err
	}
	_ = read.Close()
	_ = ackWrite.Close()
	ack := make(chan error, 1)
	go func() {
		var b [1]byte
		_, e := io.ReadFull(ackRead, b[:])
		if e == nil && b[0] != 1 {
			e = errors.New("invalid guardian ready acknowledgment")
		}
		ack <- e
	}()
	select {
	case err := <-ack:
		_ = ackRead.Close()
		if err != nil {
			_ = held.Close()
			return err
		}
	case <-time.After(2 * time.Second):
		_ = ackRead.Close()
		_ = held.Close()
		return errors.New("guardian ready deadline before fixture stop")
	}
	// Keep the lease alive even across syscall.Exec of the portable C fixture.
	// The fixture owns this FD until exit; close-on-exec is explicitly removed.
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, held.Fd(), syscall.F_SETFD, 0)
	if errno != 0 {
		return errno
	}
	portableGuardianLease = held
	return nil
}

var portableGuardianLease *os.File

func runPortableGroupGuardian() {
	if len(os.Args) != 5 {
		os.Exit(101)
	}
	lifetime, err := strconv.Atoi(os.Args[4])
	if err != nil || lifetime != 10 && lifetime != 40 {
		os.Exit(101)
	}
	group, err := strconv.Atoi(os.Args[2])
	if err != nil || group <= 1 || syscall.Getpgrp() != group || os.Getpid() == group {
		os.Exit(102)
	}
	// Arm the independent hard deadline before ledger I/O or acknowledgment.
	timer := time.AfterFunc(time.Duration(lifetime)*time.Second, func() { _ = syscall.Kill(0, syscall.SIGKILL); os.Exit(104) })
	defer timer.Stop()
	eof := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.NewFile(3, "fixture-lease")); close(eof) }()
	ledger := os.NewFile(4, "child-ledger")
	if err := writePortableChildEvent(ledger, portableChildEvent{Event: "guardian-started", ID: os.Args[3], PID: os.Getpid(), Parent: os.Getppid(), Group: group, LifetimeSeconds: lifetime, WaitOwner: "init-after-group-cleanup"}); err != nil {
		_ = syscall.Kill(0, syscall.SIGKILL)
		os.Exit(103)
	}
	if ledger.Sync() != nil {
		_ = syscall.Kill(0, syscall.SIGKILL)
		os.Exit(103)
	}
	_ = ledger.Close()
	ack := os.NewFile(5, "guardian-ready")
	if _, err := ack.Write([]byte{1}); err != nil {
		_ = syscall.Kill(0, syscall.SIGKILL)
		os.Exit(103)
	}
	_ = ack.Close()
	<-eof
	// Atomically select our own current process group. No stale numeric target,
	// parent PID lookup, second waiter or permission retry is involved.
	_ = syscall.Kill(0, syscall.SIGKILL)
	os.Exit(104)
}

func auditPortableFixtureSuite() bool {
	if portableRegistry.ID == "" {
		return true
	}
	f, err := os.Open(portableRegistry.Ledger)
	if err != nil {
		return false
	}
	decoder := json.NewDecoder(io.LimitReader(f, 4<<20))
	targets := map[[2]int]bool{}
	for {
		var e portableChildEvent
		err := decoder.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = f.Close()
			return false
		}
		if e.ID == portableRegistry.ID && e.PID > 1 {
			targets[[2]int{e.PID, e.Group}] = true
		}
	}
	_ = f.Close()
	until := time.Now().Add(12 * time.Second)
	ok := false
	for {
		ok = true
		for target := range targets {
			if !errors.Is(syscall.Kill(target[0], 0), syscall.ESRCH) || !errors.Is(syscall.Kill(-target[1], 0), syscall.ESRCH) {
				ok = false
			}
		}
		if ok || !time.Now().Before(until) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	f, err = os.OpenFile(portableRegistry.Ledger, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	err = errors.Join(writePortableChildEvent(f, portableChildEvent{Event: "session-suite-terminal", ID: portableRegistry.ID, Parent: os.Getpid(), Absent: ok}), f.Close())
	return ok && err == nil
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--portable-group-guardian" {
		runPortableGroupGuardian()
		return
	}
	fixture := false
	for _, arg := range os.Args {
		for _, name := range []string{"TestStoppedChildFixture", "TestBootstrapHostFixture", "TestBootstrapQualificationChild", "TestSupervisorCompletionFixture", "TestCOwnerCompletionFixture"} {
			if arg == "-test.run=^"+name+"$" {
				fixture = true
			}
		}
	}
	if fixture {
		registry, err := fixtureRegistryForParent()
		if err == nil {
			for i, arg := range os.Args {
				if arg == "--qualification-fixture" && i+1 < len(os.Args) && os.Args[i+1] == "pending" {
					registry.LifetimeSeconds = 40
				}
			}
			err = startPortableFixtureGuardian(registry)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			if syscall.Getpgrp() == os.Getpid() {
				_ = syscall.Kill(0, syscall.SIGKILL)
			}
			os.Exit(105)
		}
	}
	code := m.Run()
	if !fixture && !auditPortableFixtureSuite() {
		fmt.Fprintln(os.Stderr, "portable fixture session audit failed")
		code = 1
	}
	os.Exit(code)
}

func portableCGuardianArgs(t *testing.T) []string {
	t.Helper()
	registerPortableFixtureSuite(t)
	return []string{"-DNV_TEST_CHILD_LEDGER=" + strconv.Quote(portableRegistry.Ledger), "-DNV_TEST_CHILD_SUITE=" + strconv.Quote(portableRegistry.ID)}
}

func TestPortableGuardianBoundsStoppedFixtureWithoutOwnerCleanup(t *testing.T) {
	registerPortableFixtureSuite(t)
	cmd := portableStartupCommand(t, "guardian-stopped", false)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Deliberately omit ordinary owner cleanup while the fixture is SIGSTOPped.
	// Its own five-second timer/EOF reader cannot execute. Only the independently
	// acknowledged guardian can make this process terminal by the fixed deadline.
	until := time.Now().Add(13 * time.Second)
	sawStop := false
	for {
		state, err := hostState(cmd.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(state, "T") {
			sawStop = true
		}
		if strings.HasPrefix(state, "Z") {
			break
		}
		if !time.Now().Before(until) {
			t.Fatal("guardian did not bound stopped fixture")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("guardian expiration unexpectedly exited zero")
	}
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !sawStop || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("missing actual guardian terminal proof", sawStop, status)
	}
}

func TestPortableRegistryRecognizesPrivateExecutableCopies(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	original, err := portableRegistryPath(os.Getpid(), exe)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "private-image")
	source, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.OpenFile(copied, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, copyError := io.Copy(target, io.LimitReader(source, 64<<20))
	if err := errors.Join(copyError, target.Close()); err != nil {
		t.Fatal(err)
	}
	private, err := portableRegistryPath(os.Getpid(), copied)
	if err != nil || original != private {
		t.Fatal("private copy lost ownership registry", err)
	}
	altered := filepath.Join(t.TempDir(), "altered-image")
	if err := os.WriteFile(altered, []byte("different owned fixture bytes"), 0700); err != nil {
		t.Fatal(err)
	}
	different, err := portableRegistryPath(os.Getpid(), altered)
	if err != nil || different == original {
		t.Fatal("changed image borrowed registry", err)
	}
	if err := os.Truncate(altered, (64<<20)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := portableRegistryPath(os.Getpid(), altered); err == nil {
		t.Fatal("executable read bound missing")
	}
}

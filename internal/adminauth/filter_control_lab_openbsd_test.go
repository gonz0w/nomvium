// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && nomvium_recovery_lab

package adminauth

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Only in the disposable VM. The chrooted writer cannot execute helpers.
// Its parent runs the fixed nine operations against the isolated loopback
// fixture, never a command or argument supplied by the writer.
func TestNativeFirstLoad(t *testing.T)    { driveLabControl(t, "^TestLabLoadingWriter$") }
func TestNativeCleanRestart(t *testing.T) { driveLabControl(t, "^TestLabCleanReader$") }

func checkLabArtifacts(t *testing.T) {
	t.Helper()
	for _, pair := range [][2]string{
		{"/root/filter.catalog", cleanRoot + "/var/db/nomvium-filter/filter.catalog"},
		{"/var/unbound/nomvium/filter-a.rpz", cleanRoot + "/var/unbound/nomvium/filter-a.rpz"},
	} {
		live, e := os.ReadFile(pair[0])
		held, e2 := os.ReadFile(pair[1])
		if e != nil || e2 != nil || len(live) == 0 || !bytes.Equal(live, held) {
			t.Fatal("fixture and protected artifact differ", pair[0])
		}
	}
}

func driveLabControl(t *testing.T, test string) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range pair {
		syscall.CloseOnExec(fd)
	}
	local := os.NewFile(uintptr(pair[0]), "parent")
	remote := os.NewFile(uintptr(pair[1]), "writer")
	defer local.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run", test, "-test.timeout", "40s")
	child.ExtraFiles = []*os.File{remote}
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	err = child.Start()
	if e := remote.Close(); err != nil {
		t.Fatal(err)
	} else if e != nil {
		cancel()
		_ = child.Wait()
		t.Fatal(e)
	}
	defer func() {
		if t.Failed() {
			cancel()
		}
		if err := child.Wait(); err != nil {
			t.Error("lab owner", err)
		}
	}()
	for i, c := range initialStockCommands() {
		var request [1]byte
		if _, err := io.ReadFull(local, request[:]); err != nil || request[0] != byte(i) {
			t.Fatal("control request", i, err)
		}
		checkLabArtifacts(t)
		args, err := c.arguments(true)
		if err != nil {
			t.Fatal(err)
		}
		args[1] = "/root/guard.conf"
		reply, err := exec.CommandContext(ctx, filterControlPath, args...).Output()
		if err != nil || !stockControlReply(c, reply, 1) {
			t.Fatal("control reply", c.name, err)
		}
		if c.name == "serial" {
			if !bytes.Contains(reply, []byte("nomvium-rpz-b.\tno serial\n")) {
				t.Fatal("unexpected standby")
			}
			println("NV_SLOTS_OK")
		}
		checkLabArtifacts(t)
		if err := binary.Write(local, binary.BigEndian, uint16(len(reply))); err != nil {
			t.Fatal(err)
		}
		if _, err := local.Write(reply); err != nil {
			t.Fatal(err)
		}
	}
	var extra [1]byte
	if n, e := local.Read(extra[:]); n != 0 || e != io.EOF {
		t.Fatal("unexpected extra command")
	}
}

func labSequence(t *testing.T, opened *resolverStartupStore, c filtering.Candidate) [32]byte {
	t.Helper()
	channel := os.NewFile(3, "fixed-control")
	transcript, e := stockTranscript(c)
	if e != nil || c.Generation != 1 || c.Slot != "a" {
		t.Fatal("startup candidate")
	}
	for i, command := range startupStockCommands(c.Slot) {
		if !opened.guarded() {
			t.Fatal("lost guard", i)
		}
		if _, e := channel.Write([]byte{byte(i)}); e != nil {
			t.Fatal(e)
		}
		var n uint16
		if binary.Read(channel, binary.BigEndian, &n) != nil || n == 0 || n > 512 {
			t.Fatal("control length")
		}
		reply := make([]byte, n)
		if _, e := io.ReadFull(channel, reply); e != nil || !stockControlReply(command, reply, c.Generation) || !opened.guarded() {
			t.Fatal("unconfirmed", i)
		}
		recordStockReply(transcript, command, reply)
	}
	if channel.Close() != nil {
		t.Fatal("control retirement")
	}
	return [32]byte(transcript.Sum(nil))
}

func TestLabLoadingWriter(t *testing.T) {
	opened := prepareLabSeed(t, cleanRoot)
	s := opened.store
	proof := labSequence(t, opened, s.state.Initial.Candidate)
	if !opened.guarded() || opened.seed.close() != nil {
		t.Fatal("seed retirement")
	}
	opened.seed = nil
	if err := s.put(initialFilterAcknowledgement(*s.state, proof)); err != nil {
		t.Fatal("commit Clean", err)
	}
	if !s.writerCurrent() || !opened.reject() {
		t.Fatal("first load retirement")
	}
}
func TestLabCleanReader(t *testing.T) {
	enterLabRoot(t, cleanRoot)
	opened := new(resolverOwner).openStartupStore()
	if opened.err != nil || opened.store.state.Phase != "Clean" || opened.prepareStartup(nil) != nil {
		t.Fatal("reopen Clean", opened.err)
	}
	s := opened.store
	if s.state.AckGeneration != 1 || s.state.LastAttempt != 0 || s.state.LastSuccess != 0 || s.writerCurrent() {
		t.Fatal("invalid prior generation")
	}
	labSequence(t, opened, opened.current.candidate)
	if !s.ledgerCurrent() || !opened.reject() {
		t.Fatal("restart retirement")
	}
}

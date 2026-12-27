// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"bytes"
	"encoding/hex"
	"github.com/gonz0w/nomvium/internal/installbinding"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConsoleFrames(t *testing.T) {
	valid := strings.Repeat("ab", 32) + "\n"
	for _, reply := range []string{valid, valid[:64], valid + "a", strings.ToUpper(valid), "short\n", ""} {
		t.Run("frame", func(t *testing.T) {
			fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer syscall.Close(fds[1])
			if e := syscall.SetNonblock(fds[0], true); e != nil {
				t.Fatal(e)
			}
			c := setupConsole{fd: fds[0], until: time.Now().Add(150 * time.Millisecond)}
			if reply != "" {
				if _, e := syscall.Write(fds[1], []byte(reply)); e != nil {
					t.Fatal(e)
				}
			}
			if (c.exchange("NV_PIN_READY", 32) != nil) != (reply == valid) {
				t.Fatal("unexpected frame admission")
			}
			if c.close() != nil || c.exchange("NV_PIN_READY", 32) != nil {
				t.Fatal("retired channel")
			}
		})
	}
}

func TestConsoleMustMatchLaunch(t *testing.T) {
	fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(fds[1])
	if e := syscall.SetNonblock(fds[0], true); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	c := setupConsole{fd: fds[0], until: until}
	key := bytes.Repeat([]byte{1}, 32)
	other := bytes.Repeat([]byte{2}, 32)
	if _, e := syscall.Write(fds[1], []byte(hex.EncodeToString(other)+"\n")); e != nil {
		t.Fatal(e)
	}
	a := installbinding.Assignment{Instance: installbinding.Digest{1}, Kernel: installbinding.Digest{2}, Setup: installbinding.Digest{3}, Launcher: installbinding.Digest{4}, Catalog: installbinding.Digest{5}, RPZ: installbinding.Digest{6}, Device: 42, Inode: 2}
	if confirmOn(&c, key, a, until) || c.fd != -1 {
		t.Fatal("unbound pin")
	}
	var received [256]byte
	n, e := syscall.Read(fds[1], received[:])
	if e != nil || string(received[:n]) != "NV_PIN_READY\n" {
		t.Fatal("sent a challenge to another controller")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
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

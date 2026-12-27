// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

// The stock setup hook discards stdout and stderr. Use a separate open
// description so nonblocking mode never affects the installer's console.
type setupConsole struct {
	fd    int
	until time.Time
}

func openSetupConsole(until time.Time) (*setupConsole, error) {
	fd, e := syscall.Open("/dev/tty00", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFCHR {
		_ = syscall.Close(fd)
		return nil, errors.New("no serial terminal")
	}
	return &setupConsole{fd: fd, until: until}, nil
}

func (c *setupConsole) close() error {
	fd := c.fd
	c.fd = -1
	return syscall.Close(fd)
}

func (c *setupConsole) exchange(request string, size int) []byte {
	if c.fd < 0 || (size != ed25519.PublicKeySize && size != ed25519.SignatureSize) {
		return nil
	}
	out := []byte(request + "\n")
	line := make([]byte, 2*size+2)
	for time.Now().Before(c.until) {
		if len(out) > 0 {
			n, e := syscall.Write(c.fd, out)
			if e == nil && n > 0 {
				out = out[n:]
				continue
			}
			if e != syscall.EINTR && e != syscall.EAGAIN {
				return nil
			}
		} else {
			// The controller owns a canonical terminal. A short line, EOF,
			// extra byte or malformed field ends the attempt.
			n, e := syscall.Read(c.fd, line)
			if e == nil {
				if n != 2*size+1 || line[n-1] != '\n' || !time.Now().Before(c.until) {
					return nil
				}
				raw := make([]byte, size)
				if _, err := hex.Decode(raw, line[:n-1]); err != nil || hex.EncodeToString(raw) != string(line[:n-1]) {
					return nil
				}
				return raw
			}
			if e != syscall.EINTR && e != syscall.EAGAIN {
				return nil
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

func (c *setupConsole) challenge(n installbinding.Digest, until time.Time) []byte {
	if until.Before(c.until) {
		c.until = until
	}
	return c.exchange("NV_CHALLENGE "+hex.EncodeToString(n[:]), ed25519.SignatureSize)
}

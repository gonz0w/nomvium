// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"crypto/ed25519"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// The installer must bind the live supervisor, authenticated package,
// never-started target and independent, single-use site inputs before G.
// No installed provider exists. Neither a received root nor uid 0 issues one.
type installation interface {
	admit(*os.File, *net.UnixConn, time.Time) bool
	current(*net.UnixConn) bool
	placeAndRetire(*os.File, time.Time) error
}

func originalInstallation() *boundInstallation { return nil }

func setup() bool {
	return runSetup(originalInstallation(), time.Now().Add(2*time.Minute))
}

func runSetup(owner *boundInstallation, until time.Time) bool {
	if owner == nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return false
	}
	if owner.endpoint == nil || owner.endpoint.Fd() != 7 {
		return false
	}
	// Launch custody must be established independently before opening the
	// private console. No setup arguments or hook output carry trust material.
	if owner.live == nil || !owner.live() || !time.Now().Before(until) || owner.place == nil ||
		owner.pin != nil || owner.challenge != nil {
		return false
	}
	console, err := openSetupConsole(until)
	if err != nil {
		return false
	}
	owner.pin = console.exchange("NV_PIN_READY", ed25519.PublicKeySize)
	if owner.pin == nil {
		_ = console.close()
		return false
	}
	owner.challenge = func(n [32]byte, deadline time.Time) []byte {
		sig := console.challenge(n, deadline)
		if console.close() != nil {
			return nil
		}
		return sig
	}
	ok := consume(owner.endpoint, owner, until)
	if console.fd >= 0 {
		_ = console.close()
		return false
	}
	return ok
}

// Take the channel exactly once. No helper inherits the original descriptor.
// Every failure after placement, including close or missing ACK, is partial.
func consume(file *os.File, owner installation, until time.Time) (ok bool) {
	if file == nil {
		return false
	}
	raw, err := net.FileConn(file)
	closed := file.Close()
	if raw != nil {
		defer func() {
			if raw.Close() != nil {
				ok = false
			}
		}()
	}
	c, stream := raw.(*net.UnixConn)
	if err != nil || closed != nil || !stream || c.LocalAddr().Network() != "unix" || owner == nil || !time.Now().Before(until) || c.SetDeadline(until) != nil || !owner.admit(file, c, until) || !owner.current(c) || !time.Now().Before(until) {
		return false
	}
	if n, err := c.Write([]byte{'G'}); err != nil || n != 1 {
		return false
	}
	root, valid := receive(c, 'T', 1)
	if !valid {
		return false
	}
	defer func() {
		if root != nil && root.Close() != nil {
			ok = false
		}
	}()
	if !sameRoot(root) || !owner.current(c) || !time.Now().Before(until) || owner.placeAndRetire(root, until) != nil || !sameRoot(root) || !owner.current(c) {
		return false
	}
	err = root.Close()
	root = nil
	if err != nil || !time.Now().Before(until) {
		return false
	}
	if n, err := c.Write([]byte{'C'}); err != nil || n != 1 {
		return false
	}
	if _, valid = receive(c, 'C', 0); !valid {
		return false
	}
	// The supervisor closes its endpoint before waiting for setup's exit.
	return eof(c) && time.Now().Before(until)
}

func sameRoot(f *os.File) bool {
	held, e := f.Stat()
	named, e2 := os.Lstat("/")
	if e != nil || e2 != nil || !held.IsDir() || !os.SameFile(held, named) || held.Mode().Perm()&0022 != 0 {
		return false
	}
	stat, ok := held.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// Decode even rejected messages so extra received descriptors are retired.
func message(c *net.UnixConn) (byte, []int, error) {
	var data [2]byte
	control := make([]byte, syscall.CmsgSpace(4*16))
	n, size, flags, _, err := c.ReadMsgUnix(data[:], control)
	var fds []int
	messages, parse := syscall.ParseSocketControlMessage(control[:size])
	for i := range messages {
		rights, e := syscall.ParseUnixRights(&messages[i])
		if e != nil {
			parse = e
			continue
		}
		fds = append(fds, rights...)
	}
	if parse != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || len(messages) > 1 || n > 1 || n == 0 && size != 0 {
		return 0, fds, io.ErrUnexpectedEOF
	}
	if n == 0 && err == nil {
		err = io.EOF
	}
	return data[0], fds, err
}
func receive(c *net.UnixConn, want byte, count int) (*os.File, bool) {
	b, fds, err := message(c)
	if err != nil || b != want || len(fds) != count {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
		return nil, false
	}
	if count == 0 {
		return nil, true
	}
	// ReadMsgUnix uses MSG_CMSG_CLOEXEC on OpenBSD. Preserve the
	// same boundary explicitly before handing the target to the owner.
	syscall.CloseOnExec(fds[0])
	return os.NewFile(uintptr(fds[0]), "held-root"), true
}
func eof(c *net.UnixConn) bool {
	_, fds, err := message(c)
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
	return err == io.EOF && len(fds) == 0
}

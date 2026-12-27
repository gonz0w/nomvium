// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

// Only the trusted launch owner can supply the original endpoint, a live
// custody check and independently pinned controller. None is recoverable
// by parsing the guest disk or accepting a descriptor from an arbitrary CLI.
type boundInstallation struct {
	endpoint             *os.File
	provider             *launchProvider
	live                 func() bool
	assignment, admitted installbinding.Assignment
	catalog, rpz         []byte
	place                func(*os.File, []byte, []byte, time.Time) error
	claimed, placed      atomic.Bool
	channel              *net.UnixConn
}

func (b *boundInstallation) target(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && uint64(st.Dev) == b.assignment.Device && uint64(st.Ino) == b.assignment.Inode
}
func (b *boundInstallation) intact() bool {
	root, err := os.Lstat("/")
	return err == nil && b.target(root) && b.live != nil && b.live() &&
		len(b.catalog) > 0 && len(b.rpz) > 0 && sha256.Sum256(b.catalog) == b.assignment.Catalog && sha256.Sum256(b.rpz) == b.assignment.RPZ
}
func (b *boundInstallation) admit(source *os.File, c *net.UnixConn, until time.Time) bool {
	return b.authorize(source, c, until, confirmConsole)
}
func (b *boundInstallation) authorize(source *os.File, c *net.UnixConn, until time.Time, confirm func(ed25519.PublicKey, installbinding.Assignment, time.Time) bool) bool {
	if b == nil || !b.claimed.CompareAndSwap(false, true) || source == nil || source != b.endpoint || c == nil || b.place == nil || !time.Now().Before(until) || !b.intact() {
		return false
	}
	if b.provider == nil {
		return false
	}
	a := b.assignment
	controller := b.provider.authenticate(c, a, until)
	if controller == nil || b.assignment != a || !b.intact() {
		return false
	}
	b.admitted = a
	b.channel = c
	if !b.current(c) || !time.Now().Before(until) || !confirm(controller, a, until) || b.assignment != a || !b.current(c) || !time.Now().Before(until) {
		b.channel = nil
		return false
	}
	return true
}
func (b *boundInstallation) current(c *net.UnixConn) bool {
	return c != nil && b.channel == c && b.admitted == b.assignment && b.intact()
}
func (b *boundInstallation) placeAndRetire(root *os.File, until time.Time) error {
	info, err := root.Stat()
	if err != nil || !b.placed.CompareAndSwap(false, true) || !b.target(info) || !b.current(b.channel) || !time.Now().Before(until) {
		return errors.New("binding unavailable")
	}
	return b.place(root, b.catalog, b.rpz, until)
}

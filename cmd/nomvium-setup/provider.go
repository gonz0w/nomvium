// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

// Only the measured experiment has an original parent that can relay a
// launch challenge. Never send the preamble to the stock G/T/C supervisor.
type launchProvider struct {
	anchor ed25519.PublicKey
	spent  atomic.Bool
}

// No descriptors are permitted before T, including on fragmented records.
func readPlain(c *net.UnixConn, dst []byte) bool {
	for len(dst) > 0 {
		n, fds, err := readControl(c, dst)
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
		if err != nil || len(fds) != 0 || n <= 0 {
			return false
		}
		dst = dst[n:]
	}
	return true
}

// Use the same connected stream for the original parent proof and the
// subsequent target grant. A lost response spends the attempt.
func (p *launchProvider) authenticate(c *net.UnixConn, a installbinding.Assignment, until time.Time) ed25519.PublicKey {
	if !p.spent.CompareAndSwap(false, true) || c == nil || len(p.anchor) != ed25519.PublicKeySize || !time.Now().Before(until) || c.SetDeadline(until) != nil {
		return nil
	}
	var tag installbinding.Digest
	if !readPlain(c, tag[:]) || tag == (installbinding.Digest{}) {
		return nil
	}
	nonce, check := installbinding.LaunchChallenge(p.anchor, a, sha256.Sum256(tag[:]))
	if check == nil {
		return nil
	}
	if n, e := c.Write(nonce[:]); e != nil || n != len(nonce) {
		return nil
	}
	var proof [ed25519.SignatureSize]byte
	controller := make(ed25519.PublicKey, ed25519.PublicKeySize)
	if !readPlain(c, proof[:]) || !readPlain(c, controller) || !check(controller, proof[:]) || !time.Now().Before(until) {
		return nil
	}
	return controller
}

func confirmConsole(controller ed25519.PublicKey, a installbinding.Assignment, until time.Time) bool {
	console, e := openSetupConsole(until)
	if e != nil {
		return false
	}
	return confirmOn(console, controller, a, until)
}

func confirmOn(console *setupConsole, controller ed25519.PublicKey, a installbinding.Assignment, until time.Time) bool {
	pin := console.exchange("NV_PIN_READY", ed25519.PublicKeySize)
	if !bytes.Equal(pin, controller) {
		_ = console.close()
		return false
	}
	nonce, verify := installbinding.Start(controller, a)
	if verify == nil {
		_ = console.close()
		return false
	}
	sig := console.challenge(nonce, until)
	return console.close() == nil && verify(sig)
}

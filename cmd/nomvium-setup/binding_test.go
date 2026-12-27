// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

func TestOriginalEndpoint(t *testing.T) {
	root, e := os.Open("/")
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	info, e := root.Stat()
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	for _, fault := range []string{"valid", "endpoint", "lost", "root", "changed", "late", "unsigned", "bad-anchor", "wrong-link", "swapped-pin", "early-rights", "short-proof", "lost-console", "drift"} {
		t.Run(fault, func(t *testing.T) {
			catalog, rpz := []byte("catalog"), []byte("rules")
			a := installbinding.Assignment{Instance: installbinding.Digest{1}, Kernel: installbinding.Digest{2}, Setup: installbinding.Digest{3}, Launcher: installbinding.Digest{4}, Catalog: sha256.Sum256(catalog), RPZ: sha256.Sum256(rpz), Device: uint64(st.Dev), Inode: uint64(st.Ino)}
			key, sign := installbinding.Issuer(a)
			anchor, issue := installbinding.LaunchIssuer()
			if fault == "bad-anchor" {
				anchor[1]++
			}
			live := true
			calls := 0
			b := &boundInstallation{endpoint: root, assignment: a, catalog: catalog, rpz: rpz, provider: &launchProvider{anchor: anchor}, live: func() bool { return live },
				place: func(*os.File, []byte, []byte, time.Time) error { calls++; return nil }}
			pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if e != nil {
				t.Fatal(e)
			}
			client := os.NewFile(uintptr(pair[0]), "client")
			raw, e := net.FileConn(client)
			client.Close()
			if e != nil {
				t.Fatal(e)
			}
			c := raw.(*net.UnixConn)
			defer c.Close()
			peer := os.NewFile(uintptr(pair[1]), "peer")
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer peer.Close()
				tag := installbinding.Digest{8}
				if fault == "early-rights" {
					_ = syscall.Sendmsg(int(peer.Fd()), tag[:], syscall.UnixRights(int(root.Fd())), nil, 0)
					return
				}
				if _, err := peer.Write(tag[:]); err != nil {
					return
				}
				var n installbinding.Digest
				if _, err := io.ReadFull(peer, n[:]); err != nil {
					return
				}
				if fault == "wrong-link" {
					tag[0]++
				}
				proof := issue(a, sha256.Sum256(tag[:]), n, key)
				if fault == "short-proof" {
					peer.Write(proof[:12])
					return
				}
				peer.Write(proof[:13])
				peer.Write(proof[13:])
				peer.Write(key)
			}()
			confirmed := false
			confirm := func(pin ed25519.PublicKey, want installbinding.Assignment, _ time.Time) bool {
				confirmed = true
				if fault == "lost" {
					live = false
				}
				if fault == "changed" {
					catalog[0]++
				}
				if fault == "drift" {
					b.assignment.Instance[1]++
				}
				if fault == "swapped-pin" {
					pin[0]++
				}
				if fault == "lost-console" || !bytes.Equal(pin, key) {
					return false
				}
				nonce, check := installbinding.Start(pin, want)
				if fault == "unsigned" {
					return check(nil)
				}
				return check(sign(nonce))
			}
			until := time.Now().Add(time.Second)
			if fault == "endpoint" {
				b.endpoint = os.Stdin
			}
			if fault == "root" {
				b.assignment.Inode++
			}
			if fault == "late" {
				until = time.Now()
			}
			ok := b.authorize(root, c, until, confirm)
			c.Close()
			<-done
			if confirmed != (fault == "valid" || fault == "lost" || fault == "changed" || fault == "unsigned" || fault == "swapped-pin" || fault == "lost-console" || fault == "drift") {
				t.Fatal("wrong console reachability")
			}
			if !ok && b.current(c) {
				t.Fatal("failed admission retained authority")
			}
			if ok != (fault == "valid") || b.admit(root, c, until) || b.current(new(net.UnixConn)) {
				t.Fatal("incorrect endpoint admission")
			}
			if (b.placeAndRetire(root, until) == nil) != ok || b.placeAndRetire(root, until) == nil || (calls == 1) != ok {
				t.Fatal("placement authorization")
			}
		})
	}
}

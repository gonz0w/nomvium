// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"crypto/sha256"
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
	for _, fault := range []string{"valid", "endpoint", "lost", "root", "changed", "late", "unsigned"} {
		t.Run(fault, func(t *testing.T) {
			catalog, rpz := []byte("catalog"), []byte("rules")
			a := installbinding.Assignment{Instance: installbinding.Digest{1}, Kernel: installbinding.Digest{2}, Setup: installbinding.Digest{3}, Launcher: installbinding.Digest{4}, Catalog: sha256.Sum256(catalog), RPZ: sha256.Sum256(rpz), Device: uint64(st.Dev), Inode: uint64(st.Ino)}
			key, sign := installbinding.Issuer(a)
			live := true
			calls := 0
			b := &boundInstallation{endpoint: root, assignment: a, catalog: catalog, rpz: rpz, pin: key, live: func() bool { return live },
				challenge: func(n installbinding.Digest, _ time.Time) []byte {
					if fault == "lost" {
						live = false
					}
					if fault == "changed" {
						catalog[0]++
					}
					if fault == "unsigned" {
						return nil
					}
					return sign(n)
				},
				place: func(*os.File, []byte, []byte, time.Time) error { calls++; return nil }}
			c := new(net.UnixConn)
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
			ok := b.admit(root, c, until)
			if ok != (fault == "valid") || b.admit(root, c, until) || b.current(new(net.UnixConn)) {
				t.Fatal("incorrect endpoint admission")
			}
			if (b.placeAndRetire(root, until) == nil) != ok || b.placeAndRetire(root, until) == nil || (calls == 1) != ok {
				t.Fatal("placement authorization")
			}
		})
	}
}

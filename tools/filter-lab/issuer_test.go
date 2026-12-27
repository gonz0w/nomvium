// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

func TestControllerIssue(t *testing.T) {
	data, err := fixture()
	if err != nil {
		t.Fatal(err)
	}
	a := installbinding.Assignment{Instance: installbinding.Digest{1}, Kernel: installbinding.Digest{2}, Setup: installbinding.Digest{3}, Launcher: installbinding.Digest{4}, Catalog: sha256.Sum256([]byte(data["filter.catalog"])), RPZ: sha256.Sum256([]byte(data["filter-a.rpz"])), Device: 42, Inode: 2}
	var header bytes.Buffer
	for _, p := range []installbinding.Digest{a.Instance, a.Kernel, a.Setup, a.Launcher} {
		header.Write(p[:])
	}
	for _, v := range []uint64{a.Device, a.Inode} {
		if err := binary.Write(&header, binary.BigEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	for _, fault := range []string{"valid", "extra", "short", "wrong-catalog", "wrong-root"} {
		t.Run(fault, func(t *testing.T) {
			in, send := io.Pipe()
			recv, out := io.Pipe()
			defer send.Close()
			defer recv.Close()
			done := make(chan bool, 1)
			go func() { defer in.Close(); defer out.Close(); done <- issue(in, out) }()
			launch := make([]byte, 32)
			if _, e := io.ReadFull(recv, launch); e != nil {
				t.Fatal(e)
			}
			endpoint := installbinding.Digest{9}
			challenge, verifyLaunch := installbinding.LaunchChallenge(launch, a, endpoint)
			frame := append(bytes.Clone(header.Bytes()), endpoint[:]...)
			frame = append(frame, challenge[:]...)
			if _, e := send.Write(frame); e != nil {
				t.Fatal(e)
			}
			proof := make([]byte, 64)
			if _, e := io.ReadFull(recv, proof); e != nil {
				t.Fatal(e)
			}
			pin := make([]byte, 32)
			if _, e := io.ReadFull(recv, pin); e != nil {
				t.Fatal(e)
			}
			if !verifyLaunch(pin, proof) {
				t.Fatal("launch mismatch")
			}
			want := a
			if fault == "wrong-catalog" {
				want.Catalog[0]++
			}
			if fault == "wrong-root" {
				want.Device++
			}
			n, verify := installbinding.Start(pin, want)
			b := n[:]
			if fault == "extra" {
				b = append(b, 0)
			}
			if fault == "short" {
				b = b[:31]
			}
			if _, e := send.Write(b); e != nil {
				t.Fatal(e)
			}
			send.Close()
			sig, e := io.ReadAll(recv)
			if e != nil || (<-done) != (fault != "extra" && fault != "short") || verify(sig) != (fault == "valid") {
				t.Fatal("wrong grant result")
			}
		})
	}
}

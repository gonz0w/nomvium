// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && nomvium_recovery_lab

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

func readPublic(n int) []byte {
	line := make([]byte, 2*n+1)
	if _, e := io.ReadFull(os.Stdin, line); e != nil || line[len(line)-1] != '\n' {
		return nil
	}
	out := make([]byte, n)
	if _, e := hex.Decode(out, line[:len(line)-1]); e != nil {
		return nil
	}
	return out
}

func measure(t *testing.T, path string, limit int64, dst io.Writer) {
	t.Helper()
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		t.Fatal("missing input")
	}
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		_ = f.Close()
		t.Fatal("input bounds")
	}
	n, e := io.CopyBuffer(dst, io.LimitReader(f, limit+1), make([]byte, 32<<10))
	if f.Close() != nil || e != nil || n != info.Size() {
		t.Fatal("input changed")
	}
}

func artifactDigest(t *testing.T, path string, limit int64) installbinding.Digest {
	t.Helper()
	h := sha256.New()
	measure(t, path, limit, h)
	return installbinding.Digest(h.Sum(nil))
}

func seedBytes(t *testing.T, path string) []byte {
	t.Helper()
	var b bytes.Buffer
	measure(t, path, 1<<20, &b)
	return b.Bytes()
}

// Fixed paths in this clone only. An incomplete attempt is never repaired.
func installLabFile(dir, name string, data []byte, mode os.FileMode) (err error) {
	d, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	parent, e := d.Stat()
	if e != nil || parent.Sys().(*syscall.Stat_t).Uid != 0 || parent.Mode().Perm()&0022 != 0 {
		return errors.New("unprotected directory")
	}
	path := dir + "/" + name
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, mode)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if n, e := f.Write(data); e != nil || n != len(data) || f.Sync() != nil || d.Sync() != nil {
		return errors.New("placement")
	}
	readback := make([]byte, len(data))
	held, e := f.Stat()
	named, e2 := os.Lstat(path)
	now, e3 := os.Lstat(dir)
	if e != nil || e2 != nil || e3 != nil || !os.SameFile(held, named) || !os.SameFile(parent, now) || held.Mode() != mode || held.Size() != int64(len(data)) || held.Sys().(*syscall.Stat_t).Nlink != 1 || held.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("placement identity")
	}
	if _, e := f.ReadAt(readback, 0); e != nil || !bytes.Equal(readback, data) {
		return errors.New("placement readback")
	}
	return nil
}

// Run only under the measured private controller. This test owns both
// endpoints by construction. It never supplies an installed grant.
func TestNativeBoundInstall(t *testing.T) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Fatal("wrong identity")
	}
	fmt.Println("NV_PIN_READY")
	key := readPublic(ed25519.PublicKeySize)
	if key == nil {
		t.Fatal("missing independent key")
	}
	root, e := os.Open("/")
	if e != nil {
		t.Fatal(e)
	}
	info, e := root.Stat()
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	catalog := seedBytes(t, "/mnt4/filter.catalog")
	rpz := seedBytes(t, "/mnt4/filter-a.rpz")
	a := installbinding.Assignment{
		Instance: artifactDigest(t, "/mnt3/companion", 128),
		Kernel:   artifactDigest(t, "/bsd", 128<<20),
		Setup:    artifactDigest(t, "/usr/local/libexec/nomvium-setup", 32<<20),
		Launcher: artifactDigest(t, "/root/channel-test", 32<<20),
		Catalog:  sha256.Sum256(catalog), RPZ: sha256.Sum256(rpz), Device: uint64(st.Dev), Inode: uint64(st.Ino)}
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if e != nil {
		t.Fatal(e)
	}
	for _, fd := range pair {
		syscall.CloseOnExec(fd)
	}
	client := os.NewFile(uintptr(pair[0]), "original")
	peer := os.NewFile(uintptr(pair[1]), "supervisor")
	var live atomic.Bool
	live.Store(true)
	done := make(chan bool, 1)
	go func() {
		var ch [1]byte
		read := func(want byte) bool { n, e := peer.Read(ch[:]); return n == 1 && e == nil && ch[0] == want }
		ok := read('G') && sameRoot(root) && syscall.Sendmsg(int(peer.Fd()), []byte("T"), syscall.UnixRights(int(root.Fd())), nil, 0) == nil && read('C') && sameRoot(root)
		live.Store(false)
		if ok {
			n, e := peer.Write([]byte("C"))
			ok = n == 1 && e == nil
		}
		done <- peer.Close() == nil && ok
	}()
	owner := &boundInstallation{endpoint: client, live: func() bool { return live.Load() && sameRoot(root) }, pin: key, assignment: a, catalog: catalog, rpz: rpz,
		challenge: func(n installbinding.Digest, _ time.Time) []byte {
			fmt.Printf("NV_CHALLENGE %x\n", n)
			return readPublic(ed25519.SignatureSize)
		},
		place: func(held *os.File, cat, zone []byte, until time.Time) error {
			if !sameRoot(held) || !time.Now().Before(until) {
				return errors.New("custody")
			}
			if err := os.Mkdir("/root/nomvium-attempt", 0700); err != nil {
				return err
			}
			if err := installLabFile("/root", "filter.catalog", cat, 0600); err != nil {
				return err
			}
			if !sameRoot(held) || !time.Now().Before(until) {
				return errors.New("custody")
			}
			return installLabFile("/var/unbound/nomvium", "filter-a.rpz", zone, 0644)
		}}
	until := time.Now().Add(45 * time.Second)
	ok := consume(client, owner, until)
	supervisor := <-done
	if root.Close() != nil || !supervisor || !ok || !owner.placed.Load() || owner.current(new(net.UnixConn)) {
		t.Fatal("incomplete bound attempt")
	}
	fmt.Println("NV_BOUND_COMPLETE")
}

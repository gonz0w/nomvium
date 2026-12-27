// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && nomvium_recovery_lab

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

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
	// The stock hook runs with umask 077. Set the reviewed final mode on
	// this exclusive descriptor only after all bytes have been written.
	if n, e := f.Write(data); e != nil || n != len(data) || f.Chmod(mode) != nil || f.Sync() != nil || d.Sync() != nil {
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

// In the disposable lab the package owns this exact no-argument member.
// Normal test invocations and product builds cannot select this role.
var labLaunchKey string

const labMember = "/usr/local/libexec/nomvium-lab-consumer"

func TestMain(m *testing.M) {
	if os.Args[0] == labMember {
		if len(os.Args) != 1 || flag.Set("test.run", "^TestStockConsumer$") != nil {
			os.Exit(77)
		}
	}
	os.Exit(m.Run())
}

func TestStockConsumer(t *testing.T) {
	if os.Args[0] != labMember || len(os.Args) != 1 {
		t.Skip("package child only")
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getenv("LC_ALL") != "C" || os.Getenv("TZ") != "UTC" || os.Getenv("LANG") != "C" {
		t.Fatal("identity")
	}
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		info, err := f.Stat()
		want, e := os.Stat("/dev/null")
		if err != nil || e != nil || !os.SameFile(info, want) {
			t.Fatal("unexpected output route")
		}
	}
	root, err := os.Lstat("/")
	if err != nil {
		t.Fatal(err)
	}
	st := root.Sys().(*syscall.Stat_t)
	var old syscall.Stat_t
	if syscall.Fstat(3, &old) == nil && old.Dev == st.Dev && old.Ino == st.Ino {
		t.Fatal("inherited root")
	}
	endpoint := os.NewFile(7, "stock-private")
	if endpoint == nil {
		t.Fatal("missing grant channel")
	}
	syscall.CloseOnExec(7)
	until := time.Now().Add(40 * time.Second)
	catalog := seedBytes(t, "/mnt4/filter.catalog")
	rpz := seedBytes(t, "/mnt4/filter-a.rpz")
	a := installbinding.Assignment{
		Instance: artifactDigest(t, "/mnt3/companion", 128),
		Kernel:   artifactDigest(t, "/bsd", 128<<20),
		Setup:    artifactDigest(t, labMember, 32<<20),
		Launcher: artifactDigest(t, "/root/stock-setup.sh", 1<<20),
		Catalog:  sha256.Sum256(catalog), RPZ: sha256.Sum256(rpz), Device: uint64(st.Dev), Inode: uint64(st.Ino)}
	anchor, e := hex.DecodeString(labLaunchKey)
	if e != nil || len(anchor) != 32 {
		t.Fatal("missing launch pin")
	}
	owner := &boundInstallation{provider: &launchProvider{anchor: anchor}, endpoint: endpoint, assignment: a, catalog: catalog, rpz: rpz}
	// The verified lab parent holds the other endpoint. Check for a lost
	// peer or unsolicited data without consuming any grant or acknowledgement.
	owner.live = func() bool {
		if owner.channel == nil {
			return time.Now().Before(until)
		}
		raw, e := owner.channel.SyscallConn()
		if e != nil {
			return false
		}
		pending := false
		e = raw.Control(func(fd uintptr) {
			var b [1]byte
			_, _, err := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			pending = err == syscall.EAGAIN
		})
		return e == nil && pending
	}
	owner.place = func(held *os.File, cat, zone []byte, until time.Time) error {
		if !sameRoot(held) || !owner.live() || !time.Now().Before(until) {
			return errors.New("custody")
		}
		if err := os.Mkdir("/root/nomvium-attempt", 0700); err != nil {
			return err
		}
		if err := installLabFile("/root", "filter.catalog", cat, 0600); err != nil {
			return err
		}
		if !sameRoot(held) || !owner.live() || !time.Now().Before(until) {
			return errors.New("custody")
		}
		return installLabFile("/var/unbound/nomvium", "filter-a.rpz", zone, 0644)
	}
	ok := runSetup(owner, until)
	if !ok || !owner.placed.Load() {
		t.Fatal("unconfirmed setup")
	}
}

// The test supervises the actual stock setup shell functions across exec.
// Only the original guest supervisor can supply production installer custody.
func TestNativeBoundInstall(t *testing.T) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Fatal("wrong identity")
	}
	root, e := os.Open("/")
	if e != nil {
		t.Fatal(e)
	}
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if e != nil {
		t.Fatal(e)
	}
	for _, fd := range pair {
		syscall.CloseOnExec(fd)
	}
	client := os.NewFile(uintptr(pair[0]), "original")
	peer := os.NewFile(uintptr(pair[1]), "supervisor")
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, "/bin/sh", "/root/stock-setup.sh")
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LC_ALL=C"}
	child.ExtraFiles = []*os.File{root, nil, nil, nil, client}
	var tag installbinding.Digest
	rand.Read(tag[:])
	fmt.Printf("NV_LAUNCH_ENDPOINT %x\n", sha256.Sum256(tag[:]))
	if n, e := peer.Write(tag[:]); e != nil || n != len(tag) {
		t.Fatal("endpoint tag")
	}
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = peer.Close()
			cancel()
			_ = child.Wait()
			_ = root.Close()
		}
	}()
	closed := client.Close()
	var ch [1]byte
	read := func(want byte) bool { n, e := peer.Read(ch[:]); return n == 1 && e == nil && ch[0] == want }
	// This experimental preamble belongs only to the original test parent.
	var challenge installbinding.Digest
	if closed != nil || !sameRoot(root) {
		t.Fatal("endpoint close")
	}
	if _, e := io.ReadFull(peer, challenge[:]); e != nil {
		t.Fatal("no launch challenge")
	}
	fmt.Printf("NV_LAUNCH_CHALLENGE %x\n", challenge)
	var line [193]byte
	var reply [96]byte
	if _, e := io.ReadFull(os.Stdin, line[:]); e != nil || line[192] != '\n' {
		t.Fatal("bad launch frame")
	}
	if _, e := hex.Decode(reply[:], line[:192]); e != nil || !sameRoot(root) {
		t.Fatal("bad launch proof")
	}
	if n, e := peer.Write(reply[:]); e != nil || n != len(reply) {
		t.Fatal("proof delivery")
	}
	ok := read('G') && sameRoot(root) && syscall.Sendmsg(int(peer.Fd()), []byte("T"), syscall.UnixRights(int(root.Fd())), nil, 0) == nil && read('C') && sameRoot(root)
	if ok {
		n, e := peer.Write([]byte("C"))
		ok = n == 1 && e == nil
	}
	peerErr := peer.Close()
	exit := child.Wait()
	current := sameRoot(root)
	if root.Close() != nil || !current || peerErr != nil || !ok || exit != nil {
		t.Fatal("stock setup or grant failed", exit)
	}
	fmt.Println("NV_BOUND_COMPLETE")
}

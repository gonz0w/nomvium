// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab

// Disposable RAMDISK_CD experiment. Only the separate handoff profile can complete.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/installbinding"
)

const stockMember = "/usr/local/libexec/nomvium-lab-consumer"

var stockLaunchKey string // pinned by the native build, public half only
var stopStock = errors.New("commissioning not qualified")

type stockProbe struct {
	endpoint   *os.File
	proof      launchProvider
	assignment installbinding.Assignment
	channel    *net.UnixConn
}

func labMeasure(path string, limit int64) (installbinding.Digest, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return installbinding.Digest{}, e
	}
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() < 1 || info.Size() > limit ||
		info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		_ = f.Close()
		return installbinding.Digest{}, stopStock
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, limit+1))
	if f.Close() != nil || e != nil || n != info.Size() {
		return installbinding.Digest{}, stopStock
	}
	return installbinding.Digest(h.Sum(nil)), nil
}

// OpenBSD 8.0 amd64 MAKEDEV uses character major 15, 64 minors per
// optical unit, partition c. Never accept an arbitrary node or path.
func optical(path string, dev int, sector []byte, current func() bool, siteGate func(*[2048]byte) bool) bool {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFCHR ||
		st.Uid != 0 || st.Nlink != 1 || st.Mode&0022 != 0 || int(st.Rdev) != dev {
		return false
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false
	}
	var held syscall.Stat_t
	if syscall.Fstat(fd, &held) != nil || st.Dev != held.Dev || st.Ino != held.Ino || st.Rdev != held.Rdev ||
		st.Mode != held.Mode || st.Uid != held.Uid || st.Nlink != held.Nlink {
		_ = syscall.Close(fd)
		return false
	}
	ok := readOpticalSectors(sector, current, func(b []byte) (int, error) { return syscall.Read(fd, b) }, siteGate)
	return syscall.Close(fd) == nil && ok
}

func stockRoot() bool {
	var st, block syscall.Stat_t
	return syscall.Lstat("/", &st) == nil && st.Uid == 0 && st.Gid == 0 && st.Dev == 0 && st.Ino == 2 && st.Mode&07777 == 0755 &&
		syscall.Lstat("/dev/wd0a", &block) == nil && block.Mode&syscall.S_IFMT == syscall.S_IFBLK && block.Rdev == st.Dev && block.Uid == 0
}

func (p *stockProbe) current(c *net.UnixConn) bool {
	if c == nil || p.channel != c || !stockRoot() {
		return false
	}
	raw, e := c.SyscallConn()
	if e != nil {
		return false
	}
	quiet := false
	e = raw.Control(func(fd uintptr) {
		var b [1]byte
		_, _, e := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		quiet = e == syscall.EAGAIN
	})
	return e == nil && quiet
}

func (p *stockProbe) admit(source *os.File, c *net.UnixConn, until time.Time) bool {
	if source != p.endpoint || p.channel != nil || !stockRoot() {
		return false
	}
	key := p.proof.authenticate(c, p.assignment, until)
	if key == nil {
		return false
	}
	p.channel = c
	return p.current(c) && confirmConsole(key, p.assignment, until) && p.current(c)
}

// Only fixed public phase markers on the controller's serial terminal.
func stockMarker(until time.Time, marker string) bool {
	console, e := openSetupConsole(until)
	if e != nil {
		return false
	}
	n, e := syscall.Write(console.fd, []byte(marker))
	return console.close() == nil && e == nil && n == len(marker)
}

// The installed MAKEDEV inventory already includes rcd2c. Never create
// or remove device nodes when observing the synthetic site.
func (p *stockProbe) placeAndRetire(root *os.File, until time.Time) error {
	var dir syscall.Stat_t
	if !sameRoot(root) || !p.current(p.channel) || !time.Now().Before(until) ||
		!stockMarker(until, "NV_STOCK_TARGET_HELD\n") || syscall.Lstat("/dev", &dir) != nil || dir.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		dir.Uid != 0 || dir.Mode&0022 != 0 {
		return stopStock
	}
	current := func() bool {
		return sameRoot(root) && p.current(p.channel) && time.Now().Before(until)
	}
	var private [4096]byte
	defer clear(private[:])
	report := func(marker string) bool { return stockMarker(until, marker) }
	read := func(path string, dev int, sector *[2048]byte) bool {
		if !optical(path, dev, private[:], current, publicSiteGate(p.assignment, report)) {
			return false
		}
		copy(sector[:], private[:2048])
		return true
	}
	if !readStockSite(p.assignment, read, current, report) {
		return stopStock
	}
	if !enrollLab([2048]byte(private[2048:]), p.assignment.Instance, current, until) {
		return stopStock
	}
	return finishLab(p, private[:], current, until)
}

func observeStock() bool {
	if len(os.Args) != 1 || os.Args[0] != stockMember || os.Getuid() != 0 || os.Geteuid() != 0 ||
		os.Getgid() != 0 || os.Getegid() != 0 || !stockRoot() {
		return false
	}
	version, e := syscall.Sysctl("kern.version")
	if e != nil || !strings.Contains(version, "(RAMDISK_CD)") {
		return false
	}
	anchor, e := hex.DecodeString(stockLaunchKey)
	if e != nil || len(anchor) != 32 {
		return false
	}
	endpoint := os.NewFile(7, "stock")
	if endpoint == nil {
		return false
	}
	syscall.CloseOnExec(7)
	// Public measurements in the boot ISO system area are untrusted until
	// the independent controller signs the same values on the original socket.
	var sector [2048]byte
	if !optical("/dev/rcd0c", 15<<8|2, sector[:], stockRoot, nil) || !bytes.Equal(sector[96:], make([]byte, len(sector)-96)) {
		return false
	}
	a := installbinding.Assignment{StockWD0: true, Device: 0, Inode: 2, Instance: sha256.Sum256(anchor)}
	copy(a.Kernel[:], sector[:32])
	copy(a.Catalog[:], sector[32:64])
	copy(a.RPZ[:], sector[64:96])
	if a.Setup, e = labMeasure(stockMember, 32<<20); e != nil {
		return false
	}
	if a.Launcher, e = labMeasure("/install.site", 1<<20); e != nil {
		return false
	}
	p := &stockProbe{endpoint: endpoint, assignment: a}
	p.proof.anchor = anchor
	until := time.Now().Add(90 * time.Second)
	return consume(endpoint, p, until) && stockMarker(until, "NV_HANDOFF_ACK\n")
}

func main() {
	if observeStock() || runHandoffRole() {
		return
	}
	os.Exit(77)
}

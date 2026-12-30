// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

const (
	labRole  = 27001
	labChild = "/usr/local/libexec/nomvium-lab-enroll"
	labEtc   = "/etc/nomvium"
	labDB    = "/var/db/nomvium-management"
)

// Public digests embedded in the measured setup, authenticated by both
// original-launch proofs. No secret or verifier enters the public package.
var managementPin, enrollmentPin string

func matchChild() bool {
	d, e := labMeasure(labChild, 32<<20)
	return e == nil && hex.EncodeToString(d[:]) == enrollmentPin
}

func protectedParent(name string) bool {
	var st syscall.Stat_t
	return syscall.Lstat(name, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Uid == 0 && st.Mode&0022 == 0
}

// Only fixed OpenBSD base tools and the pinned lab member, never a shell.
// The outer supervisor also bounds the entire single attempt.
func labRun(until time.Time, role bool) bool {
	ctx, cancel := context.WithDeadline(context.Background(), until)
	defer cancel()
	var cmd *exec.Cmd
	if role {
		if !matchChild() {
			return false
		}
		cmd = exec.CommandContext(ctx, labChild)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: labRole, Gid: labRole}}
	} else {
		cmd = exec.CommandContext(ctx, "/usr/sbin/useradd", "-u", "27001", "-g", "=uid", "-d", "/var/empty", "-s", "/sbin/nologin", "_nvmlab")
	}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "HOME=/var/empty", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var reply labReply
	cmd.Stdout = &reply
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		if role && cmd.ProcessState != nil {
			switch cmd.ProcessState.ExitCode() {
			case 77:
				stockMarker(until, "NV_MANAGEMENT_ROLE_OR_OUTPUT_REFUSED\n")
			case 78:
				stockMarker(until, "NV_MANAGEMENT_DESCRIPTORS_REFUSED\n")
			case 79:
				stockMarker(until, "NV_MANAGEMENT_BOOTSTRAP_REFUSED\n")
			case 80:
				stockMarker(until, "NV_MANAGEMENT_ENROLLMENT_REFUSED\n")
			}
		}
		return false
	}
	if role {
		return string(reply.data) == "NOMVIUM-COMMISSION/1 PREPARED\n"
	}
	return len(reply.data) == 0
}

type labReply struct{ data []byte }

func (r *labReply) Write(b []byte) (int, error) {
	if len(r.data)+len(b) > 64 {
		return 0, stopStock
	}
	r.data = append(r.data, b...)
	return len(b), nil
}

// A new default-disabled account, never adoption of an existing identity.
// Inspect only the fixed account's lock status. Never emit database contents.
func labAccount(created bool) bool {
	for _, path := range []string{"/etc/master.passwd", "/etc/group"} {
		f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return false
		}
		raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		defer clear(raw)
		if f.Close() != nil || e != nil || len(raw) == 0 || len(raw) > 1<<20 {
			return false
		}
		found := false
		for _, line := range bytes.Split(raw, []byte{'\n'}) {
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			f := bytes.Split(line, []byte{':'})
			if len(f) < 3 {
				return false
			}
			id, e := strconv.Atoi(string(f[2]))
			if e != nil {
				return false
			}
			if id != labRole && string(f[0]) != "_nvmlab" {
				continue
			}
			if found || id != labRole || string(f[0]) != "_nvmlab" {
				return false
			}
			if path == "/etc/master.passwd" {
				if len(f) != 10 || !strings.HasPrefix(string(f[1]), "*") || string(f[3]) != "27001" || string(f[8]) != "/var/empty" || string(f[9]) != "/sbin/nologin" {
					return false
				}
			} else if len(f) != 4 || len(f[3]) != 0 && string(f[3]) != "_nvmlab" {
				return false
			}
			found = true
		}
		if found != created {
			return false
		}
	}
	return true
}

func syncLabDir(path string) bool {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return false
	}
	err := f.Sync()
	return f.Close() == nil && err == nil
}

func labDirectory(path, parent string, uid int, mode os.FileMode) bool {
	if os.Mkdir(path, 0700) != nil || os.Chown(path, uid, uid) != nil || os.Chmod(path, mode) != nil {
		return false
	}
	var st syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && st.Uid == uint32(uid) && st.Gid == uint32(uid) && st.Mode == syscall.S_IFDIR|uint32(mode) && syncLabDir(path) && syncLabDir(parent)
}

type labFile struct {
	name string
	uid  int
	mode os.FileMode
	data []byte
}

func (p labFile) read(limit int) ([]byte, bool) {
	f, e := os.OpenFile(p.name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, false
	}
	var held, named syscall.Stat_t
	ok := syscall.Fstat(int(f.Fd()), &held) == nil && held.Mode == syscall.S_IFREG|uint32(p.mode) && held.Nlink == 1 && held.Uid == uint32(p.uid) && held.Gid == uint32(p.uid) && held.Size >= 0 && held.Size <= int64(limit)
	var b []byte
	if ok {
		b, e = io.ReadAll(io.LimitReader(f, int64(limit)+1))
		ok = e == nil && int64(len(b)) == held.Size && syscall.Lstat(p.name, &named) == nil &&
			held.Dev == named.Dev && held.Ino == named.Ino && held.Mode == named.Mode && held.Nlink == named.Nlink && held.Uid == named.Uid && held.Gid == named.Gid && held.Size == named.Size && held.Mtim == named.Mtim && held.Ctim == named.Ctim
	}
	return b, f.Close() == nil && ok
}
func (p labFile) create() bool {
	f, e := os.OpenFile(p.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return false
	}
	n, e := f.Write(p.data)
	var st, other syscall.Stat_t
	ok := e == nil && n == len(p.data) && f.Chown(p.uid, p.uid) == nil && f.Chmod(p.mode) == nil && f.Sync() == nil &&
		syscall.Fstat(int(f.Fd()), &st) == nil && syscall.Lstat(p.name, &other) == nil && st.Dev == other.Dev && st.Ino == other.Ino
	return f.Close() == nil && ok
}
func (p labFile) intact() bool {
	b, ok := p.read(len(p.data))
	return ok && bytes.Equal(b, p.data)
}
func labInventory(prepared bool) bool {
	for _, d := range []struct {
		path  string
		uid   int
		mode  uint32
		count int
	}{{labEtc, 0, 0755, 2}, {labDB, labRole, 0700, 2}} {
		var st syscall.Stat_t
		if syscall.Lstat(d.path, &st) != nil || st.Uid != uint32(d.uid) || st.Gid != uint32(d.uid) || st.Mode != syscall.S_IFDIR|d.mode {
			return false
		}
		if prepared && d.path == labDB {
			d.count++
		}
		f, e := os.OpenFile(d.path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return false
		}
		entries, e := f.Readdirnames(d.count + 1)
		if f.Close() != nil || e != nil || len(entries) != d.count {
			return false
		}
	}
	return true
}

func absent(path string) bool {
	_, e := os.Lstat(path)
	return os.IsNotExist(e)
}

func enrollLab(raw [2048]byte, instance [32]byte, current func() bool, until time.Time) bool {
	pin, e := hex.DecodeString(managementPin)
	if e != nil || len(pin) != 32 {
		return false
	}
	in, ok := adminauth.ParseLabInputs(raw, [32]byte(pin), instance)
	if !ok || !current() || !matchChild() {
		return false
	}
	for _, name := range []string{"/", "/etc", "/var", "/var/db", "/usr", "/usr/local", "/usr/local/libexec", "/usr/sbin"} {
		if !protectedParent(name) {
			return false
		}
	}
	if !absent(labEtc) || !absent(labDB) || !labAccount(false) || !stockMarker(until, "NV_MANAGEMENT_INPUTS_VERIFIED\n") {
		return false
	}
	if !current() || !labRun(until, false) || !labAccount(true) || !current() || !stockMarker(until, "NV_MANAGEMENT_ACCOUNT_READY\n") {
		return false
	}
	if !labDirectory(labEtc, "/etc", 0, 0755) || !labDirectory(labDB, "/var/db", labRole, 0700) {
		return false
	}
	files := []labFile{
		{labEtc + "/owner.policy", 0, 0644, in.Policy},
		{labEtc + "/owner.initial", 0, 0644, in.Initial},
		{labDB + "/admin.verifier", labRole, 0600, in.Verifier},
		{labDB + "/owner.lock", labRole, 0600, nil},
	}
	for _, f := range files {
		if !current() || !f.create() || !f.intact() {
			return false
		}
	}
	if !labInventory(false) || !syncLabDir(labEtc) || !syncLabDir(labDB) || !current() || !stockMarker(until, "NV_MANAGEMENT_INPUTS_PLACED\n") {
		return false
	}
	if !labRun(until, true) || !current() || !stockMarker(until, "NV_MANAGEMENT_CHILD_PREPARED\n") {
		return false
	}
	for _, f := range files {
		if !f.intact() {
			return false
		}
	}
	state := labFile{labDB + "/owner.state", labRole, 0600, nil}
	data, ok := state.read(196608)
	return ok && labInventory(true) && in.Prepared(data) && absent(labDB+"/owner.next") && labAccount(true) && matchChild() && current() && stockMarker(until, "NV_MANAGEMENT_GENERATION_ONE\n")
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func bootstrapSelfChildNative(m bootstrapMode) error {
	if runtime.GOARCH != "amd64" {
		return errors.New("fixed bootstrap targets OpenBSD/amd64")
	}
	if _, ok := bootstrapModeStatus(m); !ok {
		return errors.New("unknown fixed self-child selector")
	}
	if len(os.Environ()) != 2 || os.Getenv("PATH") != "/bin:/usr/bin:/sbin:/usr/sbin" || os.Getenv("LC_ALL") != "C" {
		return errors.New("self-child environment")
	}
	root, e := os.Stat(".")
	if e != nil {
		return e
	}
	st, ok := root.Sys().(*syscall.Stat_t)
	if !ok || root.Mode() != os.ModeDir|0700 || st.Uid != uint32(os.Getuid()) {
		return errors.New("self-child private root")
	}
	var descriptors [3]os.FileInfo
	names := [3]string{"input", "output", "error"}
	for i, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		s, e := f.Stat()
		if e != nil {
			return e
		}
		descriptors[i] = s
		path, e := os.Lstat(filepath.Join(".", names[i]))
		if e != nil || !os.SameFile(s, path) {
			return errors.New("self-child descriptor route")
		}
		st, ok := s.Sys().(*syscall.Stat_t)
		a, e := bootstrapAccess(f)
		flags, fe := bootstrapDescriptorFlags(f)
		expected := syscall.O_RDWR
		if i == 0 {
			expected = syscall.O_RDONLY
		}
		if !ok || e != nil || fe != nil || flags != 0 || a != expected || !s.Mode().IsRegular() || s.Mode().Perm() != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Getuid()) || s.Size() != 0 {
			return errors.New("self-child descriptor profile")
		}
	}
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			if os.SameFile(descriptors[i], descriptors[j]) {
				return errors.New("aliased self-child descriptors")
			}
		}
	}
	pid := os.Getpid()
	g, e := syscall.Getpgid(pid)
	if e != nil {
		return e
	}
	session, e := syscall.Getsid(pid)
	if e != nil || pid <= 1 || os.Getppid() <= 1 || g != pid || session != pid {
		return errors.New("self-child private session")
	}
	return runBootstrapSelfChild(m, bootstrapChildActions{stop: func() error { return syscall.Kill(pid, syscall.SIGSTOP) }, exit: os.Exit, signal: func() error { return syscall.Kill(pid, syscall.SIGKILL) }, pending: func() {
		for {
			time.Sleep(time.Hour)
		}
	}})
}

// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
)

// ReadInstalledKeys is read-only diagnostic input authentication, not a launch
// permit or an assertion of native kernel/profile/entry agreement.
func ReadInstalledKeys() (base, patch []byte, err error) {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, nil, errors.New("installed-key audit requires native OpenBSD amd64 root")
	}
	pins, e := PinnedInputs()
	if e != nil {
		return nil, nil, e
	}
	read := func(k Key) (data []byte, readErr error) {
		fd, e := syscall.Open(k.Path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return nil, e
		}
		f := os.NewFile(uintptr(fd), k.Path)
		defer func() { readErr = errors.Join(readErr, f.Close()) }()
		before, e := f.Stat()
		if e != nil {
			return nil, e
		}
		meta, ok := before.Sys().(*syscall.Stat_t)
		if !ok || !before.Mode().IsRegular() || meta.Uid != 0 || meta.Nlink != 1 || before.Mode().Perm()&022 != 0 || before.Size() < 1 || before.Size() > 1024 {
			return nil, errors.New("installed key profile")
		}
		data, e = io.ReadAll(io.LimitReader(f, 1025))
		if e != nil {
			return nil, e
		}
		after, e := f.Stat()
		if e != nil {
			return nil, e
		}
		path, e := os.Lstat(k.Path)
		if e != nil || !sameMetadata(before, after) || !sameMetadata(path, after) || fmt.Sprintf("%x", sha256.Sum256(data)) != k.SHA256 {
			return nil, errors.New("installed key identity/drift")
		}
		return data, nil
	}
	base, e = read(pins.Keys["base"])
	if e != nil {
		return nil, nil, e
	}
	patch, e = read(pins.Keys["syspatch"])
	return base, patch, e
}

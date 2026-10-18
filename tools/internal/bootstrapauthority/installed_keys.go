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
func ReadInstalledKeys(check func() error) (base, patch []byte, err error) {
	if check == nil {
		return nil, nil, errors.New("missing installed-key deadline guard")
	}
	if e := check(); e != nil {
		return nil, nil, e
	}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, nil, errors.New("installed-key audit requires native OpenBSD amd64 root")
	}
	pins, e := PinnedInputs()
	if e != nil {
		return nil, nil, e
	}
	return readKeyPair([2]Key{pins.Keys["base"], pins.Keys["syspatch"]}, true, check)
}

// ReadReviewKeys checks the fixed public key pins at developer-supplied cache
// paths. It makes no installed-key or native admission claim on any platform.
func ReadReviewKeys(basePath, patchPath string, check func() error) ([]byte, []byte, error) {
	pins, e := PinnedInputs()
	if e != nil {
		return nil, nil, e
	}
	base, patch := pins.Keys["base"], pins.Keys["syspatch"]
	base.Path, patch.Path = basePath, patchPath
	return readKeyPair([2]Key{base, patch}, false, check)
}

// Both descriptors remain owned until the pair's final original-metadata pass.
// Failure (including close) returns neither key; there is no partial authority.
func readKeyPair(keys [2]Key, installed bool, check func() error) (base, patch []byte, err error) {
	if check == nil {
		return nil, nil, errors.New("missing key-pair deadline guard")
	}
	type heldKey struct {
		file *os.File
		info os.FileInfo
		data []byte
	}
	var held [2]heldKey
	defer func() {
		for _, k := range held {
			if k.file != nil {
				err = errors.Join(err, k.file.Close())
			}
		}
		err = errors.Join(err, check())
		if err != nil {
			base, patch = nil, nil
		}
	}()
	for n, k := range keys {
		if e := check(); e != nil {
			return nil, nil, e
		}
		before, routeErr := os.Lstat(k.Path)
		var profileErr error
		if routeErr == nil {
			meta, ok := before.Sys().(*syscall.Stat_t)
			if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > 1024 || installed && (!ok || meta == nil || meta.Uid != 0 || meta.Nlink != 1 || before.Mode().Perm()&022 != 0) {
				profileErr = errors.New("key file bound/type/installed profile")
			}
		}
		if e := errors.Join(profileErr, routeErr, check()); e != nil {
			return nil, nil, e
		}
		f, e := os.OpenFile(k.Path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return nil, nil, errors.Join(e, check())
		}
		held[n] = heldKey{file: f, info: before}
		opened, statErr := f.Stat()
		if statErr != nil || !sameMetadata(before, opened) {
			return nil, nil, errors.Join(errors.New("key route open race"), statErr, check())
		}
		reader := &checkedReader{r: io.LimitReader(f, 1025), max: 1024, check: check}
		data, readErr := io.ReadAll(reader)
		after, statErr := f.Stat()
		route, routeErr := os.Lstat(k.Path)
		var driftErr error
		if statErr != nil || routeErr != nil || !sameMetadata(before, after) || !sameMetadata(before, route) || int64(len(data)) != before.Size() || fmt.Sprintf("%x", sha256.Sum256(data)) != k.SHA256 {
			driftErr = errors.New("key bytes/identity drift")
		}
		if e := errors.Join(driftErr, readErr, statErr, routeErr, check()); e != nil {
			return nil, nil, e
		}
		held[n].data = data
	}
	for n, k := range keys {
		if e := check(); e != nil {
			return nil, nil, e
		}
		after, statErr := held[n].file.Stat()
		route, routeErr := os.Lstat(k.Path)
		var driftErr error
		if statErr != nil || routeErr != nil || !sameMetadata(held[n].info, after) || !sameMetadata(held[n].info, route) {
			driftErr = errors.New("key-pair final route drift")
		}
		if e := errors.Join(driftErr, statErr, routeErr, check()); e != nil {
			return nil, nil, e
		}
	}
	return held[0].data, held[1].data, nil
}

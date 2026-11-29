// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"path/filepath"
	"runtime"
	"syscall"
)

func volumeCapacity(path string) (capacity, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return capacity{}, errors.New("supply the absolute, clean dedicated mount point")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return capacity{}, err
	}
	defer syscall.Close(fd)
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		return capacity{}, err
	}
	// A missing mount can leave an ordinary directory on its parent volume.
	var mount []byte
	for _, ch := range fs.F_mntonname {
		if ch == 0 {
			break
		}
		mount = append(mount, byte(ch))
	}
	if string(mount) != path || len(mount) >= len(fs.F_mntonname)-1 {
		return capacity{}, errors.New("directory does not identify an unambiguous mounted filesystem")
	}
	bytes, err := availableBytes(fs.F_bsize, fs.F_bavail)
	if err != nil {
		return capacity{}, err
	}
	if fs.F_favail < 0 {
		return capacity{}, errors.New("unusable available file node count")
	}
	// OpenBSD sys/mount.h: MNT_RDONLY and MNT_QUOTA.
	const readOnly, quota = 0x1, 0x2000
	return capacity{Platform: runtime.GOOS + "/" + runtime.GOARCH, AvailableBytes: bytes,
		AvailableFiles: uint64(fs.F_favail), ReadOnly: fs.F_flags&readOnly != 0,
		QuotasEnabled: fs.F_flags&quota != 0}, nil
}

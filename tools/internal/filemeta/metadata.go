// SPDX-License-Identifier: BSD-3-Clause
// Package filemeta compares original held-file facts. Metadata equality is drift
// detection, never provenance, write exclusion or an atomic filesystem snapshot.
package filemeta

import (
	"os"
	"syscall"
	"time"
)

// ChangeTime reads the actual host syscall type and rejects unsupported layouts.
// Reading bytes/atime must not invalidate immutable input metadata.
func ChangeTime(info os.FileInfo) (time.Time, bool) {
	if info == nil {
		return time.Time{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return time.Time{}, false
	}
	return changeTime(st)
}

// Same includes owner, group, links and change time so restoring mode/mtime does
// not erase an observed change. Unknown host metadata fails closed.
func Same(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	left, lok := a.Sys().(*syscall.Stat_t)
	right, rok := b.Sys().(*syscall.Stat_t)
	x, xok := ChangeTime(a)
	y, yok := ChangeTime(b)
	return lok && rok && left != nil && right != nil && left.Uid == right.Uid && left.Gid == right.Gid && left.Nlink == right.Nlink && xok && yok && x.Equal(y)
}

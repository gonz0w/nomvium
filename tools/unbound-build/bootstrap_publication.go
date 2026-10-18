// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/gonz0w/nomvium/tools/internal/filemeta"
)

// Read observations, not interpretation or authority. Attempted-empty is distinct
// from an operation denied before any payload observation. A failed observed
// prefix must never be retried or replaced by a later successful read.
type bootstrapPublicationRead struct {
	Bytes     []byte
	Attempted bool
}

// Exact original extent, capped at the existing allowance plus one overflow byte.
// Each actual ReadAt has its original before/after guard. No ReadFull retry or
// full-count error suppression, shared offset movement or unbounded allocation.
func readBootstrapPublication(input io.ReaderAt, size, limit int64, guard func() error) (out bootstrapPublicationRead, err error) {
	if input == nil || size < 0 || limit < 0 || limit > cOwnerHistoryMax || guard == nil {
		return out, errors.New("missing/bounded publication read inputs")
	}
	defer func() {
		if size > limit {
			err = errors.Join(err, errors.New("publication output cap"))
		}
	}()
	extent := min(size, limit+1)
	if extent == 0 {
		if err := guard(); err != nil {
			return out, err
		}
		out.Attempted = true
		out.Bytes = make([]byte, 0)
		return out, nil
	}
	buffer := make([]byte, 32<<10)
	for offset := int64(0); offset < extent; {
		if err := guard(); err != nil {
			return out, err
		}
		want := int(min(int64(len(buffer)), extent-offset))
		if !out.Attempted {
			out.Bytes = make([]byte, 0, int(extent))
		}
		out.Attempted = true
		n, original := input.ReadAt(buffer[:want], offset)
		after := guard()
		if n < 0 || n > want {
			return out, errors.Join(errors.New("invalid publication read count"), original, after)
		}
		out.Bytes = append(out.Bytes, buffer[:n]...)
		if n != want || original != nil || after != nil {
			return out, errors.Join(errors.New("incomplete publication read"), original, after)
		}
		offset += int64(n)
	}
	return out, nil
}

// Only the held mutable private stream is inspected, never a namespace path.
// Initial empty length/change time is intentionally not required after writes.
func bootstrapPublicationInfo(r bootstrapRoute, uid uint32) (os.FileInfo, error) {
	if r.file == nil || r.initial == nil || r.digest != nil || r.access != syscall.O_RDWR || r.cap < 0 || r.cap > cOwnerHistoryMax {
		return nil, errors.New("missing/private publication stream")
	}
	st, err := r.file.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	initial, iok := r.initial.Sys().(*syscall.Stat_t)
	access, ae := bootstrapAccess(r.file)
	flags, fe := bootstrapDescriptorFlags(r.file)
	if !ok || !iok || owner == nil || initial == nil || !os.SameFile(st, r.initial) || !st.Mode().IsRegular() || st.Mode() != 0600 || owner.Uid != uid || owner.Gid != initial.Gid || owner.Nlink != 1 || st.Size() < 0 || ae != nil || access != syscall.O_RDWR || fe != nil || flags != syscall.FD_CLOEXEC {
		return nil, errors.Join(errors.New("unsafe held publication stream"), ae, fe)
	}
	return st, nil
}

func readBootstrapHeldPublication(r bootstrapRoute, uid uint32, guard func() error) (out bootstrapPublicationRead, err error) {
	var before, after os.FileInfo
	if err := bootstrapInputOperation(guard, func() (err error) { before, err = bootstrapPublicationInfo(r, uid); return }); err != nil {
		return out, err
	}
	out, original := readBootstrapPublication(r.file, before.Size(), r.cap, guard)
	metadata := bootstrapInputOperation(guard, func() (err error) { after, err = bootstrapPublicationInfo(r, uid); return })
	if metadata == nil && !filemeta.Same(before, after) {
		metadata = errors.New("publication metadata changed during read")
	}
	return out, errors.Join(original, metadata)
}

// Failure export remains possible after ordinary context/namespace expiry. Its
// guard checks the original private held inode around every read; it does not
// grant signal/wait/interpretation or admission. Independent VM teardown bounds
// blocked syscalls. No successful no-op guard or renewed time window is supplied.
func readBootstrapFailurePublication(r bootstrapRoute, uid uint32) (bootstrapPublicationRead, error) {
	return readBootstrapHeldPublication(r, uid, func() error { _, err := bootstrapPublicationInfo(r, uid); return err })
}

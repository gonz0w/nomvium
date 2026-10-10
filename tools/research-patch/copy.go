// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const (
	MaxTreeFileBytes = 16 << 20
	MaxTreeBytes     = 32 << 20
	MaxTreeEntries   = 2000 // Includes the source root and directories.
)

// TreeIdentity is a private research value supplied independently from reviewed
// source receipts. SHA256 hashes sorted "path\tfile-sha256\n" rows; ModeSHA256
// hashes sorted "path\tf|d\tmode-as-four-octal-digits\n" rows, excluding the root.
// It does not authenticate signatures or establish official source ancestry.
type TreeIdentity struct {
	Files      int
	Bytes      int64
	SHA256     [sha256.Size]byte
	ModeSHA256 [sha256.Size]byte
}

// CopyResult reports observations, not durable publication. On any error Complete
// is false and Tree is zero; a Created directory may contain retained partial
// output. OriginalUnchanged means a final complete identity/namespace check passed.
// False means unchanged state was not established, rather than proven mutation.
type CopyResult struct {
	Created, Complete, OriginalUnchanged bool
	FilesWritten                         int
	BytesWritten                         int64
	Tree                                 TreeIdentity
}

type member struct {
	data []byte
	mode fs.FileMode
}

type tree struct {
	files map[string]member
	dirs  []string
	meta  map[string]fs.FileInfo
}

func safeRelative(name string) bool {
	if name == "." || len(name) > 1024 || !utf8.ValidString(name) || !fs.ValidPath(name) || strings.Contains(name, "\\") {
		return false
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func owned(st fs.FileInfo, directory bool, mode fs.FileMode) error {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) || s.Gid != uint32(os.Getegid()) {
		return errors.New("source/candidate ownership disagreement")
	}
	if directory {
		if !st.IsDir() || st.Mode() != mode|fs.ModeDir {
			return errors.New("directory type/mode disagreement")
		}
	} else if !st.Mode().IsRegular() || s.Nlink != 1 || st.Mode() != 0644 && st.Mode() != 0755 {
		return errors.New("file type/mode/link disagreement")
	}
	return nil
}

func sourcePath(root *os.Root, name string) (fs.FileInfo, error) {
	var st fs.FileInfo
	var current string
	for _, component := range strings.Split(name, "/") {
		current = path.Join(current, component)
		var err error
		st, err = root.Lstat(current)
		if err != nil {
			return nil, err
		}
		if err = owned(st, true, 0755); err != nil {
			return nil, err
		}
	}
	return st, nil
}

func sameObject(a, b fs.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func sameObjects(a, b tree) bool {
	if len(a.meta) != len(b.meta) {
		return false
	}
	for name, st := range a.meta {
		if !sameObject(st, b.meta[name]) {
			return false
		}
	}
	return true
}

func readMember(root *os.Root, name string, st fs.FileInfo) ([]byte, error) {
	// Root confines each lookup. NOFOLLOW rejects a replaced final symlink;
	// NONBLOCK avoids waiting on a replaced FIFO before checking its descriptor.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, statErr := f.Stat()
	if statErr == nil {
		statErr = owned(opened, false, 0)
	}
	if statErr != nil || !sameObject(st, opened) {
		f.Close()
		return nil, errors.New("opened source identity disagreement")
	}
	data, readErr := io.ReadAll(io.LimitReader(f, MaxTreeFileBytes+1))
	last, lastErr := f.Stat()
	closeErr := f.Close()
	if lastErr == nil {
		lastErr = owned(last, false, 0)
	}
	current, namespaceErr := root.Lstat(name)
	if err = errors.Join(readErr, lastErr, closeErr, namespaceErr); err != nil {
		return nil, err
	}
	if !sameObject(st, last) || !sameObject(st, current) || int64(len(data)) != st.Size() {
		return nil, errors.New("source changed while reading")
	}
	return data, nil
}

func directoryEntries(root *os.Root, name string, st fs.FileInfo, remaining int) ([]fs.DirEntry, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, statErr := f.Stat()
	if statErr == nil {
		statErr = owned(opened, true, 0755)
	}
	if statErr != nil || !sameObject(st, opened) {
		f.Close()
		return nil, errors.New("opened directory identity disagreement")
	}
	// Never allocate a complete unbounded directory listing before enforcing
	// the entry budget. Reserve queued entries immediately in the caller.
	entries, readErr := f.ReadDir(remaining + 1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	last, lastErr := f.Stat()
	closeErr := f.Close()
	if err = errors.Join(readErr, lastErr, closeErr); err != nil {
		return nil, err
	}
	if len(entries) > remaining {
		return nil, errors.New("tree member/name bound")
	}
	if !sameObject(st, last) {
		return nil, errors.New("directory changed while reading")
	}
	return entries, nil
}

func readTree(root *os.Root) (tree, error) {
	out := tree{files: map[string]member{}, meta: map[string]fs.FileInfo{}}
	count, total := 1, int64(0)
	queue := []string{"."}
	for next := 0; next < len(queue); next++ {
		dir := queue[next]
		st, err := root.Lstat(dir)
		if err != nil {
			return out, err
		}
		if err = owned(st, true, 0755); err != nil {
			return out, err
		}
		if previous, exists := out.meta[dir]; exists && !sameObject(previous, st) {
			return out, errors.New("queued directory identity disagreement")
		}
		out.meta[dir] = st
		entries, err := directoryEntries(root, dir, st, MaxTreeEntries-count)
		if err != nil {
			return out, err
		}
		count += len(entries)
		for _, entry := range entries {
			name := path.Join(dir, entry.Name())
			if !safeRelative(name) {
				return out, errors.New("tree member/name bound")
			}
			st, err := root.Lstat(name)
			if err != nil {
				return out, err
			}
			out.meta[name] = st
			if entry.IsDir() {
				if err = owned(st, true, 0755); err != nil {
					return out, err
				}
				out.dirs = append(out.dirs, name)
				queue = append(queue, name)
				continue
			}
			if err = owned(st, false, 0); err != nil {
				return out, err
			}
			if st.Size() < 0 || st.Size() > MaxTreeFileBytes || st.Size() > MaxTreeBytes-total {
				return out, errors.New("source tree byte bound")
			}
			data, err := readMember(root, name, st)
			if err != nil {
				return out, err
			}
			total += int64(len(data))
			out.files[name] = member{data, st.Mode()}
		}
	}
	return out, nil
}

func identity(t tree) TreeIdentity {
	var out TreeIdentity
	var names, modes []string
	for name, file := range t.files {
		names = append(names, name)
		modes = append(modes, fmt.Sprintf("%s\tf\t%04o\n", name, file.mode))
		out.Files++
		out.Bytes += int64(len(file.data))
	}
	for _, name := range t.dirs {
		modes = append(modes, name+"\td\t0755\n")
	}
	sort.Strings(names)
	sort.Strings(modes)
	content := sha256.New()
	for _, name := range names {
		fmt.Fprintf(content, "%s\t%x\n", name, sha256.Sum256(t.files[name].data))
	}
	copy(out.SHA256[:], content.Sum(nil))
	out.ModeSHA256 = sha256.Sum256([]byte(strings.Join(modes, "")))
	return out
}

// Prepare requires a caller-created, exclusively controlled 0700 fixture root,
// opened as an os.Root capability. Source is a relative 0755 tree beneath it;
// destination is one absent direct child, distinct from source's top component.
// All original files are singly linked, owned regular 0644/0755 files. The caller
// must exclude concurrent producers and supervise time/teardown separately.
// No command is run and no original file or existing destination is written.
func Prepare(root *os.Root, source, destination string, patch []byte, plan Plan, expected TreeIdentity) (CopyResult, error) {
	return prepare(root, source, destination, patch, plan, expected, nil)
}

// hook is private to behavioral tests; it is not a production caller capability.
func prepare(root *os.Root, source, destination string, patch []byte, plan Plan, expected TreeIdentity, hook func(string, string) error) (result CopyResult, err error) {
	if root == nil || !safeRelative(source) || !safeRelative(destination) || strings.Contains(destination, "/") || strings.Split(source, "/")[0] == destination {
		return result, errors.New("invalid source/destination boundary")
	}
	st, err := root.Stat(".")
	if err != nil {
		return result, err
	}
	if err = owned(st, true, 0700); err != nil {
		return result, err
	}
	if expected.Files < len(targets) || expected.Files > MaxTreeEntries || expected.Bytes < 0 || expected.Bytes > MaxTreeBytes || expected.SHA256 == ([32]byte{}) || expected.ModeSHA256 == ([32]byte{}) {
		return result, errors.New("invalid original tree receipt")
	}
	sourceStat, err := sourcePath(root, source)
	if err != nil {
		return result, err
	}
	src, err := root.OpenRoot(source)
	if err != nil {
		return result, err
	}
	defer src.Close()
	opened, err := src.Stat(".")
	if err != nil || !os.SameFile(sourceStat, opened) {
		return result, errors.New("source root identity disagreement")
	}
	original, err := readTree(src)
	if err != nil {
		return result, err
	}
	if identity(original) != expected {
		return result, errors.New("original tree receipt disagreement")
	}
	defer func() {
		boundaryNow, boundaryErr := root.Stat(".")
		if boundaryErr == nil {
			boundaryErr = owned(boundaryNow, true, 0700)
		}
		if boundaryErr == nil && !os.SameFile(st, boundaryNow) {
			boundaryErr = errors.New("fixture root identity disagreement")
		}
		err = errors.Join(err, boundaryErr)
		after, afterErr := readTree(src)
		current, namespaceErr := sourcePath(root, source)
		result.OriginalUnchanged = afterErr == nil && namespaceErr == nil && os.SameFile(sourceStat, current) && identity(after) == expected && sameObjects(original, after)
		if !result.OriginalUnchanged {
			err = errors.Join(err, errors.New("original tree postcondition unproven"), afterErr, namespaceErr)
		}
		if err != nil {
			result.Complete, result.Tree = false, TreeIdentity{}
		}
	}()
	sources := map[string][]byte{}
	for _, name := range targets {
		file, exists := original.files[name]
		if !exists {
			return result, errors.New("original omitted research target")
		}
		sources[name] = file.data
	}
	changed, err := Check(patch, sources, plan)
	if err != nil {
		return result, err
	}
	for name, data := range changed {
		original.files[name] = member{data, original.files[name].mode}
	}
	candidateID := identity(original)
	if candidateID.Bytes > MaxTreeBytes {
		return result, errors.New("candidate tree byte bound")
	}
	if hook != nil {
		if err = hook("validated", ""); err != nil {
			return result, err
		}
	}
	// Mkdir itself rejects every existing destination, including dangling links.
	if err = root.Mkdir(destination, 0700); err != nil {
		return result, err
	}
	result.Created = true
	dst, err := root.OpenRoot(destination)
	if err != nil {
		return result, err
	}
	defer dst.Close()
	destinationStat, err := dst.Stat(".")
	if err != nil {
		return result, err
	}
	sort.Strings(original.dirs)
	for _, name := range original.dirs {
		if err = dst.Mkdir(name, 0700); err != nil {
			return result, err
		}
	}
	var names []string
	for name := range original.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if hook != nil {
			if err = hook("write", name); err != nil {
				return result, err
			}
		}
		file := original.files[name]
		f, e := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return result, e
		}
		n, writeErr := f.Write(file.data)
		if writeErr == nil && n != len(file.data) {
			writeErr = io.ErrShortWrite
		}
		chmodErr := f.Chmod(file.mode)
		syncErr := f.Sync()
		closeErr := f.Close()
		result.BytesWritten += int64(n)
		if err = errors.Join(writeErr, chmodErr, syncErr, closeErr); err != nil {
			return result, err
		}
		result.FilesWritten++
	}
	for _, name := range original.dirs {
		if err = dst.Chmod(name, 0755); err != nil {
			return result, err
		}
	}
	if err = dst.Chmod(".", 0755); err != nil {
		return result, err
	}
	if hook != nil {
		if err = hook("copied", ""); err != nil {
			return result, err
		}
	}
	observed, err := readTree(dst)
	if err != nil {
		return result, err
	}
	destinationNow, err := root.Lstat(destination)
	if err != nil || !os.SameFile(destinationStat, destinationNow) || identity(observed) != candidateID {
		return result, errors.New("candidate tree postcondition disagreement")
	}
	result.Complete, result.Tree = true, candidateID
	return result, nil
}

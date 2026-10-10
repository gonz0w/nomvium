// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type copyFixture struct {
	fixture
	root  *os.Root
	dir   string
	files map[string][]byte
	modes map[string]fs.FileMode
	empty []string
}

// Declare fixture modes independently of the process creation mask.
func writeFixtureFile(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	if err := root.WriteFile(name, data, mode); err != nil {
		return err
	}
	return root.Chmod(name, mode)
}

func copyExample(t *testing.T) copyFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	f := copyFixture{fixture: example(), root: r, dir: dir, files: map[string][]byte{}, modes: map[string]fs.FileMode{}, empty: []string{"empty", "empty/nested"}}
	for name, data := range f.sources {
		f.files[name], f.modes[name] = data, 0644
	}
	// These represent build inputs and a read-only probe boundary. They must
	// remain identical in both trees even when all six targets change.
	for _, name := range []string{"Makefile", "configure", "util/ub_event.c", "unused/nested/README"} {
		f.files[name], f.modes[name] = []byte("unchanged\n"), 0644
	}
	f.modes["configure"] = 0755
	f.writeOriginal(t, "original")
	return f
}

func (f copyFixture) writeOriginal(t *testing.T, name string) {
	t.Helper()
	if err := f.root.Mkdir(name, 0755); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Chmod(name, 0755); err != nil {
		t.Fatal(err)
	}
	for file, data := range f.files {
		p := filepath.Join(f.dir, name, file)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, f.modes[file]); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, f.modes[file]); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range f.empty {
		if err := os.MkdirAll(filepath.Join(f.dir, name, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Explicitly preserve source directory modes even under a private umask.
	for _, dir := range f.directories() {
		if err := f.root.Chmod(name+"/"+dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
}

func (f copyFixture) directories() []string {
	set := map[string]bool{}
	for _, dir := range f.empty {
		set[dir] = true
	}
	for file := range f.files {
		for dir := filepath.ToSlash(filepath.Dir(file)); dir != "."; dir = filepath.ToSlash(filepath.Dir(dir)) {
			set[dir] = true
		}
	}
	var dirs []string
	for dir := range set {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// Compute the expected receipts independently of the adapter's filesystem walk
// and identity function, from the bytes/modes declared by the fixture.
func (f copyFixture) expected(candidate bool) TreeIdentity {
	var names, rows []string
	var out TreeIdentity
	for name := range f.files {
		names = append(names, name)
	}
	sort.Strings(names)
	var content strings.Builder
	for _, name := range names {
		data := f.files[name]
		if candidate {
			if changed, ok := f.want[name]; ok {
				data = changed
			}
		}
		out.Files++
		out.Bytes += int64(len(data))
		fmt.Fprintf(&content, "%s\t%x\n", name, sha256.Sum256(data))
		rows = append(rows, fmt.Sprintf("%s\tf\t%04o\n", name, f.modes[name]))
	}
	for _, dir := range f.directories() {
		rows = append(rows, dir+"\td\t0755\n")
	}
	sort.Strings(rows)
	out.SHA256 = sha256.Sum256([]byte(content.String()))
	out.ModeSHA256 = sha256.Sum256([]byte(strings.Join(rows, "")))
	return out
}

func (f copyFixture) checkContents(t *testing.T, name string, candidate bool) {
	t.Helper()
	for _, dir := range f.directories() {
		st, err := f.root.Lstat(name + "/" + dir)
		if err != nil || st.Mode() != fs.ModeDir|0755 {
			t.Fatalf("%s/%s directory mode: %v", name, dir, err)
		}
	}
	for file, original := range f.files {
		want := original
		if candidate {
			if data, ok := f.want[file]; ok {
				want = data
			}
		}
		data, err := f.root.ReadFile(name + "/" + file)
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("%s/%s content: %v", name, file, err)
		}
		st, err := f.root.Lstat(name + "/" + file)
		if err != nil || st.Mode() != f.modes[file] {
			t.Fatalf("%s/%s mode: %v", name, file, err)
		}
	}
}

func incomplete(t *testing.T, result CopyResult, err error, created, unchanged bool) {
	t.Helper()
	if err == nil || result.Complete || result.Tree != (TreeIdentity{}) || result.Created != created || result.OriginalUnchanged != unchanged {
		t.Fatalf("inaccurate failure observation: %+v / %v", result, err)
	}
}

func TestPrepareSeparateCompleteTree(t *testing.T) {
	f := copyExample(t)
	patch, plan := f.material()
	result, err := Prepare(f.root, "original", "candidate", patch, plan, f.expected(false))
	if err != nil || !result.Created || !result.Complete || !result.OriginalUnchanged || result.Tree != f.expected(true) || result.FilesWritten != len(f.files) || result.BytesWritten != result.Tree.Bytes {
		t.Fatalf("copy receipt: %+v / %v", result, err)
	}
	f.checkContents(t, "original", false)
	f.checkContents(t, "candidate", true)
	for file := range f.files {
		a, _ := f.root.Lstat("original/" + file)
		b, _ := f.root.Lstat("candidate/" + file)
		if os.SameFile(a, b) {
			t.Fatal("copied file shares original inode")
		}
	}
	// Mutating the research output can never modify original storage.
	if err := f.root.WriteFile("candidate/util/ub_event.c", []byte("changed after receipt\n"), 0644); err != nil {
		t.Fatal(err)
	}
	f.checkContents(t, "original", false)
}

func TestPrepareRejectsUnsafeOriginalBeforeCreation(t *testing.T) {
	for _, title := range []string{"file symlink", "internal file symlink", "hardlink", "directory symlink", "FIFO", "file mode", "directory mode", "root mode", "non-target content drift", "empty directory drift", "missing target", "unapproved tree", "unpinned mode", "oversized file", "aggregate bytes", "entry bound"} {
		t.Run(title, func(t *testing.T) {
			f := copyExample(t)
			patch, plan := f.material()
			expected := f.expected(false)
			name := "original/" + Targets()[0]
			var err error
			switch title {
			case "file symlink", "internal file symlink":
				err = f.root.Remove(name)
				if err == nil {
					target := "../../outside"
					if title == "internal file symlink" {
						target = "../util/ub_event.c"
					}
					err = f.root.Symlink(target, name)
				}
			case "hardlink":
				err = f.root.Link(name, "outside")
			case "directory symlink":
				err = f.root.Rename("original/services", "retired-services")
				if err == nil {
					err = f.root.Symlink("../retired-services", "original/services")
				}
			case "FIFO":
				err = f.root.Remove(name)
				if err == nil {
					err = syscall.Mkfifo(filepath.Join(f.dir, name), 0644)
				}
			case "file mode":
				err = f.root.Chmod(name, 0600)
			case "directory mode":
				err = f.root.Chmod("original/services", 0700)
			case "root mode":
				err = f.root.Chmod("original", 0700)
			case "non-target content drift":
				err = f.root.WriteFile("original/Makefile", []byte("different\n"), 0644)
			case "empty directory drift":
				err = f.root.Mkdir("original/unreviewed", 0755)
			case "missing target":
				err = f.root.Remove(name)
			case "unapproved tree":
				expected.SHA256[0] ^= 1
			case "unpinned mode":
				expected.ModeSHA256 = [32]byte{}
			case "oversized file", "aggregate bytes":
				size, count := int64(MaxTreeFileBytes+1), 1
				if title == "aggregate bytes" {
					size, count = MaxTreeFileBytes, 2
				}
				for i := 0; i < count; i++ {
					var file *os.File
					file, err = f.root.OpenFile(fmt.Sprintf("original/large%d", i), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
					if err != nil {
						break
					}
					err = errors.Join(file.Chmod(0644), file.Truncate(size), file.Close())
					if err != nil {
						break
					}
				}
			case "entry bound":
				for i := 0; i < MaxTreeEntries; i++ {
					err = writeFixtureFile(f.root, fmt.Sprintf("original/extra%04d", i), nil, 0644)
					if err != nil {
						break
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := Prepare(f.root, "original", "candidate", patch, plan, expected)
			incomplete(t, result, err, false, false)
			if _, err := f.root.Lstat("candidate"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("rejected input created destination")
			}
			if title == "oversized file" || title == "aggregate bytes" || title == "entry bound" {
				if !strings.Contains(err.Error(), "bound") {
					t.Fatalf("fixture missed resource gate: %v", err)
				}
			}
		})
	}
}

func TestPrepareBoundaryAndNoOverwrite(t *testing.T) {
	for _, title := range []string{"nil capability", "ambient root mode", "source traversal", "source absolute", "source ancestor symlink", "source control", "destination traversal", "destination nested", "source overlap", "destination file", "destination directory", "destination dangling symlink", "invalid patch", "invalid tree count"} {
		t.Run(title, func(t *testing.T) {
			f := copyExample(t)
			patch, plan := f.material()
			expected := f.expected(false)
			r, source, dest, unchanged := f.root, "original", "candidate", false
			var err error
			switch title {
			case "nil capability":
				r = nil
			case "ambient root mode":
				err = f.root.Chmod(".", 0755)
			case "source traversal":
				source = "original/../original"
			case "source absolute":
				source = filepath.Join(f.dir, "original")
			case "source ancestor symlink":
				err = f.root.Symlink("original", "alias")
				source = "alias/services"
			case "source control":
				source = "original\n"
			case "destination traversal":
				dest = "../outside"
			case "destination nested":
				dest = "nested/candidate"
			case "source overlap":
				dest = "original"
			case "destination file":
				err = f.root.WriteFile(dest, []byte("keep\n"), 0600)
				unchanged = true
			case "destination directory":
				err = f.root.Mkdir(dest, 0700)
				unchanged = true
			case "destination dangling symlink":
				err = f.root.Symlink("absent", dest)
				unchanged = true
			case "invalid patch":
				patch[0] ^= 1
				unchanged = true
			case "invalid tree count":
				expected.Files = 0
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := Prepare(r, source, dest, patch, plan, expected)
			incomplete(t, result, err, false, unchanged)
			f.checkContents(t, "original", false)
			if title == "destination file" {
				data, _ := f.root.ReadFile(dest)
				if string(data) != "keep\n" {
					t.Fatal("overwrote preexisting destination")
				}
			}
			if title == "destination dangling symlink" {
				target, _ := f.root.Readlink(dest)
				if target != "absent" {
					t.Fatal("overwrote dangling link")
				}
			}
		})
	}
}

func TestPrepareRetainsFailuresAndRechecksBothTrees(t *testing.T) {
	for _, title := range []string{"before creation", "interrupted fifth write", "exclusive-create collision", "fixture boundary mode drift", "candidate content drift", "candidate hardlink", "candidate namespace replacement", "original content drift", "original namespace replacement", "original identical file replacement", "original modification-time drift", "write ancestor escape"} {
		t.Run(title, func(t *testing.T) {
			f := copyExample(t)
			patch, plan := f.material()
			created, unchanged := title != "before creation", !strings.HasPrefix(title, "original")
			writes := 0
			hook := func(stage, name string) error {
				if title == "before creation" && stage == "validated" {
					return io.ErrUnexpectedEOF
				}
				if stage == "write" {
					writes++
					if title == "interrupted fifth write" && writes == 5 {
						return io.ErrShortWrite
					}
					if title == "exclusive-create collision" && writes == 5 {
						return f.root.WriteFile("candidate/"+name, []byte("keep collision\n"), 0644)
					}
					if title == "write ancestor escape" && name == "util/netevent.c" {
						if err := f.root.Remove("candidate/util"); err != nil {
							return err
						}
						return f.root.Symlink("../original/util", "candidate/util")
					}
				}
				if stage != "copied" {
					return nil
				}
				switch title {
				case "fixture boundary mode drift":
					return f.root.Chmod(".", 0755)
				case "candidate content drift":
					return f.root.WriteFile("candidate/Makefile", []byte("drift\n"), 0644)
				case "candidate hardlink":
					return f.root.Link("candidate/Makefile", "outside")
				case "candidate namespace replacement":
					if err := f.root.Rename("candidate", "retained"); err != nil {
						return err
					}
					return f.root.Symlink("retained", "candidate")
				case "original content drift":
					return f.root.WriteFile("original/util/ub_event.c", []byte("drift\n"), 0644)
				case "original identical file replacement":
					fileStat, err := f.root.Lstat("original/Makefile")
					if err != nil {
						return err
					}
					rootStat, err := f.root.Lstat("original")
					if err != nil {
						return err
					}
					if err := f.root.Rename("original/Makefile", "retired-Makefile"); err != nil {
						return err
					}
					if err := writeFixtureFile(f.root, "original/Makefile", f.files["Makefile"], 0644); err != nil {
						return err
					}
					// Preserve declared bytes/modes and observed modification times;
					// a different inode must still fail the immutable-original gate.
					if err := os.Chtimes(filepath.Join(f.dir, "original/Makefile"), fileStat.ModTime(), fileStat.ModTime()); err != nil {
						return err
					}
					return os.Chtimes(filepath.Join(f.dir, "original"), rootStat.ModTime(), rootStat.ModTime())
				case "original modification-time drift":
					return os.Chtimes(filepath.Join(f.dir, "original/Makefile"), time.Unix(1, 0), time.Unix(1, 0))
				case "original namespace replacement":
					if err := f.root.Rename("original", "retired"); err != nil {
						return err
					}
					f.writeOriginal(t, "original")
				}
				return nil
			}
			result, err := prepare(f.root, "original", "candidate", patch, plan, f.expected(false), hook)
			incomplete(t, result, err, created, unchanged)
			if created {
				if _, e := f.root.Lstat("candidate"); e != nil {
					t.Fatal("failure artifacts erased")
				}
			} else if _, e := f.root.Lstat("candidate"); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("premature destination")
			}
			if title == "interrupted fifth write" && (result.FilesWritten != 4 || !errors.Is(err, io.ErrShortWrite)) {
				t.Fatal("partial write observations lost")
			}
			if unchanged {
				f.checkContents(t, "original", false)
			}
			if !unchanged && !strings.Contains(err.Error(), "postcondition unproven") {
				t.Fatal("original uncertainty hidden")
			}
		})
	}
}

func TestPrepareConcurrentDistinctCandidates(t *testing.T) {
	f := copyExample(t)
	patch, plan := f.material()
	expected := f.expected(false)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got, err := Prepare(f.root, "original", fmt.Sprintf("candidate%d", i), patch, plan, expected)
			if err != nil || !got.Complete || !got.OriginalUnchanged || got.Tree != f.expected(true) {
				t.Errorf("concurrent copy: %+v / %v", got, err)
			}
		}(i)
	}
	wg.Wait()
	f.checkContents(t, "original", false)
}

func TestPrepareNestedSource(t *testing.T) {
	f := copyExample(t)
	if err := f.root.Mkdir("release", 0755); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Chmod("release", 0755); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Rename("original", "release/original"); err != nil {
		t.Fatal(err)
	}
	patch, plan := f.material()
	got, err := Prepare(f.root, "release/original", "candidate", patch, plan, f.expected(false))
	if err != nil || !got.Complete || !got.OriginalUnchanged || got.Tree != f.expected(true) {
		t.Fatalf("nested copy: %+v / %v", got, err)
	}
	f.checkContents(t, "release/original", false)
	f.checkContents(t, "candidate", true)
}

func TestPrepareInclusiveTreeBudgets(t *testing.T) {
	for _, title := range []string{"entries", "bytes", "candidate overflow"} {
		t.Run(title, func(t *testing.T) {
			f := copyExample(t)
			if title == "entries" {
				count := MaxTreeEntries - len(f.files) - len(f.directories()) - 1
				for i := 0; i < count; i++ {
					name := fmt.Sprintf("extra%04d", i)
					f.files[name], f.modes[name] = nil, 0644
					if err := writeFixtureFile(f.root, "original/"+name, nil, 0644); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				remaining := MaxTreeBytes - f.expected(false).Bytes
				for i, size := range []int64{MaxTreeFileBytes, remaining - MaxTreeFileBytes} {
					name := fmt.Sprintf("large%d", i)
					f.files[name], f.modes[name] = make([]byte, int(size)), 0644
					if err := writeFixtureFile(f.root, "original/"+name, f.files[name], 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if title == "candidate overflow" {
				name := Targets()[0]
				f.want[name] = []byte("head\nlonger\ntail\n")
				f.bodies[name] = strings.Replace(f.bodies[name], "+new\n", "+longer\n", 1)
			}
			patch, plan := f.material()
			expected := f.expected(false)
			got, err := Prepare(f.root, "original", "candidate", patch, plan, expected)
			if title == "candidate overflow" {
				incomplete(t, got, err, false, true)
				if !strings.Contains(err.Error(), "candidate tree byte bound") {
					t.Fatalf("missed candidate aggregate gate: %v", err)
				}
				if _, e := f.root.Lstat("candidate"); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("oversized candidate created output")
				}
				f.checkContents(t, "original", false)
				return
			}
			if err != nil || !got.Complete || !got.OriginalUnchanged || got.Tree != f.expected(true) {
				t.Fatalf("inclusive %s budget: %+v / %v", title, got, err)
			}
			f.checkContents(t, "original", false)
			f.checkContents(t, "candidate", true)
		})
	}
}

type changedStat struct {
	fs.FileInfo
	stat *syscall.Stat_t
}

func (s changedStat) Sys() any { return s.stat }

func TestOwnershipChecksWithoutChownPrivilege(t *testing.T) {
	f := copyExample(t)
	st, err := f.root.Lstat("original/Makefile")
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range []string{"UID", "GID", "link count"} {
		value := *st.Sys().(*syscall.Stat_t)
		switch title {
		case "UID":
			value.Uid++
		case "GID":
			value.Gid++
		case "link count":
			value.Nlink++
		}
		if err := owned(changedStat{st, &value}, false, 0); err == nil {
			t.Fatalf("accepted %s disagreement", title)
		}
	}
}

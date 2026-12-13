// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"os"
	"testing"
)

// Faults affect only an owned fixture. Both enrollment steps start with
// write-only descriptors, so the reader must have a separate close lifetime.
type enrollmentFaultFiles struct {
	ownerFiles
	fixture     *reviewFiles
	next, fault string
	afterWrite  func()
	afterRead   func()
	afterRename func()
	reads       int
}

func (f *enrollmentFaultFiles) write(fd int, data []byte) (int, error) {
	if f.fault == "corrupt-write" {
		data = bytes.Clone(data)
		data[0] ^= 1
	}
	return f.ownerFiles.write(fd, data)
}

func (f *enrollmentFaultFiles) pread(fd int, data []byte, off int64) (int, error) {
	n, err := f.ownerFiles.pread(fd, data, off)
	if f.fixture.held[fd] == f.next {
		f.reads++
		if f.fault == "second-read" && f.reads == 2 && n > 0 {
			data[0] ^= 1
		}
	}
	return n, err
}

func (f *enrollmentFaultFiles) close(fd int) error {
	next := f.fixture.held[fd] == f.next
	err := f.ownerFiles.close(fd)
	if next && err == nil {
		if f.reads == 0 && f.afterWrite != nil {
			f.afterWrite()
		}
		if f.reads > 0 && f.afterRead != nil {
			f.afterRead()
		}
		if f.reads > 0 && f.fault == "reader-close" {
			return ErrUnavailable // Only the fixture knows the close succeeded.
		}
	}
	return err
}

func (f *enrollmentFaultFiles) renameNext() error {
	err := f.ownerFiles.renameNext()
	if err == nil && f.afterRename != nil {
		f.afterRename()
	}
	return err
}

func replaceEnrollmentFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".retained"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentRefusesDriftBeforeRename(t *testing.T) {
	for _, fault := range []string{"corrupt-write", "second-read", "reader-close", "next", "late-next", "policy", "catalog", "lock"} {
		t.Run(fault, func(t *testing.T) {
			f, b, m, _, session := newReviewFiles(t)
			if m.Logout(session) != nil {
				t.Fatal("fixture logout")
			}
			f.stableDirectoryLinks = true
			state := f.path(ownerNames()[8])
			if err := os.Rename(state, state+".retained"); err != nil {
				t.Fatal(err)
			}
			files := &enrollmentFaultFiles{ownerFiles: f, fixture: f, next: ownerNext, fault: fault}
			if fault == "late-next" {
				files.afterRead = func() { replaceEnrollmentFile(t, f.path(ownerNext)) }
			}
			if name := map[string]string{"next": ownerNext, "policy": ownerNames()[3], "catalog": ownerNames()[9], "lock": ownerNames()[7]}[fault]; name != "" {
				files.afterWrite = func() { replaceEnrollmentFile(t, f.path(name)) }
			}
			var cell recordOwnerCell
			if err := cell.enroll(b, files, "openbsd"); err != ErrUnavailable || f.calls["rename"] != 0 {
				t.Fatal("failed to stop before rename", err, f.calls["rename"])
			}
			if _, err := os.Lstat(state); !os.IsNotExist(err) {
				t.Fatal("state no longer absent", err)
			}
			data, err := os.ReadFile(f.path(ownerNext))
			if fault == "corrupt-write" && len(data) > 0 {
				data[0] ^= 1
			}
			if err != nil || !bytes.Equal(data, cell.store.staged) || cell.store.outcome != checkpointUnchanged {
				t.Fatal("lost staged evidence or wrong outcome")
			}
			if fault == "reader-close" {
				if !cell.store.uncertain || len(f.held) != 1 || f.held[cell.store.held[7]] != ownerNames()[7] || f.calls["close:"+ownerNext] != 2 {
					t.Fatal("unknown reader cleanup did not retain just the lock")
				}
			} else if len(f.held) != 0 {
				t.Fatal("known descriptors leaked")
			}
			if cell.enroll(b, files, "openbsd") != ErrInitialized || f.calls["create"] != 1 {
				t.Fatal("enrollment retried")
			}
		})
	}
}

// Connected Mac APFS changes directory link count during first enrollment.
// Preserve that honest physical-adapter refusal separately from projected-target
// fixtures. It supplies no OpenBSD filesystem/durability qualification.
func TestEnrollmentAPFSDirectoryLinkRefusal(t *testing.T) {
	f, b, _, _, _ := newReviewFiles(t)
	if err := os.Rename(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".native-links-retained"); err != nil {
		t.Fatal(err)
	}
	s, err := loadRecordSeed(b, f)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.closeStartup(); s.closeLock() }()
	before := s.facts[6].links
	err = s.commit()
	actual, e := f.fstat(s.held[6])
	if e != nil {
		t.Fatal(e)
	}
	if actual.links == before {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != ErrUnavailable || s.outcome != checkpointUnchanged || !s.stateAbsent() || f.calls["rename"] != 0 {
		t.Fatal("changed physical directory metadata accepted")
	}
	data, e := os.ReadFile(f.path(ownerNext))
	if e != nil || !bytes.Equal(data, s.staged) {
		t.Fatal("wrong retained enrollment candidate")
	}
}

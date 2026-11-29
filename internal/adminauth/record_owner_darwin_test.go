// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

const reviewPolicy = "nomvium-owner-policy-v1\nprincipal=admin\nreference=public-fixture-policy\nincarnation=owner-a\nzone=lan\thome.arpa.\tforward\n"
const reviewCatalog = `{"records":[],"version":1,"zones":[{"id":"lan","kind":"forward","name":"home.arpa."}]}`
const reviewCandidate = `{"records":[{"id":"host","zone_id":"lan","name":"host.home.arpa.","type":"A","value":"192.0.2.7","ttl":60,"owner":{"kind":"manual","source":""}}],"version":1,"zones":[{"id":"lan","kind":"forward","name":"home.arpa."}]}`

// Retained real Mac files exercise flock, replacement, fsync and readback. Only
// the metadata ownership of synthetic root-role nodes is projected to UID 0.
// This does not exercise a protected root chain, actual /etc or OpenBSD runtime.
type reviewFiles struct {
	nativeVerifierFiles
	root                 string
	held                 map[int]string
	calls                map[string]int
	fault                string
	cell                 *recordOwnerCell
	stableDirectoryLinks bool
}

func (f *reviewFiles) path(name string) string {
	return filepath.Join(f.root, strings.TrimPrefix(name, "/"))
}
func (f *reviewFiles) role(name string, facts verifierFacts) verifierFacts {
	for _, node := range []string{"/usr", "/usr/local", "/usr/local/libexec", publisherEntryPath, "/usr/local/libexec/nomvium-management", "/usr/local/sbin", "/usr/local/sbin/nsd-checkzone", "/usr/local/sbin/nsd-control", "/usr/sbin", "/usr/sbin/unbound-control"} {
		if name == node {
			facts.uid = 0
		}
	}

	for _, i := range []int{5, 6, 8} {
		if name == publisherZoneNames()[i] {
			facts.uid = 0
			if i == 6 && f.stableDirectoryLinks {
				facts.links = 2
			}
		}
	}
	if name == publisherZoneNext {
		facts.uid = 0
	}

	for i, node := range publisherNames() {
		if name == node && (i == 3 || i >= 6) {
			facts.uid = 0
			if i == 6 || i == 8 || i == 9 {
				facts.gid = uint32(os.Getegid())
			}
			if i == 6 && f.stableDirectoryLinks {
				facts.links = 2
			}
		}
	}
	if name == publisherNext {
		facts.uid = 0
		facts.gid = uint32(os.Getegid())
	}

	if f.stableDirectoryLinks && name == ownerNames()[6] {
		facts.links = 2
	} // Explicit synthetic target metadata, never native proof.
	for _, node := range []int{0, 1, 2, 3, 4, 5, 9} {
		if name == ownerNames()[node] {
			facts.uid = 0
		}
	}
	return facts
}
func (f *reviewFiles) lstat(name string) (verifierFacts, error) {
	f.calls["lstat"]++
	facts, err := f.nativeVerifierFiles.lstat(f.path(name))
	return f.role(name, facts), err
}
func (f *reviewFiles) fstat(fd int) (verifierFacts, error) {
	facts, err := f.nativeVerifierFiles.fstat(fd)
	return f.role(f.held[fd], facts), err
}
func (f *reviewFiles) open(name string, dir bool) (int, error) {
	if name == ownerNames()[8] {
		f.calls["state-open"]++
	}
	fd, err := f.nativeVerifierFiles.open(f.path(name), dir)
	if err == nil {
		f.held[fd] = name
	}
	return fd, err
}
func (f *reviewFiles) openLock() (int, error) {
	fd, err := syscall.Open(f.path(ownerNames()[7]), syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		f.held[fd] = ownerNames()[7]
	}
	return fd, err
}
func (f *reviewFiles) lock(fd int) error {
	f.calls["lock"]++
	return syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
}
func (f *reviewFiles) pread(fd int, data []byte, off int64) (int, error) {
	f.calls["read"]++
	n, err := f.nativeVerifierFiles.pread(fd, data, off)
	if f.fault == "short-read" {
		return n - 1, err
	}
	if f.fault == "retire-before" && f.held[fd] == ownerNames()[8] {
		f.cell.retire()
	}
	if f.fault == "readback" && f.calls["state-open"] == 2 && n > 0 {
		data[0] ^= 1
	}
	return n, err
}
func (f *reviewFiles) createNext() (int, error) {
	f.calls["create"]++
	if f.fault == "retire-after" {
		f.cell.retire()
	}
	fd, err := syscall.Open(f.path(ownerNext), syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err == nil {
		f.held[fd] = ownerNext
	}
	return fd, err
}
func (f *reviewFiles) write(fd int, data []byte) (int, error) {
	f.calls["write"]++
	if f.fault == "short-write" {
		return syscall.Write(fd, data[:len(data)/2])
	}
	if f.fault == "write-error" {
		return 0, errors.New("synthetic write refusal")
	}
	n, err := syscall.Write(fd, data)
	if err == nil && f.fault == "state-appears" {
		file, e := os.OpenFile(f.path(ownerNames()[8]), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if e != nil {
			return n, e
		}
		_, e = file.Write([]byte("appeared-state-retained"))
		closeErr := file.Close()
		if e != nil {
			return n, e
		}
		if closeErr != nil {
			return n, closeErr
		}
	}
	return n, err
}
func (f *reviewFiles) sync(fd int) error {
	if f.held[fd] == ownerNames()[6] {
		f.calls["directory-sync"]++
		if f.fault == "directory-sync" {
			return errors.New("synthetic sync refusal")
		}
	} else {
		f.calls["file-sync"]++
		if f.fault == "file-sync" {
			return errors.New("synthetic sync refusal")
		}
	}
	return syscall.Fsync(fd)
}
func (f *reviewFiles) renameNext() error {
	f.calls["rename"]++
	if f.fault == "rename" {
		return errors.New("synthetic rename refusal")
	}
	return syscall.Rename(f.path(ownerNext), f.path(ownerNames()[8]))
}
func (f *reviewFiles) close(fd int) error {
	name, held := f.held[fd]
	if !held {
		panic("fixture repeated an unowned numeric close")
	}
	f.calls["close:"+name]++
	err := f.nativeVerifierFiles.close(fd)
	delete(f.held, fd)
	// Injection is AFTER a real known successful close. Only the test harness
	// knows that proof; source must retain lock and refuse on the returned error.
	if err == nil && (f.fault == "nonlock-close" && name == ownerNames()[8] || f.fault == "lock-close" && name == ownerNames()[7]) {
		return errors.New("synthetic uncertain close")
	}
	return err
}

// Fixed synthetic frame construction is test input, never product seeding or an
// expected-output oracle. Expected generation/revision/bytes come from the frozen
// contract, existing independent codec literals and R-M03 result comparison.
func reviewCheckpoint(policy string, generation uint64, phase byte) []byte {
	var payload bytes.Buffer
	payload.WriteByte(7)
	payload.WriteString("owner-a")
	_ = binary.Write(&payload, binary.BigEndian, generation)
	digest := sha256.Sum256([]byte(policy))
	payload.Write(digest[:])
	payload.WriteByte(phase)
	_ = binary.Write(&payload, binary.BigEndian, uint32(len(reviewCatalog)))
	payload.WriteString(reviewCatalog)
	payload.WriteByte(0) // No historical acknowledgement.
	if phase == 1 {
		payload.WriteByte(0)
	} else {
		payload.WriteByte(1)
		_ = binary.Write(&payload, binary.BigEndian, generation)
		revision := sha256.Sum256(append([]byte("nomvium-record-draft-v1\n"), []byte(reviewCatalog)...))
		payload.Write(revision[:])
		payload.Write(make([]byte, 32))
		payload.Write([]byte{1, 1, 3})
		payload.WriteString("lan")
	}
	var frame bytes.Buffer
	frame.WriteString("nomvium-owner-checkpoint-v1\n")
	_ = binary.Write(&frame, binary.BigEndian, uint32(payload.Len()))
	frame.Write(payload.Bytes())
	checksum := sha256.Sum256(append([]byte("nomvium-owner-checkpoint-checksum-v1\n"), frame.Bytes()...))
	frame.Write(checksum[:])
	return frame.Bytes()
}

func newReviewFiles(t *testing.T) (*reviewFiles, *Bootstrap, *Manager, *fixtureProvider, *Context) {
	t.Helper()
	parent := filepath.Join("..", "..", ".tools", "owner-review-fixtures")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(parent, "retained-")
	if err != nil {
		t.Fatal(err)
	}
	f := &reviewFiles{root: root, held: map[int]string{}, calls: map[string]int{}}
	for _, name := range []string{"/etc/nomvium", "/var/db/nomvium-management"} {
		if err := os.MkdirAll(f.path(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string][]byte{ownerNames()[3]: []byte(reviewPolicy), ownerNames()[9]: []byte(reviewCatalog), ownerNames()[7]: {}, ownerNames()[8]: reviewCheckpoint(reviewPolicy, 7, 1)} {
		mode := os.FileMode(0o600)
		if name == ownerNames()[3] || name == ownerNames()[9] {
			mode = 0o644
		}
		if err := os.WriteFile(f.path(name), value, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		// Only fixture-owned descriptors with independent known-live ownership.
		// No close retry after uncertainty: injection already closed its FD and
		// deleted it. Retained files are never removed or rewritten by cleanup.
		for fd := range f.held {
			if err := f.nativeVerifierFiles.close(fd); err != nil {
				t.Error("fixture close failed")
			}
			delete(f.held, fd)
		}
	})
	m, p, b, _ := httpFixture(t, map[string]any{"authority": ""})
	p.arrange(int64(0), []string{"ascending", "all255"})
	raw := publicPattern("ascending")
	s, err := m.Login(CLI, base64.RawURLEncoding.EncodeToString(raw[:]), nil)
	if err != nil {
		t.Fatal(err)
	}
	return f, b, m, p, s.Context()
}

func TestConnectedOwnerCurrentReviewRealFiles(t *testing.T) {
	f, b, m, _, ctx := newReviewFiles(t)
	var cell recordOwnerCell
	f.cell = &cell
	o, err := cell.start(b, f, "openbsd")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.held) != 1 || f.calls["write"] != 1 || f.calls["rename"] != 1 || f.calls["directory-sync"] != 1 {
		t.Fatal("startup ownership/order")
	}
	stored, err := os.ReadFile(f.path(ownerNames()[8]))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := ownercheckpoint.Parse(stored)
	if err != nil || cp.Summary().Generation != 8 || cp.Summary().HasAck {
		t.Fatal("not exact committed startup")
	}
	data, stamp, err := o.Current(ctx)
	if err != nil || string(data) != reviewCatalog || stamp.Generation != 8 || stamp.Incarnation != "owner-a" {
		t.Fatal("current admission")
	}
	data[0] ^= 1
	candidate, err := records.ParseDraft([]byte(reviewCandidate))
	if err != nil {
		t.Fatal(err)
	}
	preview, err := o.Review(ctx, stamp, candidate)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := records.ParseDraft([]byte(reviewCatalog))
	expected, _ := records.PreviewManualChange(base, candidate)
	if !bytes.Equal(preview.Export(), expected.Export()) {
		t.Fatal("incomplete R-M03 review")
	}
	_, err = o.Review(ctx, records.AuthorityStamp{}, candidate)
	if err != records.ErrStaleAuthority {
		t.Fatal("stale authority accepted")
	}
	after, err := os.ReadFile(f.path(ownerNames()[8]))
	if err != nil || !bytes.Equal(after, stored) || f.calls["write"] != 1 {
		t.Fatal("review persisted candidate")
	}
	if m.state.http != nil || m.state.authenticated != 0 {
		t.Fatal("owner depends on HTTP/reset budget")
	}
	copyOwner := *o
	copyOwner.Retire()
	if out, _, err := o.Current(ctx); err != ErrUnavailable || out != nil || len(f.held) != 0 {
		t.Fatal("copied retirement")
	}
	// A distinct private process-lifetime fixture sees the durable generation.
	var restarted recordOwnerCell
	f.cell = &restarted
	o2, err := restarted.start(b, f, "openbsd")
	if err != nil {
		t.Fatal(err)
	}
	_, stamp, err = o2.Current(ctx)
	if err != nil || stamp.Generation != 9 {
		t.Fatal("startup generation reused")
	}
	o2.Retire()
}

func TestConnectedOwnerFaultsRetainEvidence(t *testing.T) {
	for _, fault := range []string{"short-read", "short-write", "write-error", "file-sync", "rename", "directory-sync", "readback", "nonlock-close", "retire-before", "retire-after"} {
		t.Run(fault, func(t *testing.T) {
			f, b, _, _, _ := newReviewFiles(t)
			var cell recordOwnerCell
			f.cell, f.fault = &cell, fault
			o, err := cell.start(b, f, "openbsd")
			if err == nil || o != nil || cell.active {
				t.Fatal("fault exposed owner")
			}
			if f.calls["write"] > 1 || f.calls["rename"] > 1 {
				t.Fatal("I/O retried")
			}
			if fault == "retire-before" && f.calls["create"] != 0 {
				t.Fatal("write after prior retirement")
			}
			if (fault == "short-write" || fault == "write-error") && f.calls["rename"] != 0 {
				t.Fatal("renamed partial next")
			}
			if fault == "nonlock-close" && (f.calls["close:"+ownerNames()[8]] != 1 || f.calls["close:"+ownerNames()[7]] != 0 || len(f.held) != 1) {
				t.Fatal("uncertain close refunded lock")
			}
			state, readErr := os.ReadFile(f.path(ownerNames()[8]))
			if readErr != nil {
				t.Fatal(readErr)
			}
			cp, parseErr := ownercheckpoint.Parse(state)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			wantGen := uint64(7)
			if fault == "directory-sync" || fault == "readback" || fault == "retire-after" {
				wantGen = 8
			}
			if cp.Summary().Generation != wantGen {
				t.Fatal("wrong retained disk outcome")
			}
			if _, err := cell.start(b, f, "openbsd"); err != ErrInitialized {
				t.Fatal("failed startup retried")
			}
		})
	}
}

func TestConnectedOwnerPolicyLockAndInputRefusals(t *testing.T) {
	for _, which := range []string{"principal", "reference", "incarnation", "digest", "zone", "next", "lock", "missing-state", "max", "pending", "recovery", "mode", "link"} {
		t.Run(which, func(t *testing.T) {
			f, b, _, _, _ := newReviewFiles(t)
			policy := reviewPolicy
			switch which {
			case "principal":
				policy = strings.ReplaceAll(policy, "principal=admin", "principal=other")
			case "reference":
				policy = strings.ReplaceAll(policy, "reference=public-fixture-policy", "reference=other")
			case "incarnation":
				policy = strings.ReplaceAll(policy, "incarnation=owner-a", "incarnation=other")
			case "digest":
				if err := os.WriteFile(f.path(ownerNames()[8]), reviewCheckpoint(reviewPolicy+"other\n", 7, 1), 0o600); err != nil {
					t.Fatal(err)
				}
			case "zone":
				policy = strings.ReplaceAll(policy, "home.arpa.", "other.home.arpa.")
			case "next":
				if err := os.WriteFile(f.path(ownerNext), []byte("retained"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "lock":
				fd, err := syscall.Open(f.path(ownerNames()[7]), syscall.O_RDWR|syscall.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := syscall.Close(fd); err != nil {
						t.Error(err)
					}
				})
				if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			case "missing-state":
				// Preserve the synthetic original under a new name rather than delete.
				if err := os.Rename(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".retained"); err != nil {
					t.Fatal(err)
				}
			case "max":
				if err := os.WriteFile(f.path(ownerNames()[8]), reviewCheckpoint(policy, math.MaxUint64, 1), 0o600); err != nil {
					t.Fatal(err)
				}
			case "pending":
				if err := os.WriteFile(f.path(ownerNames()[8]), reviewCheckpoint(policy, 7, 2), 0o600); err != nil {
					t.Fatal(err)
				}
			case "recovery":
				if err := os.WriteFile(f.path(ownerNames()[8]), reviewCheckpoint(policy, 7, 3), 0o600); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(f.path(ownerNames()[8]), 0o644); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.Link(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".link"); err != nil {
					t.Fatal(err)
				}
			}
			if policy != reviewPolicy {
				if err := os.WriteFile(f.path(ownerNames()[3]), []byte(policy), 0o644); err != nil {
					t.Fatal(err)
				}
				if which != "digest" {
					if err := os.WriteFile(f.path(ownerNames()[8]), reviewCheckpoint(policy, 7, 1), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			var cell recordOwnerCell
			f.cell = &cell
			if o, err := cell.start(b, f, "openbsd"); err == nil || o != nil || f.calls["create"] != 0 {
				t.Fatal("invalid input admitted")
			}
			if which == "lock" && f.calls["state-open"] != 0 {
				t.Fatal("loaded state before lock")
			}
		})
	}
}

func TestConnectedOwnerFinalAuthAndSharedCapacity(t *testing.T) {
	for _, change := range []string{"wrong-manager", "logout", "expiry", "poison", "retire", "capacity", "worker", "lock-close"} {
		t.Run(change, func(t *testing.T) {
			f, b, m, p, ctx := newReviewFiles(t)
			var cell recordOwnerCell
			f.cell = &cell
			o, err := cell.start(b, f, "openbsd")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(o.Retire)
			if change == "wrong-manager" {
				_, _, _, _, other := newReviewFiles(t)
				if _, _, err := o.Current(other); err != ErrUnauthenticated {
					t.Fatal(err)
				}
				return
			}
			if change == "capacity" {
				var held []workHandle
				for i := 0; i < 16; i++ {
					h, _, err := m.reserveHTTP(authenticatedWork)
					if err != nil {
						t.Fatal(err)
					}
					held = append(held, h)
				}
				if _, _, err := o.Current(ctx); err != ErrBusy {
					t.Fatal(err)
				}
				for _, h := range held {
					h.release()
				}
				return
			}
			if change == "lock-close" {
				f.fault = change
				o.Retire()
				o.Retire()
				if !cell.store.uncertain || f.calls["close:"+ownerNames()[7]] != 1 {
					t.Fatal("uncertain lock close retried")
				}
				return
			}
			held, err := o.begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if change == "worker" {
				if _, _, err := o.Current(ctx); err != ErrBusy {
					t.Fatal(err)
				}
			} else if change == "logout" {
				if err := m.Logout(ctx); err != nil {
					t.Fatal(err)
				}
			} else if change == "expiry" {
				p.arrange(int64(31*time.Second), nil)
			} else if change == "poison" {
				p.arrange(int64(-1), nil)
			} else if change == "retire" {
				o.Retire()
				if len(f.held) != 1 {
					t.Fatal("retired busy lock released")
				}
			}
			err = o.admit(ctx)
			if change != "worker" && err == nil {
				t.Fatal("late revocation admitted output")
			}
			o.release(held)
			if m.state.authenticated != 0 {
				t.Fatal("reservation leaked")
			}
		})
	}
}

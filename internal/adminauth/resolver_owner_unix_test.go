//go:build openbsd || darwin

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Intercepted owner expectations. All process/wait/close
// leaves below are intercepted; synthetic profiles are not native issuers.
func resolverBounds() resolverOwnerResources {
	b := publisherRoleBound{data: 16, stack: 16, nofile: 16, other: 16, entry: 48}
	return resolverOwnerResources{owner: b, resolver: b, envelope: filterResourceEnvelope{
		p: b, updater: b, helper: b,
		fixed: publisherFixedResources{owner: 48, resolver: 48, authority: 48},
	}}
}
func TestResolverOwnerGroupAndForkBounds(t *testing.T) {
	r := resolverBounds()
	if _, _, ok := r.charge(); !ok {
		t.Fatal("bounded source envelope refused")
	}
	for _, mutate := range []func(*resolverOwnerResources){
		func(r *resolverOwnerResources) { r.owner.data = publisherOwnerMaximumBytes },
		func(r *resolverOwnerResources) { r.resolver.data = publisherResolverMaximumBytes },
		func(r *resolverOwnerResources) { r.resolver.other = ^uint64(0) },
		func(r *resolverOwnerResources) { r.envelope.fixed.owner-- },
		func(r *resolverOwnerResources) { r.envelope.fixed.resolver-- },
		func(r *resolverOwnerResources) { r.owner.entry = publisherOwnerMaximumBytes + 1 },
	} {
		bad := r
		mutate(&bad)
		if _, _, ok := bad.charge(); ok {
			t.Fatal("overflow/over-group/fork overlap admitted")
		}
	}
}
func TestResolverOwnerRefusalAndCopies(t *testing.T) {
	cell := new(resolverOwnerCell)
	o, err := cell.prepare(nil, nil, nil)
	if err == nil || o == nil || cell.retained.Load() != o || o.active != nil || o.effects {
		t.Fatal("missing qualification caused effects")
	}
	if _, err := cell.prepare(nil, nil, nil); err == nil {
		t.Fatal("original cell replayed")
	}
	copy := resolverOwner{self: o, cell: o.cell, qualified: o.qualified, identity: o.identity}
	if copy.admission() == nil {
		t.Fatal("copied owner admitted")
	}
}
func TestResolverOriginalWaitAndStopSource(t *testing.T) {
	for _, status := range []syscall.WaitStatus{0, 7 << 8, syscall.WaitStatus(syscall.SIGTERM)} {
		releases, waits := 0, 0
		p := &publisherOSChild{process: &os.Process{Pid: 43}, startPID: 43,
			wait4: func(pid int, out *syscall.WaitStatus, flags int, _ *syscall.Rusage) (int, error) {
				waits++
				*out = status
				return pid, nil
			},
			release: func() error { releases++; return nil },
		}
		s, done, err := p.poll()
		if err != nil || !done || !s.known || releases != 1 || s.success != (status == 0) {
			t.Fatal("terminal process/DNS distinctions lost")
		}
		if _, _, err := p.poll(); err != nil || waits != 1 || releases != 1 {
			t.Fatal("terminal receipt consumed twice")
		}
		if p.stop() == nil {
			t.Fatal("reaped child signaled")
		}
	}
	for _, failure := range []string{"wrong", "stop", "trap", "wait", "release"} {
		p := &publisherOSChild{process: &os.Process{Pid: 43}, startPID: 43,
			wait4: func(pid int, out *syscall.WaitStatus, flags int, _ *syscall.Rusage) (int, error) {
				if failure == "wrong" {
					return pid + 1, nil
				}
				if failure == "wait" {
					return -1, syscall.ECHILD
				}
				if failure == "stop" {
					*out = syscall.WaitStatus((int(syscall.SIGSTOP) << 8) | 0177)
				}
				if failure == "trap" {
					*out = syscall.WaitStatus((int(syscall.SIGTRAP) << 8) | 0177)
				}
				return pid, nil
			}, release: func() error {
				if failure == "release" {
					return syscall.EIO
				}
				return nil
			},
		}
		if _, _, err := p.poll(); err == nil || !p.unknown {
			t.Fatal("unknown lifetime became retirement")
		}
	}
	stops := 0
	p := &publisherOSChild{process: &os.Process{Pid: 43}, startPID: 43, kill: func() error { stops++; return nil }}
	if p.stop() != nil || p.stop() == nil || stops != 1 {
		t.Fatal("stop was retried")
	}
}

// Source-only fixed owner fixture: every filesystem/process leaf is synthetic.
// No synthetic q or manually arranged history is an installed/native issuer.
type resolverFiles struct {
	names                 map[string]verifierFacts
	fds                   map[int]verifierFacts
	image                 []byte
	next, locks, closes   int
	lockError, closeError bool
}

func newResolverFiles() *resolverFiles {
	f := &resolverFiles{names: make(map[string]verifierFacts), fds: make(map[int]verifierFacts), image: []byte("inert resolver fixture"), next: 20}
	for i, name := range []string{"/", "/var", "/var/db", "/var/db/nomvium-publication", publisherInstallLock, "/usr", "/usr/local", "/usr/local/libexec", publisherEntryPath, "/usr/sbin", resolverDaemonPath} {
		v := verifierFacts{device: 1, inode: uint64(i + 1), links: 2, mode: 0o040755}
		if name == publisherInstallLock {
			v.mode, v.links = 0o100600, 1
		}
		if name == publisherEntryPath || name == resolverDaemonPath {
			v.mode, v.links, v.size = 0o100755, 1, int64(len(f.image))
		}
		f.names[name] = v
	}
	f.fds[3] = f.names[publisherInstallLock]
	return f
}
func (*resolverFiles) effectiveUID() int64 { return 0 }
func (f *resolverFiles) lstat(n string) (verifierFacts, error) {
	v, ok := f.names[n]
	if !ok {
		return v, ErrUnavailable
	}
	return v, nil
}
func (f *resolverFiles) fstat(fd int) (verifierFacts, error) {
	v, ok := f.fds[fd]
	if !ok {
		return v, ErrUnavailable
	}
	return v, nil
}
func (f *resolverFiles) open(n string, dir bool) (int, error) {
	v, ok := f.names[n]
	if !ok || (v.mode&0o170000 == 0o040000) != dir {
		return -1, ErrUnavailable
	}
	fd := f.next
	f.next++
	f.fds[fd] = v
	return fd, nil
}
func (f *resolverFiles) pread(_ int, b []byte, off int64) (int, error) {
	return copy(b, f.image[off:]), nil
}
func (f *resolverFiles) close(fd int) error {
	f.closes++
	if f.closeError {
		return ErrUnavailable
	}
	delete(f.fds, fd)
	return nil
}
func (f *resolverFiles) installCloexec(fd int) error {
	if fd != 3 {
		return ErrUnavailable
	}
	return nil
}
func (f *resolverFiles) installLock(fd int, ex bool) error {
	if fd != 3 || !ex {
		panic("owner reopened or changed its lease description")
	}
	f.locks++
	if f.lockError {
		return syscall.EAGAIN
	}
	return nil
}

type resolverQualification struct {
	id            publisherUpdateIdentity
	resources     resolverOwnerResources
	files         *resolverFiles
	drift         bool
	retirementErr error
	onRetirement  func(*resolverOwner, *resolverLifetime)
	onDaemon      func(*resolverOwner) error
}

func (*resolverQualification) admission() error { return nil }
func (*resolverQualification) inherited(fd int, v verifierFacts) error {
	if fd != 3 || !installFacts(v, 4) {
		return ErrUnavailable
	}
	return nil
}
func (q *resolverQualification) binding() (publisherUpdateIdentity, resolverOwnerResources, error) {
	return q.id, q.resources, nil
}
func (q *resolverQualification) current(*resolverOwner) error {
	if q.drift {
		return ErrUnavailable
	}
	return nil
}
func (q *resolverQualification) daemonAdmission(o *resolverOwner) error {
	if q.onDaemon != nil {
		return q.onDaemon(o)
	}
	return nil
}
func (q *resolverQualification) sequentialRetirement(o *resolverOwner, l *resolverLifetime) error {
	if q.onRetirement != nil {
		q.onRetirement(o, l)
	}
	return q.retirementErr
}
func (q *resolverQualification) executableDigest(string) (string, error) {
	return publisherDigest(q.files.image), nil
}
func resolverFixture(t *testing.T, calls *resolverOwnerCalls) (*resolverOwner, *resolverFiles, *resolverQualification) {
	t.Helper()
	f := newResolverFiles()
	q := &resolverQualification{id: publisherUpdateIdentity{strings.Repeat("a", 64), strings.Repeat("b", 64)}, resources: resolverBounds(), files: f}
	o, err := new(resolverOwnerCell).prepare(q, f, calls)
	if err != nil {
		t.Fatal(err)
	}
	return o, f, q
}
func TestResolverActualStartFailureAndCleanup(t *testing.T) {
	for _, fault := range []string{"none", "partial", "close", "drift", "wait", "release"} {
		t.Run(fault, func(t *testing.T) {
			starts, closes, stops, waits, releases := 0, 0, 0, 0, 0
			calls := &resolverOwnerCalls{
				openNull: func() (*os.File, error) { return new(os.File), nil },
				closeNull: func(*os.File) error {
					closes++
					if fault == "close" {
						return ErrUnavailable
					}
					return nil
				},
				start: func(path string, a []string, p *os.ProcAttr) (*os.Process, error) {
					starts++
					if path != publisherEntryPath || !slices.Equal(a, []string{publisherEntryPath, "resolver-daemon", "-d", "-p", "-c", filterControlConfig}) || len(p.Files) != 3 || p.Sys.Credential != nil || !p.Sys.Setpgid {
						t.Fatal("nonfixed daemon composition")
					}
					if fault == "partial" {
						return &os.Process{Pid: 43}, ErrUnavailable
					}
					return &os.Process{Pid: 43}, nil
				},
				wait4: func(pid int, s *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
					waits++
					if fault == "wait" {
						return -1, syscall.EINTR
					}
					if waits == 1 {
						return 0, nil
					}
					*s = syscall.WaitStatus(syscall.SIGKILL)
					return pid, nil
				},
				kill: func(*os.Process) error { stops++; return nil },
				release: func(*os.Process) error {
					releases++
					if fault == "release" {
						return ErrUnavailable
					}
					return nil
				},
			}
			o, _, q := resolverFixture(t, calls)
			q.drift = fault == "drift"
			err := o.start()
			if (err == nil) != (fault == "none" || fault == "wait" || fault == "release") {
				t.Fatal("start uncertainty lost")
			}
			if o.start() == nil || starts > 1 || closes > 1 {
				t.Fatal("start/close replay")
			}
			if fault == "drift" {
				if starts != 0 {
					t.Fatal("drift launched")
				}
				return
			}
			_ = o.retire()
			beforeWait, beforeStop := waits, stops
			_ = o.retire()
			if waits != beforeWait || stops != beforeStop || stops > 1 || releases > 1 {
				t.Fatal("cleanup retried")
			}
			if fault == "partial" || fault == "close" || fault == "wait" || fault == "release" {
				if !o.uncertain || o.active.retired {
					t.Fatal("poison refunded by cleanup")
				}
			}
			if fault == "partial" || fault == "close" {
				if releases != 1 || waits != 2 || stops != 1 {
					t.Fatal("poison prevented exact-child cleanup")
				}
			}
		})
	}
}

type resolverAction struct{ admitted, replaced int }

func (a *resolverAction) admission(publisherUpdateIdentity) error { a.admitted++; return nil }
func (a *resolverAction) replace() error                          { a.replaced++; return nil }
func TestResolverFullPackageLiveRefusesBeforeEffects(t *testing.T) {
	o, f, _ := resolverFixture(t, nil)
	a := new(resolverAction)
	before := f.closes
	if o.replace(a) == nil || a.admitted != 0 || a.replaced != 0 || f.locks != 0 || f.closes != before {
		t.Fatal("live owner supplied package authority")
	}
	if o.replace(a) == nil || f.locks != 0 || a.admitted != 0 {
		t.Fatal("repeated live upgrade acquired authority")
	}
}
func TestResolverCleanupDeadlineRetainsCharge(t *testing.T) {
	o, _, _ := resolverFixture(t, nil)
	l := o.active
	l.started, l.launchAttempted = true, true
	l.original.process = &os.Process{Pid: 43}
	l.original.startPID = 43
	l.original.wait4 = func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error) { return 0, nil }
	stops := 0
	l.original.kill = func() error { stops++; return nil }
	if o.cleanupBefore(l, time.Now()) == nil || !o.uncertain || l.retired || stops != 1 {
		t.Fatal("timeout refunded original lifetime")
	}
	if o.cleanupBefore(l, time.Now()) == nil || stops != 1 {
		t.Fatal("cleanup deadline retried")
	}
}

type resolverStockQualification struct{ resources filterResourceEnvelope }

func (*resolverStockQualification) admission(*filterStore, *publisherInstallation) error { return nil }
func (q *resolverStockQualification) resourceEnvelope() (filterResourceEnvelope, error) {
	return q.resources, nil
}
func (*resolverStockQualification) executableDigest(string) (string, error) {
	return "", ErrNativeQualification
}
func (*resolverStockQualification) stockProfile(*filterStore) error { return ErrNativeQualification }

func TestResolverFixedCompositionAdmissionAndBorrow(t *testing.T) {
	// The fixed installed composition refuses before preparing its global cell
	// or invoking native store/process leaves when the real producer is absent.
	if err := runInstalledResolverOwner(context.Background(), nil, nil); err != ErrNativeQualification {
		t.Fatal("missing producer reached native composition")
	}
	if err := RunResolverOwner(context.Background()); err != ErrNativeQualification {
		t.Fatal("public factory issued qualification")
	}
	for _, different := range []bool{false, true} {
		o, _, _ := resolverFixture(t, nil)
		l := o.active
		l.started, l.launchAttempted, l.setupKnown, l.nullCloseAttempted = true, true, true, true
		l.original.process = &os.Process{Pid: 43}
		l.original.startPID = 43
		l.original.wait4 = func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error) { return 0, nil }
		s, _, seed, _, _ := stockSeedFixture(t)
		s.state = &filterState{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation, Phase: "Prepared", MaxGeneration: 1, Initial: seed}
		l.borrowed = s
		input := s
		if different {
			input = new(filterStore)
		}
		q := &resolverStockQualification{resources: o.resources.envelope}
		// This exact source call must pass the prebound-borrow gate and reach
		// actual control/state validation. Missing Prepared/q still refuses;
		// this is not a synthetic successful load or manufactured Clean.
		if o.firstLoad(context.Background(), input, q, time.Now().Add(time.Minute), 1) == nil || l.loaded {
			t.Fatal("missing actual state manufactured Clean")
		}
		if l.loadAttempted == different {
			t.Fatal("same-store composition did not reach actual control validation")
		}
		if l.borrowed != s {
			t.Fatal("partial/different store custody replaced")
		}
		if o.firstLoad(context.Background(), s, q, time.Now().Add(time.Minute), 1) == nil {
			t.Fatal("first load replayed")
		}
	}
}

// These cycles exercise actual store/current-load/control methods. Only the
// immutable native qualification and OS leaves are synthetic; no profile is
// issued and no daemon/process/signal/credential operation is performed.
type sequentialStockQualification struct {
	*currentStockQualification
	owner *resolverOwner
	fault *string
}

func (q *sequentialStockQualification) resourceEnvelope() (filterResourceEnvelope, error) {
	if q.owner.active.ordinal > 1 && *q.fault == "new-profile" {
		return filterResourceEnvelope{}, ErrNativeQualification
	}
	return q.envelope, nil
}
func (q *sequentialStockQualification) stockProfile(s *filterStore) error {
	if s == nil || s.policy == nil || s.state == nil || s.policy.ResolverMode != filtering.StockResolverMode || !s.state.validate(s.policy, s.policyHash) {
		return ErrNativeQualification
	}
	return nil // Synthetic only: actual guard/class/index/profile remains absent.
}

type resolverCycle struct {
	alterReply                       func(string) string
	t                                *testing.T
	owner                            *resolverOwner
	qualification                    *resolverQualification
	stock                            *sequentialStockQualification
	files                            *currentStoreFiles
	filesSource                      ownerFiles
	paths                            map[string]string
	stopped                          map[*os.Process]bool
	starts, stops, releases, helpers int
	fault                            string
	cancel                           context.CancelFunc
	requests                         chan os.Signal
}

func resolverCycleFixture(t *testing.T) *resolverCycle {
	return resolverCycleFixtureMode(t, false)
}
func resolverCycleFixtureMode(t *testing.T, prepared bool) *resolverCycle {
	return resolverCycleWithFault(t, prepared, "")
}
func resolverCycleWithFault(t *testing.T, prepared bool, drift string, extra ...filtering.EnrolledSource) *resolverCycle {
	t.Helper()
	return resolverCycleWithRoles(t, prepared, drift, false, extra...)
}

func resolverCycleWithRoles(t *testing.T, prepared bool, drift string, management bool, extra ...filtering.EnrolledSource) *resolverCycle {
	t.Helper()
	s, files, currentCalls, paths := currentFilesWithRoles(t, "b", true, management, extra...)
	if prepared {
		// Exercise both actual recordStore commits, not a fabricated loaded mark.
		p, _ := s.policy.compilerPolicy()
		p.RPZSlot = "a"
		cat, err := os.ReadFile(filepath.Join(paths[filterNames()[6]], "filter.catalog"))
		if err != nil {
			t.Fatal(err)
		}
		manual, err := os.ReadFile(filepath.Join(paths[filterNames()[2]], "filter.manual"))
		if err != nil {
			t.Fatal(err)
		}
		var rpz bytes.Buffer
		candidate, err := filtering.CompileRetained(p, s.state.Sources, s.state.Catalog, bytes.NewReader(cat), bytes.NewReader(manual), io.Discard, &rpz, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(paths["/var/unbound/nomvium"], "filter-a.rpz"), rpz.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{filepath.Join(paths[filterNames()[6]], "filter.catalog.previous"), filepath.Join(paths[filterNames()[2]], "filter.manual.previous"), filepath.Join(paths["/var/unbound/nomvium"], "filter-b.rpz")} {
			if err := os.Remove(name); err != nil {
				t.Fatal(err)
			}
		}
		initial := &filterInitial{Candidate: candidate, Manual: s.state.AckManual, Sources: s.state.Sources}
		s.state = &filterState{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation, Phase: "Prepared", MaxGeneration: 1, Initial: initial}
		data, _ := json.Marshal(s.state)
		enrollment, _ := json.Marshal(filterEnrollment{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation, Profile: s.policy.Profile, Initial: initial})
		for name, b := range map[string][]byte{filterNames()[8]: data, filterNames()[9]: enrollment} {
			files.nodes[name].data = b
			files.nodes[name].facts.size = int64(len(b))
		}
		s.disk.staged = bytes.Clone(data)
		s.enrollmentHash = publisherDigest(enrollment)
	}
	s.disk.closeLock() // The fixture's preparatory writer is known closed.
	c := &resolverCycle{t: t, files: files, filesSource: files, paths: paths, stopped: make(map[*os.Process]bool), requests: make(chan os.Signal, 1)}
	calls := &resolverOwnerCalls{current: currentCalls, storeFiles: func() ownerFiles { return c.filesSource },
		openNull: func() (*os.File, error) { return new(os.File), nil }, closeNull: func(*os.File) error { return nil },
		start: func(path string, argv []string, p *os.ProcAttr) (*os.Process, error) {
			c.starts++
			if path != publisherEntryPath || len(argv) != 6 || argv[1] != "resolver-daemon" || len(p.Files) != 3 {
				t.Fatal("nonfixed sequential daemon")
			}
			if c.starts == 2 && c.fault == "new-partial" {
				return &os.Process{Pid: 43}, ErrUnavailable
			}
			return &os.Process{Pid: 43}, nil // Deliberately reuse the PID, never the object.
		},
		wait4: func(pid int, out *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
			l := c.owner.active
			if c.fault == "unexpected" {
				return pid, nil
			}
			if !c.stopped[l.original.process] {
				return 0, nil
			}
			switch c.fault {
			case "old-wait":
				return -1, syscall.ECHILD
			case "old-wrong":
				return pid + 1, nil
			case "old-stopped":
				*out = syscall.WaitStatus((int(syscall.SIGSTOP) << 8) | 0177)
				return pid, nil
			}
			*out = syscall.WaitStatus(syscall.SIGKILL)
			return pid, nil
		},
		kill: func(p *os.Process) error { c.stops++; c.stopped[p] = true; return nil },
		release: func(*os.Process) error {
			c.releases++
			if c.fault == "old-release" {
				return ErrUnavailable
			}
			if c.fault == "cancel-after-stop" {
				c.cancel()
			}
			return nil
		},
	}
	calls.control = &filterControlCalls{publisherOSCalls: publisherOSCalls{
		openNull: func() (*os.File, error) { return os.OpenFile(os.DevNull, os.O_RDWR, 0) },
		start: func(path string, argv []string, p *os.ProcAttr) (*os.Process, error) {
			l := c.owner.active
			index := l.control.count - 1
			c.helpers++
			if index == 0 && drift != "" {
				if drift == filterNext {
					files.nodes[filterNext] = &filterNode{}
				} else {
					files.nodes[drift].facts.inode++
				}
			}
			if path != publisherEntryPath || argv[1] != "filter-control" || len(p.Files) != 3 {
				t.Fatal("nonfixed sequential helper")
			}
			selected, generation := l.borrowed.state.Slot, l.borrowed.state.AckGeneration
			if initial := l.borrowed.state.Initial; initial != nil {
				selected, generation = initial.Candidate.Slot, initial.Candidate.Generation
			}
			want, _ := startupStockCommands(selected)[index].arguments(true)
			if !slices.Equal(argv[2:], want) {
				t.Fatal("wrong lifetime commands")
			}
			reply := "ok\n"
			if index == 4 {
				reply = "nomvium-rpz-a.\tno serial\nnomvium-rpz-b.\tno serial\n"
				reply = strings.Replace(reply, "nomvium-rpz-"+selected+".\tno serial", "nomvium-rpz-"+selected+".\tserial "+strconv.FormatUint(uint64(generation), 10), 1)
			}
			if index == 7 {
				reply = "ok removed 0 rrsets, 0 messages and 0 key entries\n"
			}
			if l.ordinal > 1 && c.fault == "new-command" {
				reply = "bad\n"
			}
			if c.alterReply != nil {
				reply = c.alterReply(reply)
			}
			if _, err := p.Files[1].Write([]byte(reply)); err != nil {
				t.Fatal(err)
			}
			if l.ordinal > 1 && index == 8 {
				if c.fault == "new-reader" {
					if l.control.current.files[0].file.Close() != nil {
						t.Fatal("fixture reader close")
					}
				}
				if c.fault == "new-writer" {
					files.failClose = l.borrowed.disk.held[8]
				}
			}
			return &os.Process{Pid: 100 + c.helpers}, nil
		},
		wait4: func(pid int, out *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
			*out = 0
			return pid, nil
		},
		kill: func(*os.Process) error { return nil }, release: func(*os.Process) error { return nil },
	}}
	o, install, q := resolverFixture(t, calls)
	c.owner, c.qualification = o, q
	v := install.names[resolverDaemonPath]
	install.names[filterControlPath] = v
	q.onDaemon = func(o *resolverOwner) error {
		if o.active.ordinal > 1 && c.fault == "new-admission" && o.active.original.process != nil {
			return ErrNativeQualification
		}
		if o.active.ordinal > 1 && c.fault == "cancel-before-start" {
			c.cancel()
		}
		return nil
	}
	q.onRetirement = func(*resolverOwner, *resolverLifetime) {
		if c.fault == "cancel-after-ordinal" {
			c.cancel()
		}
	}
	c.stock = &sequentialStockQualification{currentStockQualification: &currentStockQualification{envelope: o.resources.envelope}, owner: o, fault: &c.fault}
	opening := o.openStartupStore()
	o.active.opening, o.active.borrowed = opening, opening.store
	if opening.prepareStartup(o.currentCalls()) != nil || o.start() != nil {
		t.Fatal("fixture initial start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	until, _ := ctx.Deadline()
	err := o.firstLoad(ctx, opening.store, c.stock, until, 1)
	cancel()
	if drift != "" && err == nil {
		t.Fatal("drift admitted")
	}
	if drift == "" && (err != nil || !o.active.loaded || !o.active.inputsClosed()) {
		t.Fatal("actual initial guarded load failed", err)
	}
	t.Cleanup(func() {
		for _, l := range []*resolverLifetime{o.active, o.previous} {
			if l == nil {
				continue
			}
			if l.control != nil {
				disposeCurrentFixture(l.control.current)
				if seed := l.control.seed; seed != nil {
					for i := range seed.files {
						h := &seed.files[i]
						if h.file != nil && !h.attempted {
							_ = h.file.Close()
							h.attempted = true
						}
					}
					for i, r := range seed.dirs {
						if r != nil && !seed.dirClosed[i] {
							_ = r.Close()
							seed.dirClosed[i] = true
						}
					}
				}
			}
			if l.opening != nil {
				disposeCurrentFixture(l.opening.current)
			}
		}
	})
	return c
}
func TestResolverPreparedObservedStoreCommits(t *testing.T) {
	c := resolverCycleFixtureMode(t, true)
	l := c.owner.active
	observed, ok := l.control.root.disk.files.(*resolverStoreFiles)
	if !ok || observed.count != 34 || !observed.knownClosed() || !slices.Equal(c.files.trace, []string{"Loading", "Clean"}) ||
		l.control.root.state.Phase != "Clean" || l.control.root.state.AckGeneration != 1 || l.control.seed == nil || c.helpers != 9 {
		t.Fatal("Prepared composition lost tracked created/readback ownership")
	}
}
func TestResolverSequentialSuccessIdentityAndBoundedHistory(t *testing.T) {
	c := resolverCycleFixture(t)
	o := c.owner
	state := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	first := o.active
	oldControl := first.control
	for ordinal := uint64(2); ordinal < 6; ordinal++ {
		old := o.active
		r := o.requestRestart()
		if r == nil || o.requestRestart() != nil {
			t.Fatal("request did not coalesce")
		}
		c.requests <- syscall.SIGUSR1
		if err := o.restart(context.Background(), r, c.stock, c.requests); err != nil {
			t.Fatal("sequential restart", err)
		}
		if o.active == old || o.active.original == old.original || o.active.ordinal != ordinal || o.ordinal != ordinal || o.previous != old ||
			!old.fullyRetired() || !o.active.loaded || o.active.original.startPID != old.original.startPID {
			t.Fatal("lifetime/PID/rolling identity lost")
		}
		if old.control.resolverLife != old || old.receipt() == nil || old.receipt().child != old.original {
			t.Fatal("old child/receipt was overwritten")
		}
		if o.controlAdmission(oldControl) == nil || o.uncertain {
			t.Fatal("stale control reached/poisoned new life")
		}
		if o.restart(context.Background(), r, c.stock, c.requests) == nil {
			t.Fatal("old observed token reattached")
		}
		if len(c.requests) != 0 || c.starts != int(ordinal) || c.stops != int(ordinal-1) {
			t.Fatal("queued notice/overlapping launch")
		}
		if !bytes.Equal(state, c.files.nodes[filterNames()[8]].data) || len(c.files.trace) != 0 {
			t.Fatal("restart mutated Clean/freshness")
		}
	}
	if first == o.active || first == o.previous || first.original.receipt == nil {
		t.Fatal("bounded history reset an evicted object")
	}
	if c.owner.installation.held[4] != 3 || c.owner.installation.uncertain {
		t.Fatal("same SH lost")
	}
}
func TestResolverSequentialKnownRejectionBeforeStop(t *testing.T) {
	for _, fault := range []string{"busy", "nonclean", "drift"} {
		t.Run(fault, func(t *testing.T) {
			c := resolverCycleFixture(t)
			o := c.owner
			old := o.active
			switch fault {
			case "busy":
				c.filesSource = &resolverStoreFault{currentStoreFiles: c.files, lockError: syscall.EWOULDBLOCK}
			case "nonclean":
				state := *old.control.root.state
				state.Phase = "Updating"
				data, err := json.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				node := c.files.nodes[filterNames()[8]]
				node.data = data
				node.facts.size = int64(len(data))
			case "drift":
				if err := os.WriteFile(filepath.Join(c.paths[filterNames()[6]], "filter.catalog"), []byte("drift\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := o.requestRestart()
			if r == nil {
				t.Fatal("no admitted request")
			}
			err := o.restart(context.Background(), r, c.stock, c.requests)
			if err == nil || o.uncertain || o.active != old || !old.loaded || old.frozen || old.opening != nil || c.starts != 1 || c.stops != 0 || c.files.lockHeld {
				t.Fatal("known rejection stopped/replaced old child", err)
			}
			if fault == "busy" && err != ErrBusy {
				t.Fatal("raw busy conflict lost")
			}
		})
	}
}
func TestResolverSequentialUnknownForbidsNewLaunch(t *testing.T) {
	for _, fault := range []string{"old-wait", "old-wrong", "old-stopped", "old-release", "native-tail", "store-partial", "store-close", "old-helper", "old-reader", "old-temp", "new-partial", "new-admission", "new-profile", "new-command", "new-reader", "new-writer", "unexpected"} {
		t.Run(fault, func(t *testing.T) {
			c := resolverCycleFixture(t)
			o := c.owner
			old := o.active
			c.fault = fault
			if fault == "native-tail" {
				c.qualification.retirementErr = ErrNativeQualification
			}
			if fault == "store-partial" {
				c.filesSource = &resolverStoreFault{currentStoreFiles: c.files, partial: true}
			}
			if fault == "store-close" {
				c.filesSource = &resolverStoreFault{currentStoreFiles: c.files, lockError: syscall.EWOULDBLOCK, onLock: func() { c.files.failClose = c.files.next }}
			}
			if fault == "old-helper" {
				old.control.history[0].charged = 1
			}
			if fault == "old-reader" {
				old.control.current.closeAttempted = false
			}
			if fault == "old-temp" {
				old.null = new(os.File)
			}
			r := o.requestRestart()
			if r != nil {
				_ = o.restart(context.Background(), r, c.stock, c.requests)
			}
			if !o.uncertain || o.requestRestart() != nil {
				t.Fatal("unknown lifecycle/profile refunded authority", fault)
			}
			newStarted := strings.HasPrefix(fault, "new-")
			if !newStarted && c.starts != 1 || newStarted && c.starts != 2 {
				t.Fatal("wrong launch count after unknown", fault, c.starts)
			}
			if newStarted && o.active.loaded {
				t.Fatal("new unknown load acknowledged")
			}
			if !newStarted && o.active != old {
				t.Fatal("unknown old lifetime overwritten")
			}
			if o.resources != c.qualification.resources || o.installation.held[4] != 3 {
				t.Fatal("unknown refunded/changed group/SH")
			}
		})
	}
}

func (c *resolverCycle) publishedRotationCheck() func() {
	c.t.Helper()
	return c.publishedPairCheck("a", "b", 3)
}

func (c *resolverCycle) publishedPairCheck(active, previous string, generation uint32) func() {
	t := c.t
	t.Helper()
	ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	var state filterState
	if json.Unmarshal(ledger, &state) != nil || state.Phase != "Clean" || state.AckGeneration != generation ||
		state.Slot != active || state.Previous == nil || state.Previous.Slot != previous {
		t.Fatal("unexpected published revisions")
	}
	db, manual, rpz := c.paths[filterNames()[6]], c.paths[filterNames()[2]], c.paths["/var/unbound/nomvium"]
	files := map[string]string{
		filepath.Join(db, "filter.catalog"):             state.Catalog.SHA256,
		filepath.Join(db, "filter.catalog.previous"):    state.Previous.Catalog.SHA256,
		filepath.Join(manual, "filter.manual"):          state.AckManual,
		filepath.Join(manual, "filter.manual.previous"): state.Previous.Manual,
		filepath.Join(rpz, "filter-"+active+".rpz"):     state.RPZ.SHA256,
		filepath.Join(rpz, "filter-"+previous+".rpz"):   state.Previous.RPZ.SHA256,
	}
	return func() {
		t.Helper()
		if !bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) || c.files.nodes[filterNext] != nil {
			t.Fatal("restart changed publication evidence")
		}
		for path, digest := range files {
			if data, err := os.ReadFile(path); err != nil || publisherDigest(data) != digest {
				t.Fatal("lost published or previous artifact", filepath.Base(path), err)
			}
		}
	}
}

// Once retirement starts, a failed restart cannot be treated as a refusal
// that leaves the original resolver available for another request.
func TestStockRefreshRetirement(t *testing.T) {
	for _, fault := range []string{
		"cancel-after-stop", "cancel-after-ordinal", "cancel-before-start",
		"old-wait", "old-wrong", "old-stopped", "old-release", "native-tail",
		"new-partial", "new-admission", "new-profile", "new-command", "new-reader", "new-writer",
	} {
		t.Run(fault, func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			o := c.owner
			old := o.active
			request := c.queueAcrossRotation(ctx)
			checkPublished := c.publishedRotationCheck()
			c.fault, c.cancel = fault, cancel
			if fault == "native-tail" {
				c.qualification.retirementErr = ErrNativeQualification
			}
			err := o.restart(ctx, request, c.stock, c.requests)
			if strings.HasPrefix(fault, "cancel-") && (!o.shutdown || o.uncertain || !old.fullyRetired()) {
				t.Fatalf("canceled transition: shutdown=%v uncertain=%v retired=%v", o.shutdown, o.uncertain, old.fullyRetired())
			}
			if err == nil || o.transitioning || o.pending != nil || len(c.requests) != 0 || c.stops != 1 ||
				o.requestRestart() != nil || o.restart(t.Context(), request, c.stock, c.requests) != ErrNativeQualification {
				t.Fatal("failed transition retained restart authority", err)
			}
			switch {
			case strings.HasPrefix(fault, "cancel-"):
				if err != context.Canceled || o.uncertain || c.starts != 1 || c.releases != 1 || !old.fullyRetired() ||
					c.files.lockHeld || len(c.files.fd) != 0 {
					t.Fatal("cancellation lost known retirement or leaked the writer", err)
				}
				if (o.active == old) != (fault == "cancel-after-stop") ||
					o.active != old && (o.active.launchAttempted || o.active.receipt() != nil || o.active.borrowed != nil || o.active.opening != nil) {
					t.Fatal("unexpected launch or wait authority after cancellation")
				}
			case strings.HasPrefix(fault, "new-"):
				if !o.uncertain || o.active == old || o.previous != old || !old.fullyRetired() || c.starts != 2 || o.active.loaded {
					t.Fatal("uncertain replacement acknowledged or lost the retired original")
				}
			default:
				if !o.uncertain || o.active != old || c.starts != 1 || old.fullyRetired() {
					t.Fatal("uncertain retirement permitted replacement")
				}
			}
			checkPublished()
		})
	}
}

// The replacement can acquire a real process identity before cancellation
// is observed. A reused PID must never transfer the old child's receipt.
func TestStockRefreshLaunchCancellation(t *testing.T) {
	for _, fault := range []string{"open", "start", "close", "partial", "close-error", "wait", "wrong", "stopped", "release"} {
		t.Run(fault, func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			o := c.owner
			old := o.active
			request := c.queueAcrossRotation(ctx)
			checkPublished := c.publishedRotationCheck()
			helpers := c.helpers
			open, start, closeNull := o.calls.openNull, o.calls.start, o.calls.closeNull
			closes := 0
			o.calls.openNull = func() (*os.File, error) {
				if fault == "open" {
					cancel()
				}
				return open()
			}
			o.calls.start = func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
				child, err := start(path, argv, attr)
				if fault != "close" && fault != "close-error" {
					cancel()
				}
				switch fault {
				case "partial":
					return child, ErrUnavailable
				case "wait", "wrong", "stopped", "release":
					// Reuse the wait/release fault only after the original retired.
					c.fault = "old-" + fault
				}
				return child, err
			}
			o.calls.closeNull = func(f *os.File) error {
				closes++
				if fault == "close" || fault == "close-error" {
					cancel()
				}
				if fault == "close-error" {
					return ErrUnavailable
				}
				return closeNull(f)
			}
			err := o.restart(ctx, request, c.stock, c.requests)
			next := o.active
			if ctx.Err() != context.Canceled || closes != 1 || !old.fullyRetired() || o.previous != old ||
				next == old || next.loaded || c.helpers != helpers || o.transitioning || o.pending != nil ||
				len(c.requests) != 0 || o.requestRestart() != nil || o.restart(t.Context(), request, c.stock, c.requests) != ErrNativeQualification {
				t.Fatal("cancellation lost retirement evidence or admitted more work", err)
			}
			if fault != "open" && (c.starts != 2 || next.original.process == old.original.process || next.original.startPID != old.original.startPID) {
				t.Fatal("expected distinct children with the same PID")
			}
			switch fault {
			case "open", "start", "close":
				if err != context.Canceled || !o.shutdown || o.uncertain || c.files.lockHeld || len(c.files.fd) != 0 ||
					next.opening != nil || next.borrowed != nil || !next.inputsClosed() {
					t.Fatal("known cancellation lost cleanup", err)
				}
				if fault == "open" {
					if c.starts != 1 || c.stops != 1 || c.releases != 1 || next.launchAttempted || next.receipt() != nil {
						t.Fatal("invented a replacement before launch")
					}
				} else if c.stops != 2 || c.releases != 2 || !next.fullyRetired() || next.receipt() == old.receipt() {
					t.Fatal("replacement did not retire independently")
				}
			default:
				if err != ErrUnavailable || !o.uncertain || !next.uncertain || next.receipt() != nil {
					t.Fatal("cancellation concealed uncertain setup or cleanup", err)
				}
				if fault == "partial" || fault == "close-error" {
					if c.stops != 1 || c.releases != 1 || next.setupKnown {
						t.Fatal("partial launch treated as confirmed")
					}
				} else if c.stops != 2 || !next.original.unknown || next.original.reaped != (fault == "release") {
					t.Fatal("lost replacement wait or release outcome")
				}
			}
			checkPublished()
		})
	}
}

// Keep the expected prefix independent of startupStockCommands.
func replacementLoadCommands(slot string) []string {
	return []string{
		"local_zone . refuse", "rpz_disable nomvium-rpz-a.", "rpz_disable nomvium-rpz-b.",
		"auth_zone_reload nomvium-rpz-" + slot + ".", "list_auth_zones", "rpz_enable nomvium-rpz-" + slot + ".",
		"flush_requestlist", "flush_zone .", "local_zone_remove .",
	}
}

func TestStockRefreshReplacementSerial(t *testing.T) {
	const (
		current  = "nomvium-rpz-a.\tserial 3\n"
		previous = "nomvium-rpz-b.\tserial 2\n"
		original = "nomvium-rpz-a.\tserial 1\n"
	)
	for _, tc := range []struct {
		name, reply string
		accept      bool
	}{
		{"reordered", previous + current, true},
		{"metadata", "nomvium-rpz-a.\tserial 3\t since 0 2026-01-01T00:00:00\n" + previous, true},
		{"original", original + previous, false},
		{"rollback", "nomvium-rpz-a.\tserial 2\n" + previous, false},
		{"future", "nomvium-rpz-a.\tserial 4\n" + previous, false},
		{"wrong-slot", "nomvium-rpz-b.\tserial 3\n" + original, false},
		{"missing", "nomvium-rpz-a.\tno serial\n" + previous, false},
		{"duplicate", current + original, false},
		{"invalid-peer", current + "nomvium-rpz-b.\tserial 02\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			request := c.queueAcrossRotation(ctx)
			checkPublished := c.publishedRotationCheck()
			c.checkReplacementSerial(ctx, request, "a", 3, tc.reply, tc.accept)
			checkPublished()
		})
	}
}

func TestStockRefreshRejectedGeneration(t *testing.T) {
	const (
		seed      = "nomvium-rpz-a.\tserial 1\n"
		published = "nomvium-rpz-b.\tserial 2\n"
		rejected  = "nomvium-rpz-b.\tserial 3\n"
	)
	for _, tc := range []struct {
		name, reply string
		accept      bool
	}{
		{"acknowledged", seed + published, true},
		{"reordered", published + seed, true},
		{"rejected", seed + rejected, false},
		{"seed", seed + "nomvium-rpz-b.\tserial 1\n", false},
		{"wrong-slot", "nomvium-rpz-a.\tserial 2\n" + rejected, false},
		{"missing", seed + "nomvium-rpz-b.\tno serial\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			request := c.queueThroughFeed(ctx)
			c.checkRefreshTurn(ctx, refreshTurn{generation: 3, now: 86500, feeds: []string{"bad.example\n"}},
				refreshFault{name: "malformed", restart: keepRestartQueued})
			checkPublished := c.publishedPairCheck("b", "a", 2)
			c.checkReplacementSerial(ctx, request, "b", 2, tc.reply, tc.accept)
			state := c.owner.active.control.root.state
			if state.MaxGeneration != 3 || state.AckGeneration != 2 || state.Slot != "b" ||
				state.LastSuccess != 100 || state.LastAttempt != 86500 || state.Failure != "source-rejected" {
				t.Fatal("replacement lost the last good feed or rejection")
			}
			checkPublished()
		})
	}
}

func TestStockRefreshRetryGeneration(t *testing.T) {
	const (
		current  = "nomvium-rpz-a.\tserial 4\n"
		rollback = "nomvium-rpz-b.\tserial 2\n"
		feed     = "second.example\n"
	)
	for _, fault := range []string{"malformed", "stale-worker"} {
		for _, tc := range []struct {
			name, reply string
			accept      bool
		}{
			{"recovered", current + rollback, true},
			{"reordered", rollback + current, true},
			{"rejected", "nomvium-rpz-a.\tserial 3\n" + rollback, false},
			{"rollback", "nomvium-rpz-a.\tserial 2\n" + rollback, false},
			{"seed", "nomvium-rpz-a.\tserial 1\n" + rollback, false},
			{"wrong-slot", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 4\n", false},
		} {
			t.Run(fault+"/"+tc.name, func(t *testing.T) {
				c := resolverCycleWithRoles(t, true, "", true)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				request := c.queueThroughFeed(ctx)
				c.checkRefreshTurn(ctx, refreshTurn{generation: 3, now: 86500, feeds: []string{"rejected.example\n"}},
					refreshFault{name: fault, restart: keepRestartQueued})
				checkRejected := c.publishedPairCheck("b", "a", 2)
				for _, now := range []uint64{86499, 172899} {
					c.checkRefreshTurn(ctx, refreshTurn{now: now}, refreshFault{name: "early", restart: keepRestartQueued})
					checkRejected()
				}
				c.checkRefreshTurn(ctx, refreshTurn{"b", "a", current + rollback, 4, 172900, []string{feed}},
					refreshFault{restart: keepRestartQueued})
				checkRecovered := c.publishedPairCheck("a", "b", 4)
				c.checkReplacementSerial(ctx, request, "a", 4, tc.reply, tc.accept)
				state := c.owner.active.control.root.state
				if state.MaxGeneration != 4 || state.AckGeneration != 4 || state.Slot != "a" ||
					state.LastAttempt != 172900 || state.LastSuccess != 172900 || state.Failure != "" ||
					len(state.Sources) != 1 || state.Sources[0].Bytes != int64(len(feed)) ||
					state.Sources[0].SHA256 != publisherDigest([]byte(feed)) {
					t.Fatal("replacement lost the successful retry or source receipt")
				}
				checkRecovered()
				c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
			})
		}
	}
}

func (c *resolverCycle) checkReplacementSerial(ctx context.Context, request *resolverRestartRequest, slot string, generation uint32, reply string, accept bool) {
	t := c.t
	t.Helper()
	o := c.owner
	old := o.active
	var commands []string
	start := o.calls.control.start
	o.calls.control.start = func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
		if len(argv) < 5 {
			t.Fatal("missing control command")
		}
		command := strings.Join(argv[4:], " ")
		commands = append(commands, command)
		if command == "list_auth_zones" {
			c.alterReply = func(string) string { return reply }
			defer func() { c.alterReply = nil }()
		}
		return start(path, argv, attr)
	}
	err := o.restart(ctx, request, c.stock, c.requests)
	next := o.active
	want := replacementLoadCommands(slot)
	if !accept {
		want = want[:5]
	}
	if !slices.Equal(commands, want) || next.control == nil || next.control.count != len(want) ||
		c.starts != 2 || c.stops != 1 || next == old || !old.fullyRetired() ||
		o.pending != nil || len(c.requests) != 0 || o.transitioning || !next.loadAttempted || next.loaded != accept {
		t.Fatal("unexpected replacement load", commands, err)
	}
	for _, a := range next.control.history[:len(want)] {
		if a == nil || !a.terminal || a.charged != 0 {
			t.Fatal("successful helper did not retire")
		}
	}
	if accept {
		if err != nil || o.uncertain || next.uncertain || c.files.lockHeld ||
			next.control.root.state.Slot != slot || next.control.root.state.AckGeneration != generation {
			t.Fatal("current serial did not load cleanly", err)
		}
	} else if err != ErrUnavailable || !o.uncertain || !next.uncertain || !next.frozen ||
		!c.files.lockHeld || next.borrowed == nil || next.borrowed != next.control.root || c.files.lockFD != next.borrowed.disk.held[7] ||
		o.requestRestart() != nil {
		t.Fatal("rejected serial lost writer or allowed restart", err)
	}
	if o.restart(ctx, request, c.stock, c.requests) == nil {
		t.Fatal("consumed restart replayed")
	}
}

func TestStockRefreshLoadInterruption(t *testing.T) {
	commands := replacementLoadCommands("a")
	for _, fault := range []string{"reply", "empty", "truncated", "repeated", "limit", "oversize", "cancel", "wait", "release", "exit", "signal", "wrong-pid", "stopped", "partial", "partial-running"} {
		for index, command := range commands {
			t.Run(fault+"/"+command, func(t *testing.T) {
				c := resolverCycleWithRoles(t, true, "", true)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				o := c.owner
				old := o.active
				request := c.queueAcrossRotation(ctx)
				checkPublished := c.publishedRotationCheck()
				calls := o.calls.control
				start, wait, release := calls.start, calls.wait4, calls.release
				helpers := c.helpers
				var seen []string
				waits, releases, kills := 0, 0, 0
				var target *os.Process
				partial := fault == "partial" || fault == "partial-running"
				noReap := fault == "wait" || fault == "wrong-pid" || fault == "stopped"
				calls.start = func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
					if len(argv) < 5 || argv[2] != "-c" || argv[3] != filterControlConfig {
						t.Fatal("unexpected helper arguments", argv)
					}
					seen = append(seen, strings.Join(argv[4:], " "))
					if len(seen) == index+1 {
						c.alterReply = func(reply string) string {
							switch fault {
							case "reply":
								return "bad\n"
							case "empty":
								return ""
							case "truncated":
								return reply[:len(reply)-1]
							case "repeated":
								return reply + reply
							case "limit":
								return reply + strings.Repeat("x", 512-len(reply))
							case "oversize":
								return reply + strings.Repeat("x", 513-len(reply))
							}
							return reply
						}
					}
					p, err := start(path, argv, attr)
					if len(seen) == index+1 {
						target = p
						if partial {
							return p, ErrUnavailable
						}
					}
					return p, err
				}
				calls.kill = func(p *os.Process) error {
					kills++
					if p != target || fault != "partial-running" || kills != 1 {
						t.Fatal("unexpected helper stop")
					}
					return nil
				}
				calls.wait4 = func(pid int, status *syscall.WaitStatus, flags int, usage *syscall.Rusage) (int, error) {
					waits++
					if target != nil {
						if pid != target.Pid || flags != syscall.WNOHANG {
							t.Fatal("wait did not target the original helper")
						}
						switch fault {
						case "wait":
							return -1, syscall.ECHILD
						case "wrong-pid":
							return pid + 1, nil
						case "stopped":
							*status = syscall.WaitStatus((int(syscall.SIGSTOP) << 8) | 0177)
							return pid, nil
						case "exit":
							*status = 1 << 8
							return pid, nil
						case "signal":
							*status = syscall.WaitStatus(syscall.SIGTERM)
							return pid, nil
						case "partial-running":
							if waits == index+1 {
								return 0, nil
							}
							*status = syscall.WaitStatus(syscall.SIGKILL)
							return pid, nil
						}
					}
					return wait(pid, status, flags, usage)
				}
				calls.release = func(p *os.Process) error {
					releases++
					if releases == index+1 {
						if p != target {
							t.Fatal("released a different helper")
						}
						switch fault {
						case "cancel":
							cancel()
						case "release":
							return ErrUnavailable
						}
					}
					return release(p)
				}
				err := o.restart(ctx, request, c.stock, c.requests)
				next := o.active
				if err != ErrUnavailable || !o.uncertain || !old.fullyRetired() || o.previous != old ||
					next == old || !next.uncertain || !next.frozen || !next.loadAttempted || next.loaded ||
					c.starts != 2 || c.stops != 1 || o.transitioning || o.pending != nil || len(c.requests) != 0 ||
					o.requestRestart() != nil || o.restart(t.Context(), request, c.stock, c.requests) != ErrNativeQualification {
					t.Fatal("interrupted load acknowledged or allowed another restart", err)
				}
				wantWaits, wantReleases, wantKills := index+1, index+1, 0
				if fault == "partial-running" {
					wantWaits++
					wantKills++
				}
				if noReap {
					wantReleases--
				}
				control := next.control
				if !slices.Equal(seen, commands[:index+1]) || c.helpers != helpers+index+1 ||
					target == nil || waits != wantWaits || kills != wantKills || releases != wantReleases || (ctx.Err() == context.Canceled) != (fault == "cancel") ||
					control == nil || control.count != index+1 || !control.uncertain {
					t.Fatalf("unexpected helper sequence %v, waits=%d releases=%d", seen, waits, releases)
				}
				if next.opening == nil || next.borrowed == nil || next.borrowed != control.root ||
					!c.files.lockHeld || c.files.lockFD != control.root.disk.held[7] || c.files.fd[c.files.lockFD] != c.files.nodes[filterNames()[7]] {
					t.Fatal("interrupted load lost the writer")
				}
				for i, a := range control.history[:control.count] {
					failed := i == index
					unknown := failed && (noReap || fault == "release")
					setup := !failed || !partial
					success := !failed || fault != "exit" && fault != "signal" && fault != "partial-running"
					readFailed := failed && (fault == "empty" || fault == "oversize")
					terminal := setup && !unknown && success && !readFailed
					if a == nil || a.setupKnown != setup || a.terminal != terminal || (a.charged == 0) != terminal ||
						a.original.unknown != unknown || a.original.reaped != (!failed || !noReap) ||
						a.original.released == unknown || a.original.status.known == unknown ||
						a.original.status.success != (!unknown && success) || (a.original.receipt == nil) != unknown {
						t.Fatal("wrong retirement or resource charge for helper", i)
					}
				}
				checkPublished()
			})
		}
	}
}

func TestResolverSequentialCancellationPriority(t *testing.T) {
	for _, when := range []string{"before-request", "before-stop", "after-stop", "after-ordinal", "before-start"} {
		t.Run(when, func(t *testing.T) {
			c := resolverCycleFixture(t)
			o := c.owner
			old := o.active
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.cancel = cancel
			if when == "before-stop" {
				c.filesSource = &resolverStoreFault{currentStoreFiles: c.files, onLock: cancel}
			}
			if when == "after-stop" {
				c.fault = "cancel-after-stop"
			}
			if when == "after-ordinal" {
				c.fault = "cancel-after-ordinal"
			}
			if when == "before-start" {
				c.fault = "cancel-before-start"
			}
			r := o.requestRestart()
			if r == nil {
				t.Fatal("request")
			}
			if when == "before-request" {
				cancel()
			}
			if o.restart(ctx, r, c.stock, c.requests) == nil || c.starts != 1 || o.uncertain {
				t.Fatal("cancellation launched/poisoned known cleanup", when)
			}
			if o.retire() != nil || o.uncertain {
				t.Fatal("orderly shutdown was not known", when)
			}
			if c.stops != 1 {
				t.Fatal("old original not stopped exactly once")
			}
			if o.active != old && (o.active.launchAttempted || o.active.receipt() != nil || o.active.borrowed != nil || o.active.opening != nil) {
				t.Fatal("unstarted ordinal invented wait authority")
			}
		})
	}
}
func TestResolverObservedTokenStaleCopyAndOverflow(t *testing.T) {
	c := resolverCycleFixture(t)
	o := c.owner
	for _, notice := range []os.Signal{nil, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT} {
		if o.observeRestart(notice) != nil || o.pending != nil || c.starts != 1 || c.stops != 0 {
			t.Fatal("non-USR notice requested restart")
		}
	}
	closed := make(chan os.Signal)
	close(closed)
	drainResolverRequests(closed)
	o.transitioning = true
	if o.requestRestart() != nil {
		t.Fatal("transition accepted token")
	}
	o.transitioning = false
	r := o.observeRestart(syscall.SIGUSR1)
	copy := *r
	if o.restart(context.Background(), &copy, c.stock, nil) == nil || o.uncertain {
		t.Fatal("copied observed token admitted")
	}
	o.pending = nil
	o.ordinal = math.MaxUint64
	o.active.ordinal = math.MaxUint64
	o.active.control.resolverOrdinal = math.MaxUint64
	r = o.requestRestart()
	if r == nil {
		t.Fatal("overflow source request")
	}
	if o.restart(context.Background(), r, c.stock, nil) == nil || c.starts != 1 || c.stops != 0 || o.ordinal != math.MaxUint64 {
		t.Fatal("ordinal overflow wrapped/launched")
	}
	l := o.active
	copyLife := *l
	control := &filterStockControl{resolverOwner: o, resolverLife: &copyLife, resolverOrdinal: l.ordinal, root: l.control.root}
	if o.controlAdmission(control) == nil || o.uncertain {
		t.Fatal("copied lifetime bypassed current binding")
	}
}

func TestResolverLoadingDriftStopsBeforeUnguard(t *testing.T) {
	for _, name := range []string{filterNames()[3], filterNames()[8], filterNames()[9], filterNext} {
		c := resolverCycleWithFault(t, true, name)
		if c.helpers != 1 || c.owner.active.loaded || !slices.Equal(c.files.trace, []string{"Loading"}) {
			t.Fatal("continued after replacement", name)
		}
	}
}
func TestResolverSeedSurvivesReopen(t *testing.T) {
	c := resolverCycleFixtureMode(t, true)
	prior := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	o, install, _ := resolverFixture(t, c.owner.calls)
	install.names[filterControlPath] = install.names[resolverDaemonPath]
	c.owner, c.stock.owner = o, o
	opening := o.openStartupStore()
	o.active.opening, o.active.borrowed = opening, opening.store
	if opening.prepareStartup(o.currentCalls()) != nil || opening.current == nil || o.start() != nil {
		t.Fatal("cold reopening")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	until, _ := ctx.Deadline()
	if o.firstLoad(ctx, opening.store, c.stock, until, 2) != nil || !o.active.loaded || c.helpers != 18 || opening.store.state.LastSuccess != 0 || opening.store.state.LastAttempt != 0 || !bytes.Equal(prior, c.files.nodes[filterNames()[8]].data) {
		t.Fatal("lost cold seed or changed freshness")
	}
}

// Supply the actual seed rules to both the compiler and the file adapter.
// The ordinary feed fixture uses a different manual exception.
type seedRefreshJob struct {
	*filterJobFixture
	rules []byte
}

func (j *seedRefreshJob) manual() (io.Reader, error) { return bytes.NewReader(j.rules), nil }
func (j *seedRefreshJob) artifacts(c filtering.Candidate) (io.Reader, io.Reader, filterManualReader, error) {
	catalog, rpz, _, err := j.filterJobFixture.artifacts(c)
	return catalog, rpz, bytes.NewReader(j.rules), err
}

func (c *resolverCycle) seedRefreshJob(fault string) (*filterStore, *seedRefreshJob) {
	t := c.t
	t.Helper()
	s, err := openFilterStore(c.files)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := os.ReadFile(filepath.Join(c.paths[filterNames()[2]], "filter.manual"))
	if err != nil {
		t.Fatal(err)
	}
	job := &seedRefreshJob{&filterJobFixture{store: s, fault: fault}, rules}
	return s, job
}

func TestResolverSeedFirstRefresh(t *testing.T) {
	c := resolverCycleFixtureMode(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	calls := c.owner.currentCalls()
	files := calls.filterResolverCalls
	files.statPath = calls.lstat
	files.sync = func(*os.File) error { return nil }
	settlement := &stockFileSettlementFixture{}
	initial := c.owner.active.control.root.state
	seed := initial.acknowledged()
	receipts := slices.Clone(initial.Sources)
	if seed.Generation != 1 || seed.Slot != "a" {
		t.Fatal("missing guarded seed")
	}
	for _, step := range []struct {
		now   uint64
		fault string
		want  error
	}{
		{100, "element-rule", ErrInput},
		{86499, "", ErrUnavailable},
		{86500, "", nil},
	} {
		s, job := c.seedRefreshJob(step.fault)
		native := &filterResolverNative{root: s, settlement: settlement, calls: &files}
		c.files.trace = nil
		if err := runFilterRefresh(ctx, s, job, native, step.now); err != step.want {
			t.Fatalf("at %d got %v, want %v, ledger %v", step.now, err, step.want, c.files.trace)
		}
		switch step.want {
		case ErrUnavailable:
			s.disk.closeLock()
			if len(job.trace) != 0 || len(c.files.trace) != 0 {
				t.Fatal("early retry performed work")
			}
		case ErrInput:
			if !slices.Equal(c.files.trace, []string{"Updating", "Clean"}) || job.closed != 1 {
				t.Fatal("source rejection did not retire cleanly")
			}
		case nil:
			if !slices.Equal(c.files.trace, []string{"Updating", "Pending", "Clean"}) || job.closed != 1 {
				t.Fatal("missing publication transition")
			}
		}
		if c.files.lockHeld {
			t.Fatal("writer retained after known outcome")
		}
		ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
		if err := c.owner.restart(ctx, c.owner.requestRestart(), c.stock, c.requests); err != nil {
			t.Fatal("guarded restart", step.now, err)
		}
		state := c.owner.active.control.root.state
		if !c.owner.active.loaded || !bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) ||
			state.Phase != "Clean" || state.AckManual != seed.Manual {
			t.Fatal("restart changed the acknowledgement or manual policy")
		}
		if step.want != nil {
			if state.acknowledged() != seed || !slices.Equal(state.Sources, receipts) || state.Previous != nil || state.MaxGeneration != 2 ||
				state.LastAttempt != 100 || state.LastSuccess != 0 || state.Failure != "source-rejected" || settlement.calls != 0 {
				t.Fatal("lost seed or claimed freshness before first successful refresh")
			}
		} else if state.AckGeneration != 3 || state.Slot != "b" || state.Previous == nil || *state.Previous != seed ||
			state.LastAttempt != step.now || state.LastSuccess != step.now || state.Failure != "" ||
			!slices.Equal(state.Sources, job.manifest.Sources) || settlement.calls != 1 {
			t.Fatal("wrong refreshed policy, provenance or rollback generation")
		}
	}
	// The new feed adds two triggers alongside the seed's manual block.
	// Neither the private name nor the enrolled feed host may become a trigger.
	rpz, err := os.ReadFile(filepath.Join(c.paths["/var/unbound/nomvium"], "filter-b.rpz"))
	want := "alias.ads.example CNAME .\nother.example CNAME .\ntarget.ads.example CNAME .\n"
	if err != nil || bytes.Count(rpz, []byte(" CNAME ")) != 3 || !bytes.HasSuffix(rpz, []byte(want)) {
		t.Fatalf("unexpected refreshed triggers: %q, %v", rpz, err)
	}
}

// Unlike malformed input, interruption after Pending cannot restore Clean.
// Keep the same temporary policy files even when simulating publisher exit.
func TestResolverInterruptedSeedRefresh(t *testing.T) {
	for _, tc := range []struct {
		name                string
		settlements, closes int
	}{
		{"stage-sync", 0, 0},
		{"settlement", 1, 0},
		{"cleanup", 1, 1},
		{"clean-readback", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := resolverCycleFixtureMode(t, true)
			o, old := c.owner, c.owner.active
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			s, job := c.seedRefreshJob("")
			seed, writer := s.state.acknowledged(), s.disk.held[7]
			calls := o.currentCalls().filterResolverCalls
			calls.statPath = o.currentCalls().lstat
			calls.sync = func(f *os.File) error {
				if tc.name == "stage-sync" && filepath.Base(f.Name()) == "filter-b.rpz.next" {
					return ErrUnavailable
				}
				return nil
			}
			settlement := &stockFileSettlementFixture{fail: tc.name == "settlement"}
			native := &filterResolverNative{root: s, settlement: settlement, calls: &calls}
			switch tc.name {
			case "stage-sync", "settlement":
				t.Cleanup(func() { cleanupResolverFixture(t, native) })
			case "cleanup":
				job.fault = "close"
			case "clean-readback":
				c.files.faultPhase, c.files.fault = "Clean", "stage-read"
			}
			c.files.trace = nil
			err := runFilterRefresh(ctx, s, job, native, 100)
			if err != ErrUnavailable || settlement.calls != tc.settlements || job.closed != tc.closes ||
				!c.files.lockHeld || s.disk.held[7] != writer || c.files.lockFD != writer || s.ready() {
				t.Fatalf("err=%v settlements=%d closes=%d locked=%t", err, settlement.calls, job.closed, c.files.lockHeld)
			}
			ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
			var pending filterState
			if json.Unmarshal(ledger, &pending) != nil || pending.Phase != "Pending" || pending.Pending == nil ||
				pending.Pending.Generation != 2 || pending.Pending.Slot != "b" || pending.acknowledged() != seed ||
				pending.LastAttempt != 100 || pending.LastSuccess != 0 || !sameFilterState(pending, *s.state) {
				t.Fatal("lost Pending candidate or advanced the seed acknowledgement")
			}
			name := "filter-b.rpz"
			if tc.name == "stage-sync" {
				name += ".next"
			}
			path := filepath.Join(c.paths["/var/unbound/nomvium"], name)
			checkFiles := func() {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil || publisherDigest(data) != pending.Pending.RPZ.SHA256 ||
					!bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) {
					t.Fatal("candidate or Pending evidence changed", err)
				}
			}
			checkFiles()
			if o.active != old || c.starts != 1 || c.stops != 0 || c.helpers != 9 {
				t.Fatal("interruption disturbed the original resolver")
			}
			c.checkUnresolvedRestart(ctx, pending, tc.name == "clean-readback", nil)
			checkFiles()
		})
	}
}

// The in-memory store returns ErrBusy. Translate an observed conflict on
// the same lock to the errno returned by the nonblocking flock adapter.
type contendedResolverFiles struct {
	*currentStoreFiles
	attempts int
}

func (f *contendedResolverFiles) lock(fd int) error {
	f.attempts++
	if fd != f.lockFD && f.fd[fd] == f.fd[f.lockFD] && f.currentStoreFiles.lock(fd) == ErrBusy {
		return syscall.EWOULDBLOCK
	}
	return ErrUnavailable
}

func (c *resolverCycle) checkBusyRestart(ctx context.Context) *resolverRestartRequest {
	t, o, f := c.t, c.owner, c.files
	t.Helper()
	writer := f.lockFD
	if !f.lockHeld || f.fd[writer] == nil || f.fd[writer] != f.nodes[filterNames()[7]] {
		t.Fatal("missing original named writer")
	}
	descriptors, trace := maps.Clone(f.fd), slices.Clone(f.trace)
	old, ordinal := o.active, o.ordinal
	starts, stops, helpers := c.starts, c.stops, c.helpers
	files := &contendedResolverFiles{currentStoreFiles: f}
	source := c.filesSource
	c.filesSource = files
	defer func() { c.filesSource = source }()
	request := o.observeRestart(syscall.SIGUSR1)
	if request == nil || o.requestRestart() != nil || len(c.requests) != 0 {
		t.Fatal("restart did not coalesce")
	}
	c.requests <- syscall.SIGUSR1
	err := o.restart(ctx, request, c.stock, c.requests)
	if err != ErrBusy || files.attempts != 1 || !f.lockHeld || f.lockFD != writer || !maps.Equal(f.fd, descriptors) || !slices.Equal(f.trace, trace) {
		t.Fatal("conflicting restart changed publisher ownership or leaked descriptors", err)
	}
	if o.pending != nil || o.transitioning || o.uncertain || o.active != old || o.ordinal != ordinal || !old.loaded || old.frozen || old.opening != nil ||
		c.starts != starts || c.stops != stops || c.helpers != helpers || len(c.requests) != 0 {
		t.Fatal("busy restart disturbed the serving resolver or retained a request")
	}
	return request
}

// A consumed request must not displace a fresh request for the same lifetime.
func (c *resolverCycle) retryRestart(ctx context.Context, spent *resolverRestartRequest) error {
	c.t.Helper()
	o := c.owner
	fresh := o.requestRestart()
	if fresh == nil || fresh == spent {
		c.t.Fatal("missing fresh restart request")
	}
	if spent != nil {
		if err := o.restart(ctx, spent, c.stock, c.requests); err != ErrNativeQualification || o.pending != fresh {
			c.t.Fatal("busy restart request reused or displaced its successor", err)
		}
	}
	return o.restart(ctx, fresh, c.stock, c.requests)
}

func TestStockRefreshBusyRestart(t *testing.T) {
	c := resolverCycleFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	s, err := openFilterStore(c.files)
	if err != nil || s.state.Phase != "Clean" {
		t.Fatal("expected Clean writer", err)
	}
	ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	old := c.owner.active
	spent := c.checkBusyRestart(ctx)
	s.disk.closeLock()
	if c.files.lockHeld {
		t.Fatal("clean writer did not close")
	}
	if err := c.retryRestart(ctx, spent); err != nil || c.owner.active == old || !old.fullyRetired() || !c.owner.active.loaded ||
		c.starts != 2 || c.stops != 1 || c.files.lockHeld || len(c.files.fd) != 0 || len(c.files.trace) != 0 ||
		!bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) {
		t.Fatal("clean retry failed or changed the ledger", err)
	}
}

func (c *resolverCycle) checkUnresolvedRestart(ctx context.Context, unresolved filterState, wantStage bool, queued *resolverRestartRequest) {
	t := c.t
	t.Helper()
	stage := c.files.nodes[filterNext]
	if (stage != nil) != wantStage {
		t.Fatal("unexpected final ledger stage")
	}
	if stage != nil {
		var clean filterState
		if json.Unmarshal(stage.data, &clean) != nil || unresolved.Phase != "Pending" || !unresolved.acceptsCompletion(clean) {
			t.Fatal("missing proposed Clean completion")
		}
	}
	c.checkRestartRefusal(ctx, stage, queued)
}

// An unexpected stage during Updating is not a proposed Pending completion.
// In either case startup must leave the exact staged entry untouched.
func (c *resolverCycle) checkRestartRefusal(ctx context.Context, stage *filterNode, queued *resolverRestartRequest) {
	t := c.t
	t.Helper()
	o, old := c.owner, c.owner.active
	starts, stops, helpers := c.starts, c.stops, c.helpers
	ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	if c.files.nodes[filterNext] != stage {
		t.Fatal("unexpected stage before restart")
	}
	var staged []byte
	if stage != nil {
		staged = bytes.Clone(stage.data)
	}
	// A replaced lock name no longer denotes the retained writer. Do not
	// simulate contention on a different inode.
	var spent *resolverRestartRequest
	if !c.files.lockHeld || c.files.fd[c.files.lockFD] == nil {
		t.Fatal("lost writer before restart")
	}
	if queued != nil {
		if o.pending != queued || queued.life != old || len(c.requests) != 1 || o.requestRestart() != nil {
			t.Fatal("lost queued restart before publisher exit")
		}
	} else if c.files.fd[c.files.lockFD] == c.files.nodes[filterNames()[7]] {
		spent = c.checkBusyRestart(ctx)
		if !bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) || c.files.nodes[filterNext] != stage || stage != nil && !bytes.Equal(staged, stage.data) {
			t.Fatal("busy restart modified recovery evidence")
		}
	}
	// Only the in-memory descriptor table disappears at process exit.
	// Do not call the product's unlock path or grant recovery authority.
	after := &filterFilesFixture{nodes: c.files.nodes, fd: make(map[int]*filterNode), next: c.files.next}
	c.filesSource = after
	opening := o.openStartupStore()
	if (opening.err != nil) != (stage != nil) || opening.prepareStartup(o.currentCalls()) == nil ||
		opening.current != nil || opening.seed != nil || !opening.reject() {
		t.Fatal("cold startup did not refuse unresolved publication cleanly", opening.err)
	}
	if queued != nil {
		if err := o.restart(ctx, queued, c.stock, c.requests); err != ErrUnavailable ||
			o.pending != nil || o.transitioning || o.uncertain || o.active != old || old.opening != nil ||
			!old.loaded || old.frozen || len(c.requests) != 0 || len(after.fd) != 0 || after.lockHeld {
			t.Fatal("queued restart did not refuse unresolved publication cleanly", err)
		}
		spent = queued
	}
	if err := c.retryRestart(ctx, spent); err != ErrUnavailable || o.pending != nil || o.transitioning || old.opening != nil ||
		o.active != old || !old.loaded || old.frozen || o.uncertain || c.starts != starts || c.stops != stops || c.helpers != helpers {
		t.Fatal("restart disturbed the original resolver", err)
	}
	if len(after.trace) != 0 || len(after.fd) != 0 || after.lockHeld || after.nodes[filterNext] != stage ||
		stage != nil && !bytes.Equal(stage.data, staged) {
		t.Fatal("refusal wrote a ledger, discarded staging or leaked a descriptor")
	}
	if !bytes.Equal(ledger, after.nodes[filterNames()[8]].data) {
		t.Fatal("restart refusal changed the unresolved ledger")
	}
}

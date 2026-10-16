// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Internal research selectors, never compiler vectors or arbitrary exit values.
type bootstrapMode string

const bootstrapChildFlag = "--bootstrap-self-child"

func bootstrapModeStatus(m bootstrapMode) (int, bool) {
	switch m {
	case "zero":
		return 0, true
	case "seventeen":
		return 17, true
	case "alias256":
		return 256, true
	case "negative":
		return -1, true
	case "large":
		return 2147483647, true
	case "signal", "pending":
		return 0, true
	}
	return 0, false
}

type bootstrapChildActions struct {
	stop    func() error
	exit    func(int)
	signal  func() error
	pending func()
}

// Validation precedes even the stop. All operations target the current child.
func runBootstrapSelfChild(m bootstrapMode, a bootstrapChildActions) error {
	n, ok := bootstrapModeStatus(m)
	if !ok || a.stop == nil || a.exit == nil || a.signal == nil || a.pending == nil {
		return errors.New("invalid fixed bootstrap child")
	}
	if e := a.stop(); e != nil {
		return e
	}
	switch m {
	case "signal":
		if e := a.signal(); e != nil {
			return e
		}
		return errors.New("child signal returned")
	case "pending":
		a.pending()
		return errors.New("pending child returned")
	default:
		a.exit(n)
		return errors.New("child exit returned")
	}
}

// One serial qualification preparation reservation. No compile/arm budget is
// borrowed; every job reserves its complete 47-second cleanup allowance.
type bootstrapPreparation struct {
	mu        sync.Mutex
	now       func() time.Time
	end, last time.Time
	jobs      int
	active    bool
}

func newBootstrapPreparation(now func() time.Time) (*bootstrapPreparation, error) {
	if now == nil {
		return nil, errors.New("missing preparation clock")
	}
	t := now()
	if t.IsZero() {
		return nil, errors.New("zero preparation clock")
	}
	return &bootstrapPreparation{now: now, end: t.Add(120 * time.Second), last: t}, nil
}
func (p *bootstrapPreparation) check() error {
	t := p.now()
	if t.IsZero() || t.Before(p.last) || !t.Before(p.end) {
		return errors.New("preparation clock/deadline")
	}
	p.last = t
	return nil
}
func (p *bootstrapPreparation) reserve() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.check(); e != nil {
		return e
	}
	if p.active || p.jobs >= 7 || p.end.Sub(p.last) < 47*time.Second {
		return errors.New("preparation lacks full job reserve")
	}
	p.active = true
	p.jobs++
	return nil
}
func (p *bootstrapPreparation) guard() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.active {
		return errors.New("no active preparation reservation")
	}
	return p.check()
}
func (p *bootstrapPreparation) finish() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.active {
		return errors.New("duplicate preparation release")
	}
	p.active = false
	return p.check()
}

type bootstrapRoute struct {
	file    *os.File
	path    string
	initial os.FileInfo
	access  int
	cap     int64
	digest  *[32]byte
}

func bootstrapAccess(f *os.File) (int, error) {
	n, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFL, 0)
	if e != 0 {
		return 0, e
	}
	return int(n) & syscall.O_ACCMODE, nil
}
func bootstrapDescriptorFlags(f *os.File) (int, error) {
	n, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFD, 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}
func bootstrapDigest(f *os.File, cap int64) ([32]byte, error) {
	var zero [32]byte
	s, e := f.Stat()
	if e != nil {
		return zero, e
	}
	if s.Size() < 0 || s.Size() > cap {
		return zero, errors.New("input byte cap")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.NewSectionReader(f, 0, cap+1))
	if e != nil {
		return zero, e
	}
	if n != s.Size() || n > cap {
		return zero, errors.New("input changed during digest")
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}
func (r bootstrapRoute) verify(uid uint32, executable bool) error {
	held, e := r.file.Stat()
	if e != nil {
		return e
	}
	route, e := os.Lstat(r.path)
	if e != nil {
		return e
	}
	if !os.SameFile(held, r.initial) || !os.SameFile(held, route) || held.Mode() != r.initial.Mode() || held.Size() < 0 || held.Size() > r.cap {
		return errors.New("bootstrap route identity/mode/size drift")
	}
	flags, e := bootstrapDescriptorFlags(r.file)
	if e != nil || flags != syscall.FD_CLOEXEC {
		return errors.New("bootstrap parent descriptor flags")
	}
	a, e := bootstrapAccess(r.file)
	if e != nil || a != r.access {
		return errors.New("bootstrap held access drift")
	}
	st, ok := held.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uid {
		return errors.New("bootstrap owner/link drift")
	}
	if !held.Mode().IsRegular() || held.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || held.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe bootstrap file")
	}
	if executable {
		if held.Mode().Perm()&0111 == 0 {
			return errors.New("nonexecutable bootstrap file")
		}
	} else if held.Mode().Perm() != 0600 {
		return errors.New("bootstrap file permissions")
	}
	if r.digest != nil {
		d, e := bootstrapDigest(r.file, r.cap)
		if e != nil {
			return e
		}
		if d != *r.digest {
			return errors.New("bootstrap input digest drift")
		}
	}
	return nil
}

type bootstrapQualification struct {
	mu          sync.Mutex
	executable  bootstrapRoute
	root        *os.File
	rootPath    string
	rootInfo    os.FileInfo
	files       [3]bootstrapRoute
	uid         uint32
	preparation *bootstrapPreparation
	proof       func(string) error // Independently authenticated native inputs, not hash-derived authority.
	authorize   func(int, bootstrapMode) error
	reservation func(string) error // Separate sole-wait/private-group trust, even after route drift.
	active      bool
}

func openBootstrapQualification(exe, root string, expected [32]byte, files [3]*os.File, p *bootstrapPreparation, proof func(string) error, authorize func(int, bootstrapMode) error, reservation func(string) error) (*bootstrapQualification, error) {
	if p == nil || proof == nil || authorize == nil || reservation == nil || expected == ([32]byte{}) || !filepath.IsAbs(exe) || !filepath.IsAbs(root) || filepath.Clean(exe) != exe || filepath.Clean(root) != root {
		return nil, errors.New("incomplete fixed qualification inputs")
	}
	// Resolve no symlink: callers must authenticate the actual canonical routes.
	for _, s := range []string{exe, root} {
		v, e := filepath.EvalSymlinks(s)
		if e != nil || v != s {
			return nil, errors.New("noncanonical qualification route")
		}
	}
	q := &bootstrapQualification{rootPath: root, uid: uint32(os.Getuid()), preparation: p, proof: proof, authorize: authorize, reservation: reservation}
	var e error
	q.root, e = os.Open(root)
	if e != nil {
		return nil, e
	}
	fail := func(e error) (*bootstrapQualification, error) { _ = q.close(); return nil, e }
	q.rootInfo, e = q.root.Stat()
	if e != nil {
		return fail(e)
	}
	f, e := os.Open(exe)
	if e != nil {
		return fail(e)
	}
	st, e := f.Stat()
	if e != nil {
		_ = f.Close()
		return fail(e)
	}
	q.executable = bootstrapRoute{f, exe, st, syscall.O_RDONLY, 64 << 20, &expected}
	empty := sha256.Sum256(nil)
	names := [3]string{"input", "output", "error"}
	for i, f := range files {
		if f == nil {
			return fail(errors.New("missing held qualification descriptor"))
		}
		st, e := f.Stat()
		if e != nil {
			return fail(e)
		}
		access := syscall.O_RDWR
		var digest *[32]byte
		if i == 0 {
			access = syscall.O_RDONLY
			digest = &empty
		}
		q.files[i] = bootstrapRoute{f, filepath.Join(root, names[i]), st, access, 64 << 10, digest}
	}
	for _, r := range q.files {
		if r.initial.Size() != 0 {
			return fail(errors.New("qualification files must be fresh"))
		}
	}
	if e := q.routes(); e != nil {
		return fail(e)
	}
	return q, nil
}
func (q *bootstrapQualification) routes() error {
	st, e := q.root.Stat()
	if e != nil {
		return e
	}
	route, e := os.Lstat(q.rootPath)
	if e != nil {
		return e
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	if !ok || st.Mode() != os.ModeDir|0700 || meta.Uid != q.uid || !os.SameFile(st, q.rootInfo) || !os.SameFile(st, route) {
		return errors.New("bootstrap namespace drift")
	}
	access, e := bootstrapAccess(q.root)
	flags, fe := bootstrapDescriptorFlags(q.root)
	if e != nil || fe != nil || access != syscall.O_RDONLY || flags != syscall.FD_CLOEXEC {
		return errors.New("bootstrap held namespace flags")
	}
	if e := q.executable.verify(q.uid, true); e != nil {
		return e
	}
	for _, r := range q.files {
		if e := r.verify(q.uid, false); e != nil {
			return e
		}
	}
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			if os.SameFile(q.files[i].initial, q.files[j].initial) {
				return errors.New("aliased bootstrap descriptors")
			}
		}
	}
	return nil
}

// Caller owns FD0/1/2; only the extra executable/root references are closed here.
func (q *bootstrapQualification) close() error {
	if !q.mu.TryLock() {
		return errors.New("qualification busy")
	}
	defer q.mu.Unlock()
	if q.active {
		return errors.New("qualification still active")
	}
	var e error
	if q.executable.file != nil {
		e = errors.Join(e, q.executable.file.Close())
		q.executable.file = nil
	}
	if q.root != nil {
		e = errors.Join(e, q.root.Close())
		q.root = nil
	}
	return e
}
func (q *bootstrapQualification) run(ctx context.Context, m bootstrapMode, factory func() (bootstrapOps, error), args func(string, bootstrapMode) []string) (result bootstrapReceipt, err error) {
	// The args adapter is test-only. Native caller always uses the sealed vector.
	if !q.mu.TryLock() {
		return result, errors.New("qualification busy")
	}
	defer q.mu.Unlock()
	return q.runLocked(ctx, m, factory, args)
}

// q.mu must remain held, including across a complete fixed-mode inventory.
func (q *bootstrapQualification) runLocked(ctx context.Context, m bootstrapMode, factory func() (bootstrapOps, error), args func(string, bootstrapMode) []string) (result bootstrapReceipt, err error) {
	return q.runEvidenceLocked(ctx, m, factory, args, false)
}

func (q *bootstrapQualification) runEvidenceLocked(ctx context.Context, m bootstrapMode, factory func() (bootstrapOps, error), args func(string, bootstrapMode) []string, compare bool) (result bootstrapReceipt, err error) {
	if _, ok := bootstrapModeStatus(m); !ok || ctx == nil || factory == nil {
		return result, errors.New("invalid qualification invocation")
	}
	if e := ctx.Err(); e != nil {
		return result, e
	}
	if q.active || q.root == nil || q.executable.file == nil {
		return result, errors.New("unavailable qualification")
	}
	if e := q.preparation.reserve(); e != nil {
		return result, e
	}
	q.active = true
	defer func() { q.active = false; err = errors.Join(err, q.preparation.finish()) }()
	guard := func(stage string) error {
		if stage == "cleanup-reservation" || stage == "reap-reservation" {
			return q.reservation(stage)
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := q.preparation.guard(); e != nil {
			return e
		}
		if e := q.proof(stage); e != nil {
			return e
		}
		if e := q.routes(); e != nil {
			return e
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		return q.preparation.guard()
	}
	// Do not even allocate a native queue before the enclosing proof/route/context
	// and preparation preflight succeeds. The owner repeats checks after allocation.
	if e := guard("preflight"); e != nil {
		return result, e
	}
	argv := []string{q.executable.path, bootstrapChildFlag, string(m)}
	if args != nil {
		argv = args(q.executable.path, m)
	}
	fs := [3]*os.File{q.files[0].file, q.files[1].file, q.files[2].file}
	c, e := startBootstrapOwner(bootstrapLaunch{Path: q.executable.path, Dir: q.rootPath, Args: argv, Files: fs, Guard: guard}, factory)
	if c == nil {
		return result, e
	}
	err = e
	if err == nil {
		err = c.prepare(ctx)
	}
	if err == nil {
		err = c.resume(ctx, func(pid int) error { return q.authorize(pid, m) })
	}
	if err == nil {
		err = c.observe(ctx)
	}
	result, e = c.cleanup()
	err = errors.Join(err, e)
	if compare {
		// Only this invocation's exact observe-bound rejection may be compared.
		// All later context/preparation/cleanup failures still return normally.
		if err != nil && !(m == "pending" && c.pendingClean && result.Execution.CleanRejection) {
			return result, err
		}
		if e := ctx.Err(); e != nil {
			return result, errors.Join(err, e)
		}
		return result, nil
	}
	if err != nil {
		return result, err
	}
	// Successful ownership does not mean encoded/full zero. Qualification retains
	// the raw status of intentionally failing modes for later native comparison.
	if !result.Reaped || !result.Absent {
		return result, fmt.Errorf("incomplete qualification cleanup")
	}
	return result, bootstrapQualificationStatus(m, result)
}

// The production research path has no configurable argv or raw queue profile.
// Installed input/binding qualification remains the trusted proof prerequisite.
func (q *bootstrapQualification) runNative(ctx context.Context, m bootstrapMode) (bootstrapReceipt, error) {
	return q.run(ctx, m, nativeBootstrapBindings, nil)
}

// Check copied owner facts before the ordinary encoded comparison. Consistency
// cannot authenticate a caller, installed queue profile or original signed exit.
func bootstrapQualificationStatus(m bootstrapMode, r bootstrapReceipt) error {
	n, ok := bootstrapModeStatus(m)
	if r.Error != "" {
		return errors.New(r.Error) // Keep the original owner failure despite a nil adapter error.
	}
	if !ok || r.PID <= 1 || r.PID == os.Getpid() || r.Group == syscall.Getpgrp() || r.Group != r.PID || r.Session != r.PID || r.OwnershipLost ||
		!r.Stopped || !r.Registered || !r.Resumed || !r.Observed || !r.KillAttempted || !r.KillSent || !r.Reaped || !r.Absent ||
		r.StopRaw != uint32(syscall.SIGSTOP)<<8|0x7f || r.Event.Ident != uint64(r.PID) || !r.Event.TokenMatches {
		return errors.New("incomplete qualification ownership")
	}
	// Match the owner's checked signed/unsigned 32-bit representation window
	// before conversion; otherwise wider values could alias a matching raw status.
	if r.Event.Data < math.MinInt32 || r.Event.Data > math.MaxUint32 || uint32(r.Event.Data) != r.TerminalRaw || r.EncodedZero != (r.TerminalRaw == 0) {
		return errors.New("incomplete qualification status")
	}
	status := syscall.WaitStatus(r.TerminalRaw)
	if m == "pending" {
		return errors.New("pending qualification terminated unexpectedly")
	}
	if m == "signal" {
		if !status.Signaled() || status.Signal() != syscall.SIGKILL {
			return errors.New("fixed qualification signal mismatch")
		}
		return nil
	}
	if !status.Exited() || (uint32(status)>>8)&255 != uint32(n)&255 {
		return errors.New("fixed qualification encoded exit mismatch")
	}
	return nil
}

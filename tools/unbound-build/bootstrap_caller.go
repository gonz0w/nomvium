// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/tools/internal/filemeta"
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

// A successful process-directed self signal may return before another runtime
// thread receives it. Give delivery a bounded interval; never race a normal exit
// against the signal whose actual wait status qualification must observe.
func bootstrapSelfKill() error {
	if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
		return err
	}
	time.Sleep(time.Second)
	return errors.New("self SIGKILL did not terminate child")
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
func (p *bootstrapPreparation) clockGuard() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.check()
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

// Snapshot the expected digest value before any callback can change its backing
// storage. Descriptor ownership remains with the enclosing caller.
func (r bootstrapRoute) snapshot() bootstrapRoute {
	if r.digest != nil {
		expected := *r.digest
		r.digest = &expected
	}
	return r
}

func bootstrapDigest(f *os.File, cap int64, guard func() error) ([32]byte, error) {
	var result [32]byte
	if f == nil || cap < 0 || cap > 64<<20 || guard == nil {
		return result, errors.New("missing/bounded private digest inputs")
	}
	var initial os.FileInfo
	if err := bootstrapInputOperation(guard, func() (err error) { initial, err = f.Stat(); return }); err != nil {
		return result, err
	}
	if !initial.Mode().IsRegular() || initial.Size() < 0 || initial.Size() > cap {
		return result, errors.New("private digest file/cap")
	}
	h := sha256.New()
	buf := make([]byte, 128<<10)
	for off := int64(0); off < initial.Size(); {
		n := int(min(int64(len(buf)), initial.Size()-off))
		if err := bootstrapInputRead(f, buf[:n], off, guard); err != nil {
			return result, err
		}
		_, _ = h.Write(buf[:n])
		off += int64(n)
	}
	if err := bootstrapInputOperation(guard, func() error {
		after, err := f.Stat()
		if err != nil || !filemeta.Same(initial, after) {
			return errors.Join(errors.New("private digest metadata changed"), err)
		}
		return nil
	}); err != nil {
		return result, err
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}

// Immutable executable/stdin/capsule routes compare full original metadata.
// Mutable output/error may grow; retain inode/owner/group/mode/link/access/caps
// without comparing initial length/change time or rejecting legitimate writes.
func (r bootstrapRoute) metadata(uid uint32, executable bool, guard func() error) error {
	if r.file == nil || r.initial == nil || r.cap < 0 || r.cap > 64<<20 || len(r.path) > 1024 || !filepath.IsAbs(r.path) || filepath.Clean(r.path) != r.path {
		return errors.New("missing/noncanonical private route")
	}
	var held, route os.FileInfo
	if err := bootstrapInputOperation(guard, func() (err error) { held, err = r.file.Stat(); return }); err != nil {
		return err
	}
	if err := bootstrapInputOperation(guard, func() (err error) { route, err = os.Lstat(r.path); return }); err != nil {
		return err
	}
	return bootstrapInputOperation(guard, func() error {
		original, ok := r.initial.Sys().(*syscall.Stat_t)
		if !ok || original == nil {
			return errors.New("unknown original private metadata")
		}
		for _, info := range []os.FileInfo{held, route} {
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st == nil || !os.SameFile(info, r.initial) || info.Mode() != r.initial.Mode() || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > r.cap ||
				st.Uid != uid || st.Gid != original.Gid || st.Nlink != 1 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Mode().Perm()&0022 != 0 {
				return errors.New("bootstrap route identity/owner/group/mode/link/size drift")
			}
			if executable && info.Mode().Perm()&0111 == 0 || !executable && info.Mode().Perm() != 0600 {
				return errors.New("bootstrap route permissions")
			}
			if r.digest != nil && !filemeta.Same(r.initial, info) {
				return errors.New("immutable bootstrap route metadata drift")
			}
		}
		flags, fe := bootstrapDescriptorFlags(r.file)
		access, ae := bootstrapAccess(r.file)
		if fe != nil || ae != nil || flags != syscall.FD_CLOEXEC || access != r.access {
			return errors.Join(errors.New("bootstrap held access/flags drift"), fe, ae)
		}
		return nil
	})
}
func (r bootstrapRoute) verify(uid uint32, executable bool, guard func() error) error {
	r = r.snapshot()
	if err := r.metadata(uid, executable, guard); err != nil {
		return err
	}
	if r.digest != nil {
		digest, err := bootstrapDigest(r.file, r.cap, guard)
		if err != nil {
			return err
		}
		if digest != *r.digest {
			return errors.New("bootstrap input digest drift")
		}
	}
	return r.metadata(uid, executable, guard)
}

// Capture the complete fixed private set before the first external callback.
// Final metadata checks cover earlier inputs after later hashes; no rehash, new
// deadline, alias authority or atomic filesystem snapshot is implied.
func bootstrapPrivateRouteCheck(root *os.File, path string, initial os.FileInfo, uid uint32, routes []bootstrapRoute, executable int) func(func() error) error {
	if len(routes) != 4 && len(routes) != 6 || executable < 0 || executable >= len(routes) {
		return func(func() error) error { return errors.New("fixed private route set bounds") }
	}
	frozen := make([]bootstrapRoute, len(routes))
	for i := range routes {
		frozen[i] = routes[i].snapshot()
	}
	routes = frozen
	return func(guard func() error) error {
		rootCheck := func() error {
			if root == nil || initial == nil || len(path) > 1024 {
				return errors.New("missing/bounded private root")
			}
			var held, route os.FileInfo
			var canonical string
			if err := bootstrapInputOperation(guard, func() (err error) { held, err = root.Stat(); return }); err != nil {
				return err
			}
			if err := bootstrapInputOperation(guard, func() (err error) { route, err = os.Lstat(path); return }); err != nil {
				return err
			}
			if err := bootstrapInputOperation(guard, func() (err error) { canonical, err = filepath.EvalSymlinks(path); return }); err != nil {
				return err
			}
			return bootstrapInputOperation(guard, func() error {
				access, ae := bootstrapAccess(root)
				flags, fe := bootstrapDescriptorFlags(root)
				if canonical != path || !filemeta.Same(initial, held) || !filemeta.Same(initial, route) || initial.Mode() != os.ModeDir|0700 || ae != nil || fe != nil || access != syscall.O_RDONLY || flags != syscall.FD_CLOEXEC {
					return errors.Join(errors.New("private namespace metadata/route/access drift"), ae, fe)
				}
				owner, ok := held.Sys().(*syscall.Stat_t)
				if !ok || owner == nil || owner.Uid != uid {
					return errors.New("private namespace owner drift")
				}
				return nil
			})
		}
		if err := rootCheck(); err != nil {
			return err
		}
		for i, r := range routes {
			if err := r.verify(uid, i == executable, guard); err != nil {
				return err
			}
			for j := 0; j < i; j++ {
				if os.SameFile(r.initial, routes[j].initial) {
					return errors.New("aliased private descriptors")
				}
			}
		}
		for i, r := range routes {
			if err := r.metadata(uid, i == executable, guard); err != nil {
				return err
			}
		}
		return rootCheck()
	}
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
		var v string
		e := bootstrapInputOperation(p.clockGuard, func() (err error) { v, err = filepath.EvalSymlinks(s); return })
		if e != nil || v != s {
			return nil, errors.Join(errors.New("noncanonical qualification route"), e)
		}
	}
	q := &bootstrapQualification{rootPath: root, uid: uint32(os.Getuid()), preparation: p, proof: proof, authorize: authorize, reservation: reservation}
	var e error
	fail := func(e error) (*bootstrapQualification, error) { return nil, errors.Join(e, q.close()) }
	e = bootstrapInputOperation(p.clockGuard, func() (err error) { q.root, err = os.Open(root); return })
	if e != nil {
		return fail(e)
	}
	e = bootstrapInputOperation(p.clockGuard, func() (err error) { q.rootInfo, err = q.root.Stat(); return })
	if e != nil {
		return fail(e)
	}
	var f *os.File
	e = bootstrapInputOperation(p.clockGuard, func() (err error) { f, err = os.Open(exe); return })
	if e != nil {
		if f != nil {
			e = errors.Join(e, f.Close())
		}
		return fail(e)
	}
	var st os.FileInfo
	e = bootstrapInputOperation(p.clockGuard, func() (err error) { st, err = f.Stat(); return })
	if e != nil {
		return fail(errors.Join(e, f.Close()))
	}
	q.executable = bootstrapRoute{f, exe, st, syscall.O_RDONLY, 64 << 20, &expected}
	empty := sha256.Sum256(nil)
	names := [3]string{"input", "output", "error"}
	for i, f := range files {
		if f == nil {
			return fail(errors.New("missing held qualification descriptor"))
		}
		var st os.FileInfo
		e := bootstrapInputOperation(p.clockGuard, func() (err error) { st, err = f.Stat(); return })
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
	if e := q.routes(p.clockGuard); e != nil {
		return fail(e)
	}
	return q, nil
}
func (q *bootstrapQualification) routeCheck() func(func() error) error {
	return bootstrapPrivateRouteCheck(q.root, q.rootPath, q.rootInfo, q.uid, []bootstrapRoute{q.executable, q.files[0], q.files[1], q.files[2]}, 0)
}
func (q *bootstrapQualification) routes(guard func() error) error { return q.routeCheck()(guard) }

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
	preparation, proof, authorize, reservation := q.preparation, q.proof, q.authorize, q.reservation
	checkRoutes := q.routeCheck()
	path, dir := q.executable.path, q.rootPath
	fs := [3]*os.File{q.files[0].file, q.files[1].file, q.files[2].file}
	if err := preparation.reserve(); err != nil {
		return result, err
	}
	q.active = true
	defer func() { q.active = false; err = errors.Join(err, preparation.finish()) }()
	guard := func(stage string) error {
		if stage == "cleanup-reservation" || stage == "reap-reservation" {
			return reservation(stage)
		}
		readGuard := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := preparation.guard(); err != nil {
				return err
			}
			original := proof(stage)
			return errors.Join(original, ctx.Err(), preparation.guard())
		}
		return checkRoutes(readGuard)
	}

	// Do not even allocate a native queue before the enclosing proof/route/context
	// and preparation preflight succeeds. The owner repeats checks after allocation.
	if e := guard("preflight"); e != nil {
		return result, e
	}
	argv := []string{path, bootstrapChildFlag, string(m)}
	if args != nil {
		argv = args(path, m)
	}
	c, e := startBootstrapOwner(bootstrapLaunch{Path: path, Dir: dir, Args: argv, Files: fs, Guard: guard}, factory)
	if c == nil {
		return result, e
	}
	err = e
	func() {
		// Exactly one cleanup, including unwind before the normal tail. Keep the
		// snapshot/history and comparison after this lexical ownership scope.
		defer func() {
			result, e = c.cleanup()
			err = errors.Join(err, e)
		}()
		if err == nil {
			err = c.prepare(ctx)
		}
		if err == nil {
			err = c.resume(ctx, func(pid int) error { return authorize(pid, m) })
		}
		if err == nil {
			err = c.observe(ctx)
		}
	}()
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

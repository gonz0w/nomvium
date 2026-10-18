// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/tools/internal/filemeta"
)

// Fixed internal profiles, never a caller-selected duration or operator job API.
type completionKind uint8

const (
	completionOrdinary completionKind = iota + 1
	completionCompile
)

func (k completionKind) budget() (time.Duration, bool) {
	switch k {
	case completionOrdinary:
		return 10 * time.Second, true
	case completionCompile:
		return 40 * time.Second, true
	}
	return 0, false
}

type completionSpec struct {
	readGuard             func(string) error // Sealed C handoff proof only; excludes recursive route hashing.
	diagnosticEmptyOutput bool               // Sealed v2 C pending qualification only; never ordinary completion.
	Launch                bootstrapLaunch    // Trusted fixed supervisor vector; native caller remains unwired.
	Expected              [32]byte           // Independently authenticated executable bytes, not self-derived authority.
	Reservation           func(string) error // Separate positive sole-wait/group trust for cleanup only.
	bootstrapFiles        *[2]*os.File       // Fixed v2 FD11 capsule / FD12 held image, sealed by C handoff.
	nativeFiles           *[7]*os.File       // Sealed by the fixed C-owner handoff; no operator FD/vector API.
}
type completionReceipt struct {
	Kind           completionKind
	Outer          bootstrapReceipt
	Output, Stderr []byte
	Error          string
	// One snapshot per stream, including a refused/failed read. A later failure
	// cannot retry or replace the first prefix; empty and unattempted differ.
	OutputReadAttempted, StderrReadAttempted bool
}

type completionRunner struct{ mu sync.Mutex }

// Holds only additional root/executable references; caller owns FD0/1/2.
type completionRoutes struct {
	root     *os.File
	rootInfo os.FileInfo
	rootPath string
	exe      bootstrapRoute
	files    [3]bootstrapRoute
	uid      uint32
}

func openCompletionRoutes(s completionSpec, guard func() error) (*completionRoutes, error) {
	if guard == nil || s.Expected == ([32]byte{}) || s.Launch.Guard == nil || s.Reservation == nil || !filepath.IsAbs(s.Launch.Path) || !filepath.IsAbs(s.Launch.Dir) || len(s.Launch.Args) == 0 || s.Launch.Args[0] != s.Launch.Path {
		return nil, errors.New("incomplete completion inputs")
	}
	for _, p := range []string{s.Launch.Path, s.Launch.Dir} {
		var canonical string
		e := bootstrapInputOperation(guard, func() (err error) { canonical, err = filepath.EvalSymlinks(p); return })
		if e != nil || canonical != p || filepath.Clean(p) != p {
			return nil, errors.Join(errors.New("noncanonical completion input"), e)
		}
	}
	r := &completionRoutes{rootPath: s.Launch.Dir, uid: uint32(os.Getuid())}
	fail := func(e error) (*completionRoutes, error) { return nil, errors.Join(e, r.close()) }
	var e error
	e = bootstrapInputOperation(guard, func() (err error) { r.root, err = os.Open(s.Launch.Dir); return })
	if e != nil {
		return fail(e)
	}
	e = bootstrapInputOperation(guard, func() (err error) { r.rootInfo, err = r.root.Stat(); return })
	if e != nil {
		return fail(e)
	}
	var f *os.File
	e = bootstrapInputOperation(guard, func() (err error) { f, err = os.Open(s.Launch.Path); return })
	if e != nil {
		if f != nil {
			e = errors.Join(e, f.Close())
		}
		return fail(e)
	}
	r.exe = bootstrapRoute{file: f, path: s.Launch.Path, access: syscall.O_RDONLY, cap: 64 << 20, digest: &s.Expected}
	e = bootstrapInputOperation(guard, func() (err error) { r.exe.initial, err = f.Stat(); return })
	if e != nil {
		return fail(e)
	}
	empty := sha256.Sum256(nil)
	names := [3]string{"input", "output", "error"}
	for i, f := range s.Launch.Files {
		if f == nil {
			return fail(errors.New("missing completion descriptor"))
		}
		var st os.FileInfo
		e := bootstrapInputOperation(guard, func() (err error) { st, err = f.Stat(); return })
		if e != nil || st.Size() != 0 {
			return fail(errors.Join(errors.New("nonfresh completion descriptor"), e))
		}
		r.files[i] = bootstrapRoute{file: f, path: filepath.Join(s.Launch.Dir, names[i]), initial: st, access: syscall.O_RDWR, cap: 64 << 10}
		if i == 0 {
			r.files[i].access, r.files[i].digest = syscall.O_RDONLY, &empty
		}
	}
	if e := r.verify(guard); e != nil {
		return fail(e)
	}
	return r, nil
}
func (r *completionRoutes) close() error {
	var e error
	if r.exe.file != nil {
		e = errors.Join(e, r.exe.file.Close())
		r.exe.file = nil
	}
	if r.root != nil {
		e = errors.Join(e, r.root.Close())
		r.root = nil
	}
	return e
}
func (r *completionRoutes) verify(guard func() error) error {
	return bootstrapPrivateRouteCheck(r.root, r.rootPath, r.rootInfo, r.uid, []bootstrapRoute{r.exe, r.files[0], r.files[1], r.files[2]}, 0)(guard)
}

func completionRead(f *os.File) ([]byte, error) {
	b, e := io.ReadAll(io.NewSectionReader(f, 0, (64<<10)+1))
	if len(b) > 64<<10 {
		return b, errors.Join(e, errors.New("completion output cap"))
	}
	return b, e
}

// Failure export reads only the original held private inode, even after a
// namespace/context guard has failed. It follows no path and supplies no signal,
// wait, admission or ordinary guard authority. VM teardown still bounds blocked
// filesystem calls. Keep one overflow byte and any prefix returned on error.
func completionFailureRead(r bootstrapRoute, uid uint32) ([]byte, error) {
	private := func() (os.FileInfo, error) {
		st, e := r.file.Stat()
		if e != nil {
			return nil, e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		access, ae := bootstrapAccess(r.file)
		flags, fe := bootstrapDescriptorFlags(r.file)
		if !ok || !os.SameFile(st, r.initial) || st.Mode() != 0600 || !st.Mode().IsRegular() ||
			owner.Uid != uid || owner.Nlink != 1 || st.Size() < 0 || ae != nil || access != syscall.O_RDWR || fe != nil || flags != syscall.FD_CLOEXEC {
			return nil, errors.Join(errors.New("unsafe held completion failure evidence"), ae, fe)
		}
		return st, nil
	}
	before, e := private()
	if e != nil {
		return nil, e
	}
	b, original := completionRead(r.file)
	after, e := private()
	if e == nil && !filemeta.Same(before, after) {
		e = errors.New("completion failure evidence changed during read")
	}
	return b, errors.Join(original, e)
}

// One serialized synchronous operation, no exposed owner/resume/adoption method.
// Nil error is outer completion plus checker agreement, never inner/native admission.
func (runner *completionRunner) run(ctx context.Context, kind completionKind, input completionSpec, check func(int, []byte, []byte) error) (out completionReceipt, err error) {
	if input.readGuard != nil || input.diagnosticEmptyOutput {
		e := errors.New("sealed completion fields require fixed C handoff")
		return completionReceipt{Kind: kind, Error: e.Error()}, e
	}
	if !runner.mu.TryLock() {
		e := errors.New("completion runner busy")
		return completionReceipt{Kind: kind, Error: e.Error()}, e
	}
	defer runner.mu.Unlock()
	return runner.runLocked(ctx, kind, input, check)
}

// Internal continuation of an operation whose public entry already holds mu.
func (runner *completionRunner) runLocked(ctx context.Context, kind completionKind, input completionSpec, check func(int, []byte, []byte) error) (out completionReceipt, err error) {
	out.Kind = kind
	defer func() {
		if err != nil {
			out.Error = err.Error()
		}
	}()
	budget, ok := kind.budget()
	if !ok || ctx == nil || check == nil {
		return out, errors.New("invalid completion invocation")
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	start := time.Now()
	// Covers initial route/hash work using this original profile deadline. Cleanup
	// keeps its separate reservation and clocks after ordinary context expiry.
	deadline := start.Add(budget)
	if enclosing, ok := ctx.Deadline(); ok && enclosing.Before(deadline) {
		deadline = enclosing
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	s := input
	s.Launch.Args = append([]string(nil), input.Launch.Args...)
	if input.bootstrapFiles != nil && input.nativeFiles == nil {
		return out, errors.New("C controls without fixed handoff")
	}
	if input.diagnosticEmptyOutput && (input.nativeFiles == nil || input.bootstrapFiles == nil) {
		return out, errors.New("diagnostic completion lacks sealed C handoff")
	}
	var controls [2]*os.File
	if input.bootstrapFiles != nil {
		controls = *input.bootstrapFiles
		if controls[0] == nil || controls[1] == nil {
			return out, errors.New("incomplete C bootstrap controls")
		}
		s.bootstrapFiles = &controls
	}
	var auxiliary [7]*os.File
	if input.nativeFiles != nil {
		auxiliary = *input.nativeFiles
		for _, f := range auxiliary {
			if f == nil {
				return out, errors.New("incomplete C-owner descriptors")
			}
		}
		s.nativeFiles = &auxiliary
	}
	perReadProof := s.Launch.Guard
	if s.readGuard != nil {
		if s.nativeFiles == nil {
			return out, errors.New("unsealed completion read proof")
		}
		perReadProof = s.readGuard
	}
	readAuthority := func(stage string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if perReadProof == nil {
			return errors.New("missing completion guard")
		}
		original := perReadProof(stage)
		return errors.Join(original, ctx.Err())
	}
	routes, e := openCompletionRoutes(s, func() error { return readAuthority("completion-launch") })
	if e != nil {
		return out, e
	}
	defer func() {
		err = errors.Join(err, routes.close())
	}()
	guard := func(stage string) error {
		if stage == "cleanup-reservation" || stage == "reap-reservation" {
			return s.Reservation(stage)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		original := s.Launch.Guard(stage)
		if err := errors.Join(original, ctx.Err()); err != nil {
			return err
		}
		return routes.verify(func() error { return readAuthority(stage) })
	}
	// The queue/registration/observation/resume path is intentionally unavailable.
	ops := bootstrapOps{identity: func(pid int) (int, int, error) {
		g, e := syscall.Getpgid(pid)
		if e != nil {
			return 0, 0, e
		}
		s, e := syscall.Getsid(pid)
		return g, s, e
	}, wait: func(pid, flags int) (int, uint32, error) {
		var status syscall.WaitStatus
		p, e := syscall.Wait4(pid, &status, flags, nil)
		return p, uint32(status), e
	}, signal: syscall.Kill, close: func() error { return nil }, now: time.Now, pause: func(time.Duration) { time.Sleep(20 * time.Millisecond) }}
	c := &bootstrapOwner{ops: ops, guard: guard, deadline: deadline, last: start}
	if e := c.checked(ctx, "completion-launch"); e != nil {
		return out, e
	}
	files := append([]*os.File(nil), s.Launch.Files[:]...)
	if s.nativeFiles != nil {
		files = append(files, nil) // Fixed unused FD3; native parent routes are FD4–10.
		files = append(files, s.nativeFiles[:]...)
		if s.bootstrapFiles != nil {
			files = append(files, s.bootstrapFiles[:]...)
		}
	}
	p, e := os.StartProcess(s.Launch.Path, s.Launch.Args, &os.ProcAttr{Dir: s.Launch.Dir, Env: []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}, Files: files, Sys: &syscall.SysProcAttr{Setsid: true}})
	if e != nil {
		return out, e
	}
	c.process, c.pid, c.result.PID = p, p.Pid, p.Pid
	// Registered before cleanup so failure-only export runs AFTER cleanup, while
	// caller descriptors are still held. Never call the checker on this path or
	// replace bytes/read failures already observed in ordinary completion.
	defer func() {
		if err == nil {
			return
		}
		if !out.OutputReadAttempted {
			out.OutputReadAttempted = true
			out.Output, e = completionFailureRead(routes.files[1], routes.uid)
			err = errors.Join(err, e)
		}
		if !out.StderrReadAttempted {
			out.StderrReadAttempted = true
			out.Stderr, e = completionFailureRead(routes.files[2], routes.uid)
			err = errors.Join(err, e)
		}
	}()
	// Always clean a born owner, even a late launch/stop/check failure.
	defer func() {
		out.Outer, e = c.cleanup()
		err = errors.Join(err, e)
		if err == nil && (!out.Outer.Stopped || !out.Outer.KillSent || !out.Outer.Reaped || !out.Outer.Absent || out.Outer.OwnershipLost || out.Outer.Resumed || out.Outer.Registered || out.Outer.Observed || out.Outer.TerminalRaw != uint32(syscall.SIGKILL)) {
			err = errors.New("incomplete supervisor completion cleanup")
		}
	}()
	if e := c.checked(ctx, "completion-launched"); e != nil {
		return out, c.fail(e)
	}
	c.mu.Lock()
	e = c.prepareStopLocked(ctx)
	c.mu.Unlock()
	if e != nil {
		return out, e
	}
	if e := c.checked(ctx, "completion-read-before"); e != nil {
		return out, c.fail(e)
	}
	out.OutputReadAttempted = true
	out.Output, e = completionRead(s.Launch.Files[1])
	if e != nil {
		return out, c.fail(e)
	}
	out.StderrReadAttempted = true
	out.Stderr, e = completionRead(s.Launch.Files[2])
	if e != nil {
		return out, c.fail(e)
	}
	if e := c.checked(ctx, "completion-read-after"); e != nil {
		return out, c.fail(e)
	}
	if !s.diagnosticEmptyOutput && len(out.Output) == 0 || len(out.Stderr) != 0 {
		return out, c.fail(errors.New("missing completion output or nonempty stderr"))
	}
	if e := check(c.pid, append([]byte(nil), out.Output...), append([]byte(nil), out.Stderr...)); e != nil {
		return out, c.fail(e)
	}
	if e := c.checked(ctx, "completion-check-after"); e != nil {
		return out, c.fail(e)
	}
	// Even a same-size overwrite during a callback must not repair the first bytes.
	for i, before := range [][]byte{out.Output, out.Stderr} {
		after, e := completionRead(s.Launch.Files[i+1])
		if e != nil || !bytes.Equal(before, after) {
			return out, c.fail(errors.Join(errors.New("completion output changed after check"), e))
		}
	}
	return out, c.fail(c.checked(ctx, "completion-output-after"))
}

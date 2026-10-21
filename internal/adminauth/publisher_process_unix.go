// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// Installed factory fixes calls=nil. Tests intercept OS boundaries; no policy,
// request or configuration can substitute an executor or qualification.
type publisherOSCalls struct {
	openNull      func() (*os.File, error)
	pair          func() (publisherDeadlineChannel, *os.File, error)
	start         func(string, []string, *os.ProcAttr) (*os.Process, error)
	wait4         func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)
	kill, release func(*os.Process) error
}
type publisherDeadlineChannel interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}
type publisherNativeChannel struct{ publisherDeadlineChannel }
type publisherManagementEndpoint struct {
	net.Conn
	raw *os.File
}
type publisherOSProcessBackend struct {
	entry    *publisherEntryBinding
	deadline time.Time
	calls    *publisherOSCalls
}

var _ publisherProcessBackend = publisherOSProcessBackend{}

type publisherOSChild struct {
	mu                                 sync.Mutex
	process                            *os.Process
	startPID                           int // Process.Release may invalidate process.Pid.
	unknown, reaped, stopped, released bool
	status                             publisherProcessStatus
	reservation                        *publisherRoleReservation
	receipt                            *publisherKernelReceipt
	wait4                              func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)
	kill, release                      func() error
}

func (p *publisherOSChild) poll() (publisherProcessStatus, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unknown {
		return publisherProcessStatus{}, p.reaped, ErrUnavailable
	}
	if p.reaped {
		return p.status, true, nil
	}
	if p.process == nil || p.process.Pid <= 0 {
		p.unknown = true
		return publisherProcessStatus{}, false, ErrUnavailable
	}
	if p.startPID == 0 {
		p.startPID = p.process.Pid
	}
	if p.process.Pid != p.startPID {
		p.unknown = true
		return publisherProcessStatus{}, false, ErrUnavailable
	}
	wait := p.wait4
	if wait == nil {
		wait = syscall.Wait4
	}
	var s syscall.WaitStatus
	var usage syscall.Rusage
	pid, err := wait(p.startPID, &s, syscall.WNOHANG, &usage)
	if err != nil {
		p.unknown = true
		return publisherProcessStatus{}, false, ErrUnavailable
	}
	if pid == 0 {
		return publisherProcessStatus{}, false, nil
	}
	if pid != p.startPID || !s.Exited() && !s.Signaled() {
		p.unknown = true
		return publisherProcessStatus{}, false, ErrUnavailable
	}
	p.reaped = true // Never wait or signal this lifetime again, even on Release error.
	release := p.release
	if release == nil {
		release = p.process.Release
	}
	if release() != nil {
		p.unknown = true
		return publisherProcessStatus{}, true, ErrUnavailable
	}
	p.released = true
	p.receipt = &publisherKernelReceipt{child: p, reservation: p.reservation, pid: pid}
	if p.reservation != nil {
		p.receipt.ordinal = p.reservation.ordinal
	}
	p.status = publisherProcessStatus{known: true, success: s.Exited() && s.ExitStatus() == 0, pid: pid, native: p.receipt}
	return p.status, true, nil
}
func (p *publisherOSChild) reservationProof(r *publisherRoleReservation, receipt *publisherKernelReceipt) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return r != nil && r == p.reservation && receipt != nil && receipt == p.receipt && receipt.child == p && receipt.pid == p.startPID && p.process != nil && p.reaped && p.released && !p.unknown && p.status.known && p.status.native == receipt
}
func (p *publisherOSChild) stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.process == nil || p.process.Pid <= 0 || p.unknown || p.reaped || p.stopped {
		return ErrUnavailable
	}
	p.stopped = true
	kill := p.kill
	if kill == nil {
		kill = p.process.Kill
	}
	return kill()
}

// Raw parent descriptors close exactly once before success. Uncertainty is
// carried into the reservation; no FD-number retry or silent finalizer refund.
func publisherManagementPair() (publisherDeadlineChannel, *os.File, error) {
	syscall.ForkLock.Lock()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(pair[0])
		syscall.CloseOnExec(pair[1])
	}
	syscall.ForkLock.Unlock()
	if err != nil {
		return nil, nil, err
	}
	raw := os.NewFile(uintptr(pair[0]), "publisher-parent")
	inherited := os.NewFile(uintptr(pair[1]), "publisher-child")
	parent, e := net.FileConn(raw)
	closed := raw.Close()
	if parent == nil {
		return nil, inherited, ErrUnavailable
	}
	endpoint := &publisherManagementEndpoint{parent, raw}
	if e != nil || closed != nil {
		return endpoint, inherited, ErrUnavailable
	}
	return endpoint, inherited, nil
}

func (b publisherOSProcessBackend) start(s publisherProcessSpec) (publisherChildProcess, io.ReadWriteCloser, error) {
	r := s.reservation
	if b.entry == nil || r == nil || r.book == nil || r.book.profile != b.entry.profile || r.book.policy != b.entry.policy || b.deadline.IsZero() || !time.Now().Before(b.deadline) {
		r.poison()
		return nil, nil, ErrNativeQualification
	}
	if r.begin(s) != nil {
		return nil, nil, ErrNativeQualification
	}
	s = r.boundSpec() // Execute the immutable claim, never the caller's slice.
	child := &publisherOSChild{reservation: r}
	var channel *publisherNativeChannel
	var inherited *os.File
	known := false
	// Retain on ambiguous Start/temporary close; only terminal can release.
	defer func() {
		var ch io.ReadWriteCloser
		if channel != nil {
			ch = channel
		}
		r.attach(child, ch, known)
	}()
	arguments, err := b.entry.prepare(s)
	if err != nil {
		return child, nil, err
	}
	input, _ := s.input.(*os.File)
	if s.management && input == nil {
		return child, nil, ErrInput
	}
	openNull := func() (*os.File, error) { return os.OpenFile("/dev/null", os.O_RDWR, 0) }
	pair := publisherManagementPair
	start := os.StartProcess
	if b.calls != nil {
		if b.calls.openNull != nil {
			openNull = b.calls.openNull
		}
		if b.calls.pair != nil {
			pair = b.calls.pair
		}
		if b.calls.start != nil {
			start = b.calls.start
		}
	}
	null, err := openNull()
	r.temporary[0] = null
	if err != nil || null == nil {
		if null != nil {
			_ = null.Close()
		} // Once; the reservation already retains error.
		return child, nil, ErrUnavailable
	}
	attr := &os.ProcAttr{Dir: "/", Env: []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin", "LANG=C"}, Sys: &syscall.SysProcAttr{Setpgid: true}, Files: []*os.File{null, null, null}}
	if s.output != nil {
		attr.Files[1] = s.output
	}
	setupErr := error(nil)
	if s.management {
		attr.Files[0] = input
		parent, fd, e := pair()
		inherited = fd
		r.temporary[1] = inherited
		if parent != nil {
			channel = &publisherNativeChannel{parent}
		}
		if e != nil || parent == nil || inherited == nil {
			setupErr = ErrUnavailable
		} else if parent.SetDeadline(b.deadline) != nil {
			setupErr = ErrUnavailable
		}
		attr.Files = append(attr.Files, inherited)
		attr.Sys.Credential = &syscall.Credential{Uid: s.uid, Gid: s.gid, Groups: []uint32{s.gid}}
	}
	if !time.Now().Before(b.deadline) {
		setupErr = ErrUnavailable
	}
	if setupErr == nil {
		child.process, err = start(publisherEntryPath, append([]string{publisherEntryPath}, arguments...), attr)
		if child.process != nil {
			child.startPID = child.process.Pid
		}
		if b.calls != nil {
			child.wait4 = b.calls.wait4
			if b.calls.kill != nil {
				child.kill = func() error { return b.calls.kill(child.process) }
			}
			if b.calls.release != nil {
				child.release = func() error { return b.calls.release(child.process) }
			}
		}
	}
	// StartProcess borrows input/output; close only owned temporary handles.
	if inherited != nil && inherited.Close() != nil {
		setupErr = ErrUnavailable
	}
	if null.Close() != nil {
		setupErr = ErrUnavailable
	}
	known = setupErr == nil && err == nil && child.process != nil && child.startPID > 0
	// A retained process stays pollable after descriptor uncertainty. Its book
	// remains poisoned even when bounded cleanup later reaps the exact child.
	var ch io.ReadWriteCloser
	if channel != nil {
		ch = channel
	}
	if !known {
		return child, ch, ErrUnavailable
	}
	return child, ch, nil
}

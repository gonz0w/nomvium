// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"
)

// Compiled source only. All production entrypoints refuse qualification before
// this backend can be reached. No native process or credential operation is
// executed by portable tests; they substitute the private backend interface.
type publisherOSProcessBackend struct{ entry *publisherEntryBinding }

var _ publisherProcessBackend = publisherOSProcessBackend{}

type publisherOSChild struct {
	mu                       sync.Mutex
	process                  *os.Process
	unknown, reaped, stopped bool
	status                   publisherProcessStatus
	// Private syscall seams for synthetic tests, never request-supplied providers.
	wait4   func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)
	kill    func() error
	release func() error
}

type publisherWaitReceipt struct {
	status syscall.WaitStatus
	usage  syscall.Rusage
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
	wait := p.wait4
	if wait == nil {
		wait = syscall.Wait4
	}
	var s syscall.WaitStatus
	var r syscall.Rusage
	pid, err := wait(p.process.Pid, &s, syscall.WNOHANG, &r)
	if err != nil {
		p.unknown = true // Including ECHILD/EINTR: no guessed status or retry.
		return publisherProcessStatus{}, false, ErrUnavailable
	}
	if pid == 0 {
		return publisherProcessStatus{}, false, nil
	}
	if pid != p.process.Pid || !s.Exited() && !s.Signaled() {
		p.unknown = true
		return publisherProcessStatus{}, false, ErrUnavailable
	}
	// Consume before Release. No further wait or signal can target this lifetime,
	// including if Release's Go-bookkeeping cleanup becomes uncertain.
	p.reaped = true
	p.status = publisherProcessStatus{known: true, success: s.Exited() && s.ExitStatus() == 0, pid: pid, native: publisherWaitReceipt{s, r}}
	release := p.release
	if release == nil {
		release = p.process.Release
	}
	if release() != nil {
		p.unknown = true
		p.status.known = false
		p.status.success = false
		return p.status, true, ErrUnavailable
	}
	return p.status, true, nil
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
func (b publisherOSProcessBackend) start(s publisherProcessSpec) (publisherChildProcess, io.ReadWriteCloser, error) {
	arguments, err := b.entry.prepare(s)
	if err != nil {
		return nil, nil, err // No direct-target fallback or native setup effects.
	}
	if s.executable == "" || s.management && (s.uid == 0 || s.gid == 0 || s.output != nil) {
		return nil, nil, ErrUnavailable
	}
	attr := &os.ProcAttr{Dir: "/", Env: []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin", "LANG=C"}, Sys: &syscall.SysProcAttr{Setpgid: true}}
	child := &publisherOSChild{}
	// Never install an io.Reader stdin copier: it could retain secret-bearing
	// bytes/goroutines beyond the native ownership proof. Inherit one actual FD.
	input, ok := s.input.(*os.File)
	if s.management && (!ok || input == nil) {
		return child, nil, ErrUnavailable
	}
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return child, nil, err
	}
	attr.Files = []*os.File{null, null, null}
	if s.output != nil {
		attr.Files[1] = s.output // Borrow an actual FD; no output copier/goroutine.
	}
	if s.management {
		attr.Files[0] = input
	}
	var parent net.Conn
	var inherited *os.File
	if s.management {
		// Match Go's fork lock while setting CLOEXEC on newly created descriptors.
		syscall.ForkLock.Lock()
		pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if e == nil {
			syscall.CloseOnExec(pair[0])
			syscall.CloseOnExec(pair[1])
		}
		syscall.ForkLock.Unlock()
		if e != nil {
			if null.Close() != nil {
				child.unknown = true
			}
			return child, nil, e
		}
		raw := os.NewFile(uintptr(pair[0]), "publisher-parent")
		inherited = os.NewFile(uintptr(pair[1]), "publisher-child")
		parent, e = net.FileConn(raw)
		if raw.Close() != nil {
			child.unknown = true
		}
		if e != nil || child.unknown {
			if inherited.Close() != nil {
				child.unknown = true
			}
			if parent != nil && parent.Close() != nil {
				child.unknown = true
			}
			if null.Close() != nil {
				child.unknown = true
			}
			return child, nil, ErrUnavailable
		}
		attr.Files = append(attr.Files, inherited) // Exactly fd3, no descriptor passing.
		attr.Sys.Credential = &syscall.Credential{Uid: s.uid, Gid: s.gid, Groups: []uint32{s.gid}}
	}
	// Credential drop and protocol fd3 remapping precede the non-setuid entry.
	// P's installation fd3 is CLOEXEC; it is never inherited by these children.
	child.process, err = os.StartProcess(publisherEntryPath, append([]string{publisherEntryPath}, arguments...), attr)
	// StartProcess borrows these *os.File objects; it does not close them. Adapter
	// makes each parent-side close once, including after an unsuccessful Start.
	if inherited != nil && inherited.Close() != nil {
		child.unknown = true
	}
	if null.Close() != nil {
		child.unknown = true
	}
	if err != nil || child.unknown {
		return child, parent, ErrUnavailable
	}
	return child, parent, nil
}

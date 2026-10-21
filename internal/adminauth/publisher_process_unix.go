// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
)

// Compiled source only. All production entrypoints refuse qualification before
// this backend can be reached. No native process or credential operation is
// executed by portable tests; they substitute the private backend interface.
type publisherOSProcessBackend struct{}

var _ publisherProcessBackend = publisherOSProcessBackend{}

type publisherOSChild struct {
	cmd     *exec.Cmd
	unknown bool
}

func (p *publisherOSChild) wait() (publisherProcessStatus, error) {
	err := p.cmd.Wait()
	s := p.cmd.ProcessState
	status := publisherProcessStatus{known: s != nil, success: err == nil && s != nil && s.Success(), native: s}
	if p.cmd.Process != nil {
		status.pid = p.cmd.Process.Pid
	}
	if p.unknown {
		status.known = false
	}
	return status, err
}
func (p *publisherOSChild) stop() error {
	if p.cmd.Process == nil {
		return ErrUnavailable
	}
	return p.cmd.Process.Kill()
}
func (publisherOSProcessBackend) start(s publisherProcessSpec) (publisherChildProcess, io.ReadWriteCloser, error) {
	if s.executable == "" || s.management && (s.uid == 0 || s.gid == 0) {
		return nil, nil, ErrUnavailable
	}
	cmd := exec.Command(s.executable, s.arguments...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin", "LANG=C"}
	cmd.Dir = "/"
	child := &publisherOSChild{cmd: cmd}
	// Never install an io.Reader stdin copier: it could retain secret-bearing
	// bytes/goroutines beyond the native ownership proof. Inherit one actual FD.
	if s.management {
		input, ok := s.input.(*os.File)
		if !ok || input == nil {
			return child, nil, ErrUnavailable
		}
		cmd.Stdin = input
	}
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return child, nil, err
	}
	cmd.Stdout = null
	cmd.Stderr = null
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
		cmd.ExtraFiles = []*os.File{inherited} // Exactly fd3, no descriptor passing.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: s.uid, Gid: s.gid, Groups: []uint32{s.gid}}}
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	err = cmd.Start()
	// Cmd borrows these *os.File objects; it does not own/close them. Adapter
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

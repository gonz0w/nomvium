// SPDX-License-Identifier: BSD-3-Clause
//go:build (darwin || openbsd) && !nomvium_publisher

package adminauth

import (
	"context"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
)

// This native qualification has no production issuer. It must bind this exact
// M invocation's stdin, inherited fd3, entry/image, parent lifetime and resource
// profile BEFORE ownership or I/O. A policy/Hello/PID/fd number cannot issue it.
// It grants neither publication authority nor a terminal/cleanup callback.
type publisherManagementQualification interface {
	admission(*os.File) error
	pairing(*publisherPolicy, publisherBinding) error
}

// The installed composition always uses the fixed native calls. Tests intercept
// only these boundaries; an operator/configuration cannot supply this source.
type publisherManagementRawCalls struct {
	cloexec func(int) error
	read    func(int, []byte) (int, error)
	write   func(int, []byte) (int, error)
	close   func(int) error
}

type publisherManagementRaw struct {
	mu                sync.Mutex
	calls             *publisherManagementRawCalls
	closed, uncertain bool
}

func managementCloexec(fd int) error {
	flags, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if err != 0 || flags&syscall.FD_CLOEXEC != 0 {
		return ErrUnavailable
	}
	_, _, err = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, flags|syscall.FD_CLOEXEC)
	actual, _, check := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if err != 0 || check != 0 || actual != flags|syscall.FD_CLOEXEC {
		return ErrUnavailable
	}
	return nil
}

func (p *publisherManagementRaw) prepare() error {
	call := managementCloexec
	if p.calls != nil && p.calls.cloexec != nil {
		call = p.calls.cloexec
	}
	return call(3)
}
func (p *publisherManagementRaw) Read(data []byte) (int, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, ErrUnavailable
	}
	call := syscall.Read
	if p.calls != nil && p.calls.read != nil {
		call = p.calls.read
	}
	return call(3, data)
}
func (p *publisherManagementRaw) Write(data []byte) (int, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, ErrUnavailable
	}
	call := syscall.Write
	if p.calls != nil && p.calls.write != nil {
		call = p.calls.write
	}
	return call(3, data)
}
func (p *publisherManagementRaw) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ErrUnavailable // No FD-number retry, including after unknown Close.
	}
	p.closed = true
	call := syscall.Close
	if p.calls != nil && p.calls.close != nil {
		call = p.calls.close
	}
	if call(3) != nil {
		p.uncertain = true
		return ErrUnavailable
	}
	return nil
}

type publisherManagementSource struct {
	target    string
	files     ownerFiles
	bootstrap func() (*Bootstrap, error)
	raw       *publisherManagementRawCalls
}
type publisherManagementStartup struct {
	attempted atomic.Bool
	retained  atomic.Pointer[publisherManagementInvocation]
}
type publisherManagementInvocation struct {
	qualification publisherManagementQualification
	input         *os.File // Borrowed; never closed or copied by this composition.
	source        publisherManagementSource
	channel       *publisherManagementRaw
	bootstrap     *Bootstrap
	binding       publisherBinding
	policy        publisherPolicy
	pairHash      string          // Exact protected Busy frame, including the M floor/hash.
	reader        *publisherStore // Retain any uncertain root-reader lifetime.
	owner         recordOwnerCell
	used          atomic.Bool
	firstFault    string // Fixed class only; never an engine/OS/secret error string.
	uncertain     bool
	finished      bool
}

var installedPublisherManagement publisherManagementStartup

// No installed entrypoint calls this until real native qualification exists.
// Fixed source binding, not a provider/flag or a positive qualification issuer.
func prepareInstalledPublisherManagement(ctx context.Context, q publisherManagementQualification, input *os.File) (*publisherManagementInvocation, error) {
	return installedPublisherManagement.prepare(ctx, q, input, publisherManagementSource{
		target: runtime.GOOS, files: nativeOwnerFiles{}, bootstrap: StartBootstrap,
	})
}

func (s *publisherManagementStartup) prepare(ctx context.Context, q publisherManagementQualification, input *os.File, source publisherManagementSource) (*publisherManagementInvocation, error) {
	if !s.attempted.CompareAndSwap(false, true) {
		return s.retained.Load(), ErrInitialized
	}
	i := &publisherManagementInvocation{qualification: q, input: input, source: source}
	s.retained.Store(i) // Failure/unknown cleanup cannot create another lifetime.
	fail := func(class string, err error) (*publisherManagementInvocation, error) {
		i.used.Store(true)
		return i, i.finish(class, err)
	}
	if ctx == nil || ctx.Err() != nil || q == nil || input == nil || source.target != "openbsd" || source.files == nil || source.bootstrap == nil || q.admission(input) != nil {
		return fail("Admission", ErrNativeQualification)
	}
	// Only successful native admission transfers fd3 ownership. Before this mark
	// even closing fd3 would risk acting on an unrelated caller descriptor.
	i.channel = &publisherManagementRaw{calls: source.raw}
	if ctx.Err() != nil {
		return fail("Admission", ErrUnavailable)
	}
	if i.channel.prepare() != nil {
		return fail("Descriptor", ErrUnavailable)
	}
	if ctx.Err() != nil {
		return fail("Descriptor", ErrUnavailable)
	}
	binding, policy, pairHash, err := i.readPair()
	if err != nil || ctx.Err() != nil {
		if err == nil {
			err = ErrUnavailable
		}
		return fail("Pairing", err)
	}
	i.binding, i.policy, i.pairHash = binding, policy, pairHash
	i.bootstrap, err = source.bootstrap()
	if err != nil || ctx.Err() != nil || !i.bootstrapMatches() {
		return fail("Bootstrap", ErrUnavailable)
	}
	return i, nil
}

func (i *publisherManagementInvocation) bootstrapMatches() bool {
	m := i.bootstrap.Authentication()
	return m != nil && m.state != nil && m.state.principal == i.policy.Principal && i.bootstrap.PolicyReference() == i.policy.Reference
}

func (i *publisherManagementInvocation) readPair() (publisherBinding, publisherPolicy, string, error) {
	r, err := openPublisherStore(i.source.files, false)
	i.reader = r
	if r == nil {
		return publisherBinding{}, publisherPolicy{}, "", ErrUnavailable
	}
	if !r.closeInputs() {
		i.uncertain = true
		err = ErrUnavailable
	}
	if err != nil || r.policy == nil || r.state == nil || r.state.Phase != "Busy" || len(r.state.Pending) != 0 {
		return publisherBinding{}, publisherPolicy{}, "", ErrUnavailable
	}
	b := publisherBinding{r.state.Epoch, r.state.Policy, r.state.Incarnation, revisionOf(r.state.Catalog)}
	if !b.matches(r.state) || i.qualification.pairing(r.policy, b) != nil {
		return publisherBinding{}, publisherPolicy{}, "", ErrNativeQualification
	}
	return b, *r.policy, publisherDigest(r.disk.staged), nil
}

func (i *publisherManagementInvocation) run(ctx context.Context) (result error) {
	if i == nil || !i.used.CompareAndSwap(false, true) {
		return ErrInitialized
	}
	defer func() { result = i.finish("Stream", result) }()
	if ctx == nil || ctx.Err() != nil || i.uncertain || i.qualification.admission(i.input) != nil || ctx.Err() != nil {
		return ErrNativeQualification
	}
	binding, policy, pairHash, err := i.readPair()
	if err != nil || ctx.Err() != nil || binding != i.binding || policy != i.policy || pairHash != i.pairHash || !i.bootstrapMatches() {
		return ErrNativeQualification
	}
	// P owns physical timeout/reaping. No abort goroutine, new channel, peer
	// inspection, Manager or owner is created to escape blocked/uncertain work.
	return runPairedRecordStream(ctx, i.bootstrap, &i.owner, i.source.files, i.input, i.channel, i.binding)
}

func (i *publisherManagementInvocation) finish(class string, result error) error {
	if i.finished {
		return ErrUnavailable
	}
	i.finished = true
	if result != nil && i.firstFault == "" {
		i.firstFault = class
	}
	i.owner.mu.Lock()
	retired := i.owner.retired
	i.owner.mu.Unlock()
	if !retired {
		i.owner.retire()
	}
	if !i.owner.cleanupKnown() {
		i.uncertain = true
	}
	if i.channel != nil && i.channel.Close() != nil {
		i.uncertain = true
	}
	if i.uncertain {
		if i.firstFault == "" {
			i.firstFault = "Cleanup"
		}
		return ErrCLILogoutUnknown
	}
	return result
}

var _ io.ReadWriteCloser = (*publisherManagementRaw)(nil)

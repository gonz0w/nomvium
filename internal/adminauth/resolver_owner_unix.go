//go:build openbsd || darwin

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"math"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const resolverDaemonPath = "/usr/sbin/unbound"

// No production issuer exists. Initial admission binds actual previous-owner
// exclusion, entry/images/ABI/class and the complete effective resource graph.
// Same-owner continuation uses the actual retired lifetime pointer, never a
// parsed receipt, Clean/PID/lease or a successor-owner transport.
type resolverOwnerQualification interface {
	publisherEntryQualification
	binding() (publisherUpdateIdentity, resolverOwnerResources, error)
	current(*resolverOwner) error
	daemonAdmission(*resolverOwner) error
	// Exact wait/Release is not zero old kernel/TCP/encoded-output tail. This
	// premise must cover complete sequential overlap/FDs/rolling metadata inside
	// existing groups; no status/number or nominal source issuer supplies it.
	sequentialRetirement(*resolverOwner, *resolverLifetime) error
	executableDigest(string) (string, error)
}

type resolverOwnerResources struct {
	owner, resolver publisherRoleBound
	envelope        filterResourceEnvelope
}

func resolverPeak(b publisherRoleBound, ceiling uint64) (uint64, bool) {
	if b.data == 0 || b.stack == 0 || b.other == 0 || b.entry == 0 || b.nofile < 4 || b.nofile >= math.MaxInt64 {
		return 0, false
	}
	n, ok := publisherSum(b.data, b.stack)
	if !ok {
		return 0, false
	}
	n, ok = publisherSum(n, b.other)
	if !ok {
		return 0, false
	}
	n = max(n, b.entry)
	return n, n <= ceiling
}
func (r resolverOwnerResources) charge() (uint64, uint64, bool) {
	owner, a := resolverPeak(r.owner, publisherOwnerMaximumBytes)
	daemon, b := resolverPeak(r.resolver, publisherResolverMaximumBytes)
	_, _, c := r.envelope.charge()
	p, d := r.envelope.p.peak()
	fork := max(owner, daemon)
	return owner, fork, a && b && c && d && owner <= p &&
		r.envelope.helper.data <= r.owner.data && r.envelope.helper.stack <= r.owner.stack &&
		r.envelope.helper.nofile <= r.owner.nofile && owner <= r.envelope.fixed.owner && fork <= r.envelope.fixed.resolver
}

type resolverOwnerCalls struct {
	control       *filterControlCalls
	current       *filterCurrentCalls
	storeFiles    func() ownerFiles
	openNull      func() (*os.File, error)
	closeNull     func(*os.File) error
	start         func(string, []string, *os.ProcAttr) (*os.Process, error)
	wait4         func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)
	kill, release func(*os.Process) error
}
type resolverOwnerCell struct {
	attempted atomic.Bool
	retained  atomic.Pointer[resolverOwner]
}

// Every record and original child has a new address. Retired records are never
// zeroed/copied/reused, including when the kernel later reuses the numeric PID.
type resolverLifetime struct {
	self                                                                *resolverLifetime
	owner                                                               *resolverOwner
	ordinal                                                             uint64
	original                                                            *publisherOSChild
	control                                                             *filterStockControl
	borrowed                                                            *filterStore
	opening                                                             *resolverStartupStore
	null                                                                *os.File
	started, launchAttempted, setupKnown, nullCloseAttempted            bool
	loaded, loadAttempted, frozen, retired, uncertain, cleanupAttempted bool
}
type resolverRestartRequest struct {
	self    *resolverRestartRequest
	life    *resolverLifetime
	ordinal uint64
}
type resolverOwner struct {
	mu                                          sync.Mutex
	self                                        *resolverOwner
	cell                                        *resolverOwnerCell
	qualified                                   resolverOwnerQualification
	identity                                    publisherUpdateIdentity
	resources                                   resolverOwnerResources
	installation                                *publisherInstallation
	calls                                       *resolverOwnerCalls // nil in the fixed installed composition
	active, previous                            *resolverLifetime
	ordinal                                     uint64
	pending                                     *resolverRestartRequest
	effects, uncertain, shutdown, transitioning bool
}

var resolverProcessOwner resolverOwnerCell

func (c *resolverOwnerCell) prepare(q resolverOwnerQualification, files publisherInstallFiles, calls *resolverOwnerCalls) (*resolverOwner, error) {
	if c == nil || !c.attempted.CompareAndSwap(false, true) {
		return nil, ErrUnavailable
	}
	o := &resolverOwner{cell: c, qualified: q, calls: calls}
	o.self = o
	c.retained.Store(o)
	if q == nil || files == nil || q.admission() != nil {
		return o, ErrNativeQualification
	}
	id, resources, err := q.binding()
	if err != nil || !digestText(id.generation) || !digestText(id.invocation) {
		return o, ErrNativeQualification
	}
	if _, _, ok := resources.charge(); !ok {
		return o, ErrNativeQualification
	}
	o.identity, o.resources, o.effects = id, resources, true
	o.installation, err = acceptPublisherInstallation(files, q)
	if err != nil {
		o.uncertain = true
		return o, err
	}
	if o.baseLocked() != nil {
		o.uncertain = true
		return o, ErrNativeQualification
	}
	_, err = o.newLifetimeLocked(nil)
	return o, err
}
func (o *resolverOwner) registered() bool {
	return o != nil && o.self == o && o.cell != nil && o.cell.retained.Load() == o
}
func (o *resolverOwner) baseLocked() error {
	if !o.registered() || o.qualified == nil || o.uncertain || o.installation == nil || !o.installation.ready ||
		o.installation.check() != nil || o.qualified.admission() != nil {
		return ErrNativeQualification
	}
	id, r, err := o.qualified.binding()
	if err != nil || id != o.identity || r != o.resources || o.qualified.current(o) != nil {
		return ErrNativeQualification
	}
	return nil
}
func (o *resolverOwner) owns(l *resolverLifetime) bool {
	return o.registered() && l != nil && l.self == l && l.owner == o && l.original != nil && l.ordinal != 0
}
func (o *resolverOwner) poisonLocked(l *resolverLifetime) error {
	o.uncertain = true
	if o.owns(l) {
		l.uncertain, l.frozen = true, true
	}
	return ErrUnavailable
}
func (l *resolverLifetime) receipt() *publisherKernelReceipt {
	if l == nil || l.self != l || l.original == nil {
		return nil
	}
	c := l.original
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.receipt == nil || c.receipt.child != c || c.receipt.pid != c.startPID ||
		!c.reaped || !c.released || c.unknown || !c.status.known || c.status.native != c.receipt {
		return nil
	}
	return c.receipt
}
func (l *resolverLifetime) inputsClosed() bool {
	if l == nil || l.self != l || l.uncertain || l.null != nil || l.borrowed != nil {
		return false
	}
	if l.launchAttempted && (!l.setupKnown || !l.nullCloseAttempted) {
		return false
	}
	c := l.control
	if c == nil {
		return true
	}
	if c.known() != nil || c.root == nil || c.root.disk == nil || c.root.disk.uncertain {
		return false
	}
	for _, fd := range c.root.disk.held {
		if fd >= 0 {
			return false
		}
	}
	if observed, ok := c.root.disk.files.(*resolverStoreFiles); ok && !observed.knownClosed() {
		return false
	}
	if s := c.seed; s != nil {
		if s.uncertain {
			return false
		}
		for i, r := range s.dirs {
			if r != nil && !s.dirClosed[i] {
				return false
			}
		}
		for _, f := range s.files {
			if f.file != nil && !f.attempted {
				return false
			}
		}
	}
	if s := c.current; s != nil {
		if s.uncertain || !s.closeAttempted {
			return false
		}
		for i, r := range s.dirs {
			if r != nil && !s.dirClosed[i] {
				return false
			}
		}
		for _, f := range s.files {
			if f.file != nil && !f.attempted {
				return false
			}
		}
	}
	return true
}
func (l *resolverLifetime) fullyRetired() bool {
	return l != nil && l.frozen && l.retired && !l.uncertain && l.receipt() != nil && l.inputsClosed() && l.opening == nil
}
func (o *resolverOwner) newLifetimeLocked(opening *resolverStartupStore) (*resolverLifetime, error) {
	if o.baseLocked() != nil || o.shutdown || o.ordinal == math.MaxUint64 {
		return nil, ErrNativeQualification
	}
	old := o.active
	if old != nil {
		if !o.owns(old) || !old.frozen || !old.retired || old.receipt() == nil || !old.inputsClosed() ||
			o.qualified.sequentialRetirement(o, old) != nil {
			return nil, o.poisonLocked(old)
		}
		if o.previous != nil && !o.previous.fullyRetired() {
			return nil, o.poisonLocked(old)
		}
		// Only closed retired history is evicted. This is not a GC/RSS refund.
		o.previous = old
	}
	o.ordinal++
	l := &resolverLifetime{owner: o, ordinal: o.ordinal, original: new(publisherOSChild), opening: opening}
	l.self = l
	if opening != nil {
		l.borrowed = opening.store
	}
	if old != nil {
		old.opening = nil
	}
	o.active = l
	return l, nil
}
func (o *resolverOwner) admissionLocked(l *resolverLifetime) error {
	// A stale/copied lifetime/control refuses without poisoning a newer child.
	if !o.owns(l) || o.active != l || l.ordinal != o.ordinal {
		return ErrNativeQualification
	}
	if o.baseLocked() != nil || o.shutdown || !l.started || l.frozen || l.retired || l.uncertain ||
		o.qualified.daemonAdmission(o) != nil {
		return o.poisonLocked(l)
	}
	_, done, err := l.original.poll()
	if err != nil || done {
		return o.poisonLocked(l)
	} // Unexpected death is recovery, never restart.
	return nil
}
func (o *resolverOwner) admission() error {
	if o == nil {
		return ErrNativeQualification
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.admissionLocked(o.active)
}
func (o *resolverOwner) start() error {
	return o.startContext(context.Background())
}
func (o *resolverOwner) startContext(ctx context.Context) error {
	if o == nil {
		return ErrNativeQualification
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	l := o.active
	if !o.owns(l) || l.ordinal != o.ordinal || l.started || l.frozen || o.shutdown {
		return ErrNativeQualification
	}
	if ctx == nil || ctx.Err() != nil {
		return context.Canceled
	}
	l.started = true
	if o.baseLocked() != nil || o.qualified.daemonAdmission(o) != nil {
		return o.poisonLocked(l)
	}
	for _, path := range []string{publisherEntryPath, resolverDaemonPath} {
		digest, err := o.qualified.executableDigest(path)
		if err != nil {
			return o.poisonLocked(l)
		}
		unknown, err := publisherExecutable(o.installation.files, path, digest)
		if unknown || err != nil {
			return o.poisonLocked(l)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	openNull := func() (*os.File, error) { return os.OpenFile("/dev/null", os.O_RDWR, 0) }
	start := os.StartProcess
	if o.calls != nil {
		if o.calls.openNull != nil {
			openNull = o.calls.openNull
		}
		if o.calls.start != nil {
			start = o.calls.start
		}
	}
	var err error
	l.null, err = openNull()
	if err != nil || l.null == nil {
		return o.poisonLocked(l)
	}
	attr := &os.ProcAttr{Dir: "/", Env: []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin", "LANG=C"},
		Sys: &syscall.SysProcAttr{Setpgid: true}, Files: []*os.File{l.null, l.null, l.null}}
	argv := []string{publisherEntryPath, "resolver-daemon", "-d", "-p", "-c", filterControlConfig}
	c := l.original
	if l.opening != nil && !l.opening.guarded() {
		err = ErrUnavailable
	} else if ctx.Err() == nil {
		l.launchAttempted = true
		c.process, err = start(publisherEntryPath, argv, attr)
	} else {
		err = ctx.Err()
	}
	if c.process != nil {
		c.startPID = c.process.Pid
	}
	if o.calls != nil {
		c.wait4 = o.calls.wait4
		if o.calls.kill != nil {
			c.kill = func() error { return o.calls.kill(c.process) }
		}
		if o.calls.release != nil {
			c.release = func() error { return o.calls.release(c.process) }
		}
	}
	l.nullCloseAttempted = true
	var closed error
	if o.calls != nil && o.calls.closeNull != nil {
		closed = o.calls.closeNull(l.null)
	} else {
		closed = l.null.Close()
	}
	if closed == nil {
		l.null = nil
	}
	if !l.launchAttempted && closed == nil {
		return err
	}
	if err != nil || c.process == nil || c.startPID <= 0 || closed != nil {
		return o.poisonLocked(l)
	}
	l.setupKnown = true
	return nil
}
func (o *resolverOwner) firstLoad(ctx context.Context, s *filterStore, q filterStockInstalledQualification, until time.Time, now uint64) error {
	if o == nil || q == nil || o.admission() != nil {
		return ErrNativeQualification
	}
	envelope, envelopeErr := q.resourceEnvelope()
	o.mu.Lock()
	l := o.active
	if !o.owns(l) || envelopeErr != nil || envelope != o.resources.envelope || !currentFilterPhase(s) ||
		l.frozen || l.loadAttempted || l.borrowed != nil && l.borrowed != s {
		o.mu.Unlock()
		return ErrUnavailable
	}
	l.loadAttempted, l.borrowed = true, s
	control, err := newStockFilterControl(s, o.installation, q, until)
	l.control = control
	if control != nil {
		control.resolverOwner, control.resolverLife, control.resolverOrdinal = o, l, l.ordinal
		if o.calls != nil {
			control.calls, control.currentCalls = o.calls.control, o.calls.current
		}
		if l.opening != nil {
			control.current, control.seed = l.opening.current, l.opening.seed
		}
	}
	o.mu.Unlock()
	if err == nil {
		if s.state.Phase == "Prepared" {
			err = runInitialFilterLoad(ctx, s, control, now)
		} else {
			err = runCurrentFilterLoad(ctx, s, control)
		}
	}
	if err == nil && (control.known() != nil || !s.disk.closeStartup() || s.disk.held[7] >= 0 || s.disk.uncertain) {
		err = ErrUnavailable
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.active != l {
		return ErrNativeQualification
	}
	if err != nil {
		return o.poisonLocked(l)
	}
	l.borrowed, l.loaded, l.opening = nil, true, nil
	return nil
}
func (o *resolverOwner) controlAdmission(control *filterStockControl) error {
	if o == nil || control == nil {
		return ErrNativeQualification
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	l := control.resolverLife
	if !o.owns(l) || o.active != l || l.control != control || control.resolverOrdinal != l.ordinal ||
		l.ordinal != o.ordinal || l.borrowed != control.root {
		return ErrNativeQualification
	}
	return o.admissionLocked(l)
}
func (o *resolverOwner) cleanupBefore(l *resolverLifetime, until time.Time) error {
	if o == nil {
		return ErrNativeQualification
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.owns(l) || o.active != l {
		return ErrNativeQualification
	}
	l.frozen = true
	if l.cleanupAttempted {
		if l.retired && !l.uncertain && !o.uncertain {
			return nil
		}
		return ErrUnavailable
	}
	l.cleanupAttempted = true
	for {
		_, done, err := l.original.poll()
		if err != nil {
			return o.poisonLocked(l)
		}
		if done {
			if o.uncertain || l.uncertain {
				return ErrUnavailable
			}
			l.retired = true
			return nil
		}
		l.original.mu.Lock()
		stopped := l.original.stopped
		l.original.mu.Unlock()
		if !stopped && l.original.stop() != nil {
			o.poisonLocked(l)
		}
		if !time.Now().Before(until) {
			return o.poisonLocked(l)
		}
		time.Sleep(publisherPollInterval)
	}
}
func (o *resolverOwner) retire() error {
	if o == nil {
		return ErrNativeQualification
	}
	o.mu.Lock()
	o.shutdown, o.pending = true, nil
	l := o.active
	if !o.owns(l) {
		o.mu.Unlock()
		return ErrNativeQualification
	}
	l.frozen = true
	if o.baseLocked() != nil || !l.inputsClosed() || l.opening != nil {
		o.poisonLocked(l)
	}
	if !l.launchAttempted && l.original.process == nil && !o.uncertain && l.inputsClosed() && l.opening == nil {
		// A local retained ordinal whose Start was never attempted needs no
		// invented terminal receipt. Shutdown forbids using it for continuation.
		o.mu.Unlock()
		return nil
	}
	o.mu.Unlock()
	return o.cleanupBefore(l, time.Now().Add(publisherTerminalGrace))
}

// The approved full-package policy is stopped service. This live owner never
// invokes an updater callback, converts SH to EX or supplies cold-maintenance
// proof. Ordinary P's separate cooperating updater is unchanged.
func (*resolverOwner) replace(publisherUpdateAction) error { return ErrNativeQualification }

func (o *resolverOwner) requestRestart() *resolverRestartRequest {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	l := o.active
	if o.shutdown || o.transitioning || o.pending != nil || !o.owns(l) || !l.loaded {
		return nil
	}
	if !l.inputsClosed() {
		o.poisonLocked(l)
		return nil
	}
	if o.admissionLocked(l) != nil {
		return nil
	}
	r := &resolverRestartRequest{life: l, ordinal: l.ordinal}
	r.self = r
	o.pending = r
	return r
}
func (o *resolverOwner) observeRestart(sig os.Signal) *resolverRestartRequest {
	if sig != syscall.SIGUSR1 {
		return nil
	}
	return o.requestRestart()
}
func drainResolverRequests(requests <-chan os.Signal) {
	// Production has one raw slot. Drain that already-queued notice once; a
	// signal flood cannot create an unbounded drain or defer shutdown forever.
	select {
	case <-requests:
	default:
	}
}
func (o *resolverOwner) restart(ctx context.Context, r *resolverRestartRequest, q filterStockInstalledQualification, requests <-chan os.Signal) error {
	if o == nil || ctx == nil || q == nil {
		return ErrNativeQualification
	}
	o.mu.Lock()
	old := o.active
	if r == nil || r.self != r || o.pending != r || r.life != old || !o.owns(old) || r.ordinal != old.ordinal || old.ordinal != o.ordinal {
		o.mu.Unlock()
		return ErrNativeQualification
	}
	o.pending = nil
	if ctx.Err() != nil {
		o.mu.Unlock()
		return ctx.Err()
	}
	if o.shutdown {
		o.mu.Unlock()
		return ErrUnavailable
	}
	if o.ordinal == math.MaxUint64 {
		o.mu.Unlock()
		return ErrUnavailable
	}
	if !old.loaded || !old.inputsClosed() {
		err := o.poisonLocked(old)
		o.mu.Unlock()
		return err
	}
	if o.admissionLocked(old) != nil {
		o.mu.Unlock()
		return ErrUnavailable
	}
	o.transitioning = true
	o.mu.Unlock()
	defer func() {
		drainResolverRequests(requests)
		o.mu.Lock()
		o.transitioning = false
		o.mu.Unlock()
	}()
	opening := o.openStartupStore()
	o.mu.Lock()
	old.opening = opening
	o.mu.Unlock()
	if opening.err != nil || !currentFilterPhase(opening.store) || opening.store.state.Phase != "Clean" {
		if !opening.reject() {
			o.mu.Lock()
			err := o.poisonLocked(old)
			o.mu.Unlock()
			return err
		}
		o.mu.Lock()
		old.opening = nil
		o.mu.Unlock()
		if opening.busy() {
			return ErrBusy
		}
		return ErrUnavailable
	}
	if opening.prepareCurrent(o.currentCalls()) != nil {
		if !opening.reject() {
			o.mu.Lock()
			err := o.poisonLocked(old)
			o.mu.Unlock()
			return err
		}
		o.mu.Lock()
		old.opening = nil
		o.mu.Unlock()
		return ErrUnavailable
	}
	// Reject already-observed profile/resource drift while the old child can
	// still serve. Drift after retirement remains a permanent transition failure.
	envelope, profileErr := q.resourceEnvelope()
	if profileErr != nil || envelope != o.resources.envelope || q.admission(opening.store, o.installation) != nil || q.stockProfile(opening.store) != nil {
		if !opening.reject() {
			return o.failTransition(old)
		}
		o.mu.Lock()
		old.opening = nil
		o.mu.Unlock()
		return ErrNativeQualification
	}
	if ctx.Err() != nil {
		if !opening.reject() {
			o.mu.Lock()
			o.poisonLocked(old)
			o.mu.Unlock()
			return ErrUnavailable
		}
		o.mu.Lock()
		old.opening = nil
		o.mu.Unlock()
		return ctx.Err()
	}
	o.mu.Lock()
	if o.active != old || o.baseLocked() != nil || o.shutdown || !old.inputsClosed() {
		err := o.poisonLocked(old)
		o.mu.Unlock()
		return err
	}
	// Only this admitted, observed-nonterminal original may be stopped.
	if o.admissionLocked(old) != nil {
		o.mu.Unlock()
		return ErrUnavailable
	}
	old.frozen = true
	o.mu.Unlock()
	if o.cleanupBefore(old, time.Now().Add(publisherTerminalGrace)) != nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil {
		// The original is retired. Close restart admission before a later
		// notice can mistake this known stop for an unexpected exit.
		return o.cancelTransition(ctx, old, opening)
	}
	o.mu.Lock()
	if o.baseLocked() != nil || o.shutdown || opening.current.guard() != nil {
		err := o.poisonLocked(old)
		o.mu.Unlock()
		return err
	}
	if ctx.Err() != nil {
		o.mu.Unlock()
		return o.cancelTransition(ctx, old, opening)
	}
	next, err := o.newLifetimeLocked(opening)
	o.mu.Unlock()
	if err != nil {
		return o.failTransition(old)
	}
	// Cancellation has priority even after a fresh ordinal has been retained.
	if ctx.Err() != nil {
		return o.cancelTransition(ctx, next, opening)
	}
	if err = o.startContext(ctx); err != nil {
		if ctx.Err() != nil && !o.isUnknown() {
			return o.cancelTransition(ctx, next, opening)
		}
		return o.failTransition(next)
	}
	if ctx.Err() != nil {
		return o.cancelTransition(ctx, next, opening)
	}
	load, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	until, _ := load.Deadline()
	if err = o.firstLoad(load, opening.store, q, until, 0); err != nil {
		return o.failTransition(next)
	}
	return nil
}
func (o *resolverOwner) isUnknown() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.uncertain
}
func (o *resolverOwner) failTransition(l *resolverLifetime) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.poisonLocked(l)
}
func (o *resolverOwner) cancelTransition(ctx context.Context, l *resolverLifetime, opening *resolverStartupStore) error {
	if ctx == nil || ctx.Err() == nil {
		return ErrNativeQualification
	}
	if !opening.reject() {
		return o.failTransition(l)
	}
	o.mu.Lock()
	if !o.owns(l) || o.active != l {
		o.mu.Unlock()
		return ErrNativeQualification
	}
	l.opening, l.borrowed = nil, nil
	o.shutdown, o.pending = true, nil
	o.mu.Unlock()
	if o.retire() != nil {
		return o.failTransition(l)
	}
	return ctx.Err()
}
func (o *resolverOwner) currentCalls() *filterCurrentCalls {
	if o.calls == nil {
		return nil
	}
	return o.calls.current
}

func installedResolverOwnerQualifications() (resolverOwnerQualification, filterStockInstalledQualification, error) {
	return nil, nil, ErrNativeQualification
}
func RunResolverOwner(ctx context.Context) error {
	if ctx == nil {
		return ErrNativeQualification
	}
	entry, stock, err := installedResolverOwnerQualifications()
	if err != nil {
		return err
	}
	if entry == nil || stock == nil || entry.admission() != nil {
		return ErrNativeQualification
	}
	stopContext, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	requests := make(chan os.Signal, 1)
	signal.Notify(requests, syscall.SIGUSR1)
	defer signal.Stop(requests)
	return runInstalledResolverOwnerRequests(stopContext, entry, stock, requests)
}
func runInstalledResolverOwner(ctx context.Context, entry resolverOwnerQualification, stock filterStockInstalledQualification) error {
	return runInstalledResolverOwnerRequests(ctx, entry, stock, nil)
}
func runInstalledResolverOwnerRequests(ctx context.Context, entry resolverOwnerQualification, stock filterStockInstalledQualification, requests <-chan os.Signal) error {
	if ctx == nil || ctx.Err() != nil || entry == nil || stock == nil {
		return ErrNativeQualification
	}
	o, err := resolverProcessOwner.prepare(entry, nativePublisherInstallFiles{}, nil)
	if err != nil {
		return resolverOwnerFailure(o, err)
	}
	opening := o.openStartupStore()
	o.active.opening, o.active.borrowed = opening, opening.store
	if opening.prepareStartup(o.currentCalls()) != nil {
		return resolverOwnerFailure(o, ErrNativeQualification)
	}
	if ctx.Err() != nil {
		if o.cancelTransition(ctx, o.active, opening) != nil && o.isUnknown() {
			return resolverOwnerFailure(o, ctx.Err())
		}
		return ctx.Err()
	}
	if err = o.startContext(ctx); err != nil {
		if ctx.Err() != nil && !o.isUnknown() {
			_ = o.cancelTransition(ctx, o.active, opening)
			if !o.isUnknown() {
				return ctx.Err()
			}
		}
		return resolverOwnerFailure(o, err)
	}
	load, cancel := context.WithTimeout(ctx, 10*time.Minute)
	until, _ := load.Deadline()
	now := time.Now().Unix()
	if now <= 0 {
		err = ErrUnavailable
	} else {
		err = o.firstLoad(load, opening.store, stock, until, uint64(now))
	}
	cancel()
	if err != nil {
		return resolverOwnerFailure(o, err)
	}
	drainResolverRequests(requests)
	return o.run(ctx, stock, requests)
}
func resolverOwnerFailure(o *resolverOwner, err error) error {
	if o == nil || !o.effects {
		return err
	}
	o.mu.Lock()
	o.uncertain, o.shutdown, o.pending = true, true, nil
	l := o.active
	if o.owns(l) {
		l.uncertain, l.frozen = true, true
	}
	o.mu.Unlock()
	if l != nil {
		_ = o.cleanupBefore(l, time.Now().Add(publisherTerminalGrace))
	}
	for {
		time.Sleep(time.Second)
	}
}
func (o *resolverOwner) run(ctx context.Context, q filterStockInstalledQualification, requests <-chan os.Signal) error {
	if ctx == nil {
		return resolverOwnerFailure(o, ErrNativeQualification)
	}
	for {
		if ctx.Err() != nil {
			if err := o.retire(); err != nil {
				return resolverOwnerFailure(o, err)
			}
			return nil
		}
		if err := o.admission(); err != nil {
			return resolverOwnerFailure(o, err)
		}
		select {
		case sig, ok := <-requests:
			if !ok {
				requests = nil
				continue
			} // EOF never requests a restart.
			if sig != syscall.SIGUSR1 {
				continue
			}
			if ctx.Err() != nil {
				continue
			}
			if r := o.observeRestart(sig); r != nil {
				err := o.restart(ctx, r, q, requests)
				o.mu.Lock()
				unknown := o.uncertain
				o.mu.Unlock()
				if unknown {
					return resolverOwnerFailure(o, err)
				}
				if err != nil && ctx.Err() == nil {
					continue
				} // Known rejection, no retry.
			}
		default:
			time.Sleep(publisherPollInterval)
		}
	}
}

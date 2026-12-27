// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const filterUpdaterPath = "/usr/local/libexec/nomvium-feed-updater"
const filterManagementPath = "/usr/local/libexec/nomvium-filter-management"

type filterResourceEnvelope struct {
	p, updater, helper publisherRoleBound
	management         publisherRoleBound
	fixed              publisherFixedResources
}

func (e filterResourceEnvelope) charge() (uint64, uint64, bool) {
	p, ok := e.p.peak()
	f, ok2 := e.updater.peak()
	h, ok3 := e.helper.peak()
	fixed, ok4 := e.fixed.charge()
	if !ok || !ok2 || !ok3 || !ok4 || e.updater.nofile < 12 || e.updater.data > e.p.data || e.updater.stack > e.p.stack || e.updater.nofile > e.p.nofile || e.helper.data > e.p.data || e.helper.stack > e.p.stack || e.helper.nofile > e.p.nofile {
		return 0, 0, false
	}
	if e.management != (publisherRoleBound{}) {
		m, valid := e.management.peak()
		if !valid || e.management.data > e.p.data || e.management.stack > e.p.stack || e.management.nofile > e.p.nofile {
			return 0, 0, false
		}
		f = max(f, m)
	}
	base, good := publisherSum(p, fixed)
	if !good {
		return 0, 0, false
	}
	withF, good := publisherSum(base, max(p, f))
	if !good {
		return 0, 0, false
	}
	// Preserve the adopted group overlap even when the ordinary implementation
	// retires F before helpers. No implicit borrowing or native numeric default.
	all, good := publisherSum(withF, max(p, h))
	return base, max(p, f), good && all <= publisherMaximumBytes
}

// Exact native qualification is sealed/private and still has no production
// issuer. It attests leaf, images, entire process graph and closed resources;
// numeric limits, parsed state and fd shape cannot implement it.
type filterInstalledQualification interface {
	admission(*filterStore, *publisherInstallation) error
	resourceEnvelope() (filterResourceEnvelope, error)
	executableDigest(string) (string, error)
}
type filterLedgerProfile struct {
	base         filterInstalledQualification
	root         *filterStore
	installation *publisherInstallation
	policy       *filterPolicy
	policyBytes  string
	envelope     filterResourceEnvelope
}

func (p *filterLedgerProfile) admission(s *filterStore) error {
	if p == nil || p.base == nil || s == nil || s != p.root || s.policy != p.policy || s.disk == nil || s.disk.uncertain || s.disk.held[7] < 0 || p.installation == nil || !p.installation.ready || p.installation.check() != nil || s.state == nil || s.state.Policy != s.policyHash {
		return ErrNativeQualification
	}
	b, e := json.Marshal(s.policy)
	if e != nil || string(b) != p.policyBytes || publisherDigest(b) != s.policyHash {
		return ErrNativeQualification
	}
	held, e := s.disk.files.fstat(s.disk.held[7])
	named, e2 := s.disk.files.lstat(filterNames()[7])
	if e != nil || e2 != nil || held != named || held != s.disk.facts[7] {
		s.disk.uncertain = true
		return ErrNativeQualification
	}
	envelope, e := p.base.resourceEnvelope()
	if e != nil || envelope != p.envelope {
		return ErrNativeQualification
	}
	return p.base.admission(s, p.installation)
}

// This invocation strongly retains original process, files, profile/installation
// and actual root writer across every uncertain return. It is one-shot, with no
// reset/retry/receipt adoption. The eventual installed caller must retain it
// through actual P exit; P exit alone is never F reclamation evidence.
type filterInstalledInvocation struct {
	root         *filterStore
	installation *publisherInstallation
	profile      *filterLedgerProfile
	job          *filterUpdaterJob
	native       filterNative
	firstLoad    *filterStockControl
	used         atomic.Bool
	until        time.Time
	now          uint64
	cell         *filterInvocationCell
}
type filterInvocationCell struct {
	attempted atomic.Bool
	retained  atomic.Pointer[filterInstalledInvocation]
}

var filterProcessInvocation filterInvocationCell

func (c *filterInvocationCell) start(s *filterStore, installation *publisherInstallation, q filterInstalledQualification, native filterNative, until time.Time, now uint64) (*filterInstalledInvocation, error) {
	if c == nil || !c.attempted.CompareAndSwap(false, true) {
		return nil, ErrUnavailable
	}
	i, e := wireFilterInvocation(s, installation, q, native, until, now)
	i.cell = c
	c.retained.Store(i)
	return i, e
}
func wireFilterInvocation(s *filterStore, installation *publisherInstallation, q filterInstalledQualification, native filterNative, until time.Time, now uint64) (*filterInstalledInvocation, error) {
	i := &filterInstalledInvocation{root: s, installation: installation, native: native, until: until, now: now}
	if !s.ready() || installation == nil || q == nil || native == nil || until.IsZero() || !time.Now().Before(until) || time.Until(until) > 10*time.Minute || now == 0 {
		return i, ErrNativeQualification
	}
	envelope, e := q.resourceEnvelope()
	if e != nil {
		return i, e
	}
	if _, _, ok := envelope.charge(); !ok {
		return i, ErrNativeQualification
	}
	b, _ := json.Marshal(s.policy)
	i.profile = &filterLedgerProfile{base: q, root: s, installation: installation, policy: s.policy, policyBytes: string(b), envelope: envelope}
	if i.profile.admission(s) != nil || native.admission(s) != nil {
		return i, ErrNativeQualification
	}
	i.job = &filterUpdaterJob{root: s, profile: i.profile, until: until}
	return i, nil
}
func (i *filterInstalledInvocation) run(ctx context.Context) error {
	if i == nil || (i.job == nil) == (i.firstLoad == nil) || i.cell == nil || i.cell.retained.Load() != i || ctx == nil || !i.used.CompareAndSwap(false, true) {
		return ErrNativeQualification
	}
	bounded, cancel := context.WithDeadline(ctx, i.until)
	defer cancel()
	if i.firstLoad != nil {
		return runInitialFilterLoad(bounded, i.root, i.firstLoad, i.now)
	}
	return runFilterUpdate(bounded, i.root, i.job, i.native, i.now, i.job.manualMode)
}

type filterUpdaterJob struct {
	root                                                      *filterStore
	profile                                                   *filterLedgerProfile
	until                                                     time.Time
	work                                                      *filterWork
	child                                                     publisherOwnedChild
	osChild                                                   *publisherOSChild
	manifest                                                  filtering.Manifest
	calls                                                     *publisherOSCalls // nil in fixed production composition
	workCalls                                                 *filterWorkCalls  // nil in fixed production composition
	started, setupKnown, terminal, success, closed, uncertain bool
	charged                                                   uint64
	temporary                                                 [2]filterHeldFile
	manualMode                                                bool
	input                                                     *os.File // Borrowed operator stdin, handed only to the original M.
	hello                                                     filtering.ManualHello
	edit                                                      *filtering.ManualEdit
	workspacePrepared, startSuppressed, unlaunched            bool
}

func (j *filterUpdaterJob) admission(s *filterStore) error {
	if j == nil || s != j.root || j.uncertain || j.profile.admission(s) != nil || !time.Now().Before(j.until) {
		return ErrNativeQualification
	}
	if j.manualMode {
		q, ok := j.profile.base.(filterManualInstalledQualification)
		if !ok || j.input == nil || q.manualAdmission(s, j.input) != nil {
			return ErrNativeQualification
		}
	}
	if _, _, ok := j.profile.envelope.charge(); !ok {
		return ErrNativeQualification
	}
	return nil
}
func (j *filterUpdaterJob) produce(ctx context.Context) (*filtering.Manifest, error) {
	// runFilterUpdate has just checked admission, the confirmed reservation
	// and the deadline. No further setup precedes workspace creation.
	if j.started || j.root.state.Phase != "Updating" ||
		j.manualMode != (j.root.state.Operation == "Manual") {
		return nil, ErrNativeQualification
	}
	j.started = true
	var e error
	j.work, e = newFilterWork(j.root, j.workCalls)
	if e != nil {
		return nil, e
	}
	j.workspacePrepared = true
	_, charge, ok := j.profile.envelope.charge()
	if !ok {
		return nil, ErrNativeQualification
	}
	j.charged = charge
	if e = j.start(ctx); e != nil {
		return nil, e
	}
	// A launched child still requires original-child retirement, even if
	// the reservation changed before we could send its first request.
	if !j.root.updatingCurrent() {
		j.uncertain = true
		return nil, ErrUnavailable
	}
	channel, ok := j.child.channel.(publisherDeadlineChannel)
	if !ok || filtering.ContextErr(ctx) != nil {
		return nil, ErrInput
	}
	// The fixed net.Conn permits SetDeadline during I/O. Join the callback
	// before the original owner begins retirement and closes the channel.
	deadlineSet := make(chan struct{})
	stopInterrupt := context.AfterFunc(ctx, func() {
		defer close(deadlineSet)
		_ = channel.SetDeadline(time.Now())
	})
	defer func() {
		if !stopInterrupt() {
			<-deadlineSet
		}
	}()
	// The channel deadline bounds blocked calls. Check the job before
	// each call too, including the payload and final EOF reads.
	in := filterStageReader{ctx, channel}
	out := filterStageWriter{ctx, channel}
	if j.manualMode {
		j.hello = filtering.ManualHello{Version: 1, Binding: filtering.ManualBinding{Binding: filtering.Binding{Policy: j.root.policyHash, Incarnation: j.root.policy.Incarnation, Generation: j.root.state.MaxGeneration}, Base: j.root.state.AckGeneration, Manual: j.root.state.AckManual, Catalog: j.root.state.Catalog}, Reference: j.root.policy.Reference, Principal: j.root.policy.Principal}
		if e = filtering.WriteManualHello(out, j.hello); e != nil {
			return nil, e
		}
		r, e := filtering.ReadManualResponse(in, j.hello.Binding)
		if e != nil || filtering.ContextErr(ctx) != nil || r.Kind != "Edit" {
			return nil, ErrInput
		}
		j.edit = r.Edit
		j.manifest = filtering.Manifest{Sources: append([]filtering.Receipt(nil), j.root.state.Sources...)}
		return &j.manifest, nil
	}
	b := filtering.Binding{Policy: j.root.policyHash, Incarnation: j.root.policy.Incarnation, Generation: j.root.state.MaxGeneration}
	request := filtering.WorkerRequest{Version: 1, Binding: b, Sources: append([]filtering.EnrolledSource(nil), j.root.policy.Sources...)}
	if e = filtering.WriteWorkerRequest(out, request); e != nil {
		return nil, e
	}
	response, e := filtering.ReadWorkerResponse(in, b)
	if e != nil || filtering.ContextErr(ctx) != nil || response.Kind != "Compiled" {
		return nil, ErrInput
	}
	j.manifest = *response.Manifest
	return &j.manifest, nil
}
func (j *filterUpdaterJob) start(ctx context.Context) error {
	if filtering.ContextErr(ctx) != nil {
		return ErrUnavailable
	}
	target, want, role, uid, gid := filterUpdaterPath, j.root.policy.UpdaterSHA256, "feed-updater", j.root.policy.UpdaterUID, j.root.policy.UpdaterGID
	if j.manualMode {
		target, want, role, uid, gid = filterManagementPath, j.root.policy.ManagementSHA256, "filter-management", j.root.policy.ManagementUID, j.root.policy.ManagementGID
	}
	digest, e := j.profile.base.executableDigest(target)
	if e != nil || digest != want || j.admission(j.root) != nil || j.manualMode && (j.input == nil || uid == 0 || gid == 0 || !identifier(j.root.policy.Principal) || j.profile.envelope.management == (publisherRoleBound{})) {
		return ErrNativeQualification
	}
	if filtering.ContextErr(ctx) != nil {
		return ErrUnavailable
	}
	openNull := func() (*os.File, error) { return os.OpenFile("/dev/null", os.O_RDWR, 0) }
	pair := publisherManagementPair
	start := os.StartProcess
	if j.calls != nil {
		if j.calls.openNull != nil {
			openNull = j.calls.openNull
		}
		if j.calls.pair != nil {
			pair = j.calls.pair
		}
		if j.calls.start != nil {
			start = j.calls.start
		}
	}
	child := &publisherOSChild{}
	j.osChild = child
	j.child.started = true
	j.child.process = child
	j.child.lease = filterFLease{j}
	null, e := openNull()
	j.temporary[0].file = null
	if e != nil || null == nil {
		j.uncertain = true
		return ErrUnavailable
	}
	parent, inherited, e := pair()
	j.temporary[1].file = inherited
	if parent != nil {
		j.child.channel = parent
	}
	setupErr := e
	if parent == nil || inherited == nil {
		setupErr = ErrUnavailable
	}
	if setupErr == nil {
		deadline := j.until
		if caller, ok := ctx.Deadline(); ok && caller.Before(deadline) {
			deadline = caller
		}
		setupErr = parent.SetDeadline(deadline)
	}
	files := []*os.File{null, null, null, inherited}
	if j.manualMode {
		files[0] = j.input
	} else {
		for i := range j.work.writers {
			files = append(files, j.work.writers[i].file)
		}
	}
	attr := &os.ProcAttr{Dir: "/", Env: []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin", "LANG=C"}, Files: files, Sys: &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}}
	if j.admission(j.root) != nil || !j.root.updatingCurrent() {
		setupErr = ErrUnavailable
	}
	suppressed := setupErr != nil || filtering.ContextErr(ctx) != nil
	if !suppressed {
		child.process, e = start(publisherEntryPath, []string{publisherEntryPath, role}, attr)
		if child.process != nil {
			child.startPID = child.process.Pid
		}
		if e != nil {
			child.unknown = true
			setupErr = e
		}
	}
	if j.calls != nil {
		child.wait4 = j.calls.wait4
		if j.calls.kill != nil {
			child.kill = func() error { return j.calls.kill(child.process) }
		}
		if j.calls.release != nil {
			child.release = func() error { return j.calls.release(child.process) }
		}
	}
	if j.temporary[1].close() != nil {
		setupErr = ErrUnavailable
	}
	if j.temporary[0].close() != nil {
		setupErr = ErrUnavailable
	}
	if suppressed {
		if j.child.closeChannel() && setupErr == nil {
			j.startSuppressed = true
			return ErrUnavailable
		}
		setupErr = ErrUnavailable
	}
	if j.work.closeWriters() != nil {
		setupErr = ErrUnavailable
	}
	j.setupKnown = setupErr == nil && child.process != nil && child.startPID > 0
	if !j.setupKnown {
		j.uncertain = true
		return ErrUnavailable
	}
	return nil
}
func (j *filterUpdaterJob) compileManual(ctx context.Context, s *filterStore) (filtering.Candidate, filtering.Artifact, error) {
	if !j.manualMode || j.edit == nil || !j.terminal || !j.success || j.admission(s) != nil {
		return filtering.Candidate{}, filtering.Artifact{}, ErrNativeQualification
	}
	b := j.hello.Binding
	expected := filterManualRevision{b.Binding.Policy, b.Binding.Incarnation, b.Manual, b.Base, b.Catalog}
	return j.work.compileManual(ctx, s, expected, *j.edit)
}

type filterFLease struct{ job *filterUpdaterJob }

func (l filterFLease) terminal(status publisherProcessStatus) error {
	j := l.job
	if j == nil || j.osChild == nil || !j.setupKnown || j.uncertain || !j.child.channelClosed || j.child.channel != nil {
		return ErrUnavailable
	}
	c := j.osChild
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := status.native.(*publisherKernelReceipt)
	if !ok || r == nil || r != c.receipt || r.child != c || r.pid != c.startPID || c.startPID <= 0 || c.unknown || !c.reaped || !c.released || !status.known || status != c.status || j.profile.admission(j.root) != nil {
		return ErrUnavailable
	}
	if j.work.markRetired() != nil {
		return ErrUnavailable
	}
	j.terminal = true
	j.success = status.success
	j.charged = 0
	return nil
}
func (j *filterUpdaterJob) retire(ctx context.Context) (bool, error) {
	if !j.workspacePrepared {
		return false, ErrUnavailable
	}
	if j.osChild == nil || j.startSuppressed {
		// No child was created and no writer was handed off. Dispose of
		// the workspace through the same owned-file checks.
		if j.unlaunched || j.uncertain || j.profile.admission(j.root) != nil || j.work.closeWriters() != nil || j.work.markRetired() != nil {
			return false, ErrUnavailable
		}
		j.unlaunched = true
		j.charged = 0
		return false, nil
	}
	// Setup uncertainty still permits one safe retained-original-child wait;
	// the lease stays poisoned and cannot refund from its result.
	err := j.child.finishBeforeContext(ctx, true, j.until, publisherTerminalGrace)
	if err != nil && j.terminal {
		// All terminal checks passed, but the worker exceeded its time
		// limit. The caller must discard its output and dispose of staging.
		return true, nil
	}
	return false, err
}
func (j *filterUpdaterJob) runs() []io.Reader {
	if !j.terminal || !j.success {
		return nil
	}
	return j.work.runs(j.manifest.Runs)
}
func (j *filterUpdaterJob) manual() (io.Reader, error) {
	if !j.terminal || !j.success {
		return nil, ErrInput
	}
	return j.work.openManual()
}
func (j *filterUpdaterJob) outputs() (io.Writer, io.Writer, error) {
	if !j.terminal {
		return nil, nil, ErrUnavailable
	}
	return j.work.outputs()
}
func (j *filterUpdaterJob) seal(ctx context.Context, c filtering.Candidate) error {
	if j.admission(j.root) != nil || !j.terminal {
		return ErrUnavailable
	}
	return j.work.seal(ctx, c)
}
func (j *filterUpdaterJob) verifySeal(c filtering.Candidate) error {
	if !j.terminal || j.closed {
		return ErrUnavailable
	}
	return j.work.verifySeal(c)
}
func (j *filterUpdaterJob) artifacts(c filtering.Candidate) (io.Reader, io.Reader, filterManualReader, error) {
	if j.admission(j.root) != nil || !j.terminal || j.closed {
		return nil, nil, nil, ErrUnavailable
	}
	return j.work.artifacts(c)
}
func (j *filterUpdaterJob) close() error {
	if j == nil || j.closed || !(j.terminal || j.unlaunched) || j.uncertain {
		return ErrUnavailable
	}
	j.closed = true
	if j.work.close() != nil {
		j.uncertain = true
		return ErrUnavailable
	}
	return nil
}

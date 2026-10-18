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

// Internal research policy, deliberately unwired. A trusted native producer must
// authenticate installed inputs, qualify both owners, and validate its original
// receipts. This coordinator is neither a process owner nor a native admission
// capability. No caller-selected command, PID, signal, budget, or retry exists.
type bootstrapStage uint8

const (
	bootstrapAuthenticate bootstrapStage = iota + 1
	bootstrapQualifyGo
	bootstrapBuildSupervisor
	bootstrapBuildFixture
	bootstrapQualifyC
	bootstrapReplaySupervisor
	bootstrapBuildProbe
)

func (s bootstrapStage) compile() bool {
	return s == bootstrapBuildSupervisor || s == bootstrapBuildFixture || s == bootstrapReplaySupervisor || s == bootstrapBuildProbe
}
func (s bootstrapStage) provisional() bool {
	return s == bootstrapBuildSupervisor || s == bootstrapBuildFixture
}

// Reviewed minimum: seven Go self-child modes; ten C command qualifications
// (two owner levels each) plus one inert ABI/clock job; provisional/full compiles.
// The trusted native producer reserves its larger complete inventory if needed.
func (s bootstrapStage) minimumProcesses() int {
	switch s {
	case bootstrapAuthenticate:
		return 0
	case bootstrapQualifyGo:
		return 7
	case bootstrapQualifyC:
		return 21
	}
	if s.provisional() {
		return 1
	}
	return 2
}

// A primary job may contain one supervisor plus its direct command child.
// Count logical jobs independently from the controlled processes they create.
func (s bootstrapStage) minimumJobs() int {
	switch s {
	case bootstrapAuthenticate:
		return 0
	case bootstrapQualifyGo:
		return 7
	case bootstrapQualifyC:
		return 11
	}
	return 1
}
func bootstrapStages() [7]bootstrapStage {
	return [7]bootstrapStage{bootstrapAuthenticate, bootstrapQualifyGo, bootstrapBuildSupervisor, bootstrapBuildFixture, bootstrapQualifyC, bootstrapReplaySupervisor, bootstrapBuildProbe}
}

// Complete per-stage upper allowances supplied by the trusted native producer,
// not counts learned from child output or an operator-selected process budget.
// Native Check/Validate still authenticate the real complete inventory. These
// value-only reservations cannot prove containment or make a minimum native.
type bootstrapStageReservation struct {
	Primary, Processes int
	Bytes              int64
}

// The reviewed aggregate export ceiling is strictly less than 128 MiB.
const bootstrapExportLimit int64 = (128 << 20) - 1

func (s bootstrapStage) minimumBytes() int64 {
	// Include failed history/stream/capsule overflow sentinels. This is only a
	// one-owner evidence floor; complete multi-job native stages need more.
	n := int64(cOwnerHistoryMax + 1 + 4*((64<<10)+1) + 2*(bootstrapCapsuleMax+1))
	if s.compile() {
		n += bootstrapDependencyMax
	}
	return n
}

func checkBootstrapReservations(plan [7]bootstrapStageReservation, retained int64) error {
	if retained < 0 || retained > bootstrapExportLimit {
		return errors.New("bootstrap source/export reservation")
	}
	jobs, processes, remaining := 32, 64, bootstrapExportLimit-retained
	for i, stage := range bootstrapStages() {
		r := plan[i]
		// Subtract only after bounds checks: even an invalid maximum-size claim
		// must not overflow arithmetic or borrow a later stage's allowance.
		if r.Primary < stage.minimumJobs() || r.Processes < stage.minimumProcesses() || r.Processes < r.Primary ||
			r.Primary > jobs || r.Processes > processes || r.Bytes < stage.minimumBytes() || r.Bytes > remaining {
			return errors.New("bootstrap complete inventory reservation")
		}
		jobs -= r.Primary
		processes -= r.Processes
		remaining -= r.Bytes
	}
	return nil
}

// Independent authenticated identities; no identity is learned from a child
// banner or compiled artifact. Native construction of these inputs is pending.
type bootstrapAdmissionBinding struct {
	VM, Controller                                       [32]byte
	Inputs, SupervisorSource, FixtureSource, ProbeSource [32]byte
	SupervisorVector, FixtureVector, ProbeVector         [32]byte
	CompilerInputs                                       [32]byte
	ImageProfiles                                        [32]byte
	ABI                                                  commandOwnerABI
}

func (b bootstrapAdmissionBinding) valid() bool {
	return b.VM != ([32]byte{}) && b.Controller != ([32]byte{}) && b.Inputs != ([32]byte{}) && b.SupervisorSource != ([32]byte{}) && b.FixtureSource != ([32]byte{}) && b.ProbeSource != ([32]byte{}) &&
		b.SupervisorVector != ([32]byte{}) && b.FixtureVector != ([32]byte{}) && b.ProbeVector != ([32]byte{}) && b.CompilerInputs != ([32]byte{}) && b.ImageProfiles != ([32]byte{}) && b.ABI.valid()
}

// The native adapter must reserve these maxima inside its own stage before any
// child starts, enforce each owner's finer caps, and report complete inventories.
// Evidence is bounded retained diagnostic data, never self-authenticating proof.
type bootstrapStageResult struct {
	InnerPID           int
	Truncated          bool
	InventoryComplete  bool
	Binding            bootstrapAdmissionBinding
	Source, Vector     [32]byte
	Bootstrap          bootstrapReceipt
	Outer              completionReceipt
	Command            []byte
	Evidence, Stderr   []byte
	Dependencies       []byte // Original -MD output; never authority to add an input.
	Primary, Processes int
	Bytes              int64
	Error              string
}

func (r bootstrapStageResult) snapshot() bootstrapStageResult {
	cut := func(b []byte, cap int) []byte {
		if len(b) > cap {
			r.Truncated = true
		}
		return bytes.Clone(b[:min(len(b), cap+1)])
	}
	if len(r.Bootstrap.History) > 4096 || len(r.Outer.Outer.History) > 4096 {
		r.Truncated = true
	}
	r.Bootstrap.History = r.Bootstrap.History[:min(len(r.Bootstrap.History), 4097)]
	r.Outer.Outer.History = r.Outer.Outer.History[:min(len(r.Outer.Outer.History), 4097)]
	textCap := func(s string, cap int) string {
		if len(s) > cap {
			r.Truncated = true
		}
		return s[:min(len(s), cap+1)]
	}
	r.Error = textCap(r.Error, 4096)
	r.Bootstrap.Error = textCap(r.Bootstrap.Error, 4096)
	r.Outer.Error = textCap(r.Outer.Error, 4096)
	r.Outer.Outer.Error = textCap(r.Outer.Outer.Error, 4096)
	r.Bootstrap.Execution.Point = textCap(r.Bootstrap.Execution.Point, 128)
	r.Outer.Outer.Execution.Point = textCap(r.Outer.Outer.Execution.Point, 128)
	r.Bootstrap.History = append([]bootstrapStep(nil), r.Bootstrap.History...)
	r.Outer.Outer.History = append([]bootstrapStep(nil), r.Outer.Outer.History...)
	for _, history := range [][]bootstrapStep{r.Bootstrap.History, r.Outer.Outer.History} {
		for i := range history {
			history[i].Stage = textCap(history[i].Stage, 128)
			history[i].Error = textCap(history[i].Error, 4096)
		}
	}
	r.Outer.Output = cut(r.Outer.Output, 64<<10)
	r.Outer.Stderr = cut(r.Outer.Stderr, 64<<10)
	r.Command, r.Evidence, r.Stderr = cut(r.Command, 4096), cut(r.Evidence, cOwnerHistoryMax), cut(r.Stderr, 64<<10)
	r.Dependencies = cut(r.Dependencies, bootstrapDependencyMax)
	return r
}

// Lower bound over the complete bounded snapshot, including copied diagnostics.
// Native producers must additionally account for numeric fields, framing, failed
// originals and any other exported bytes. This is not a new serialization format
// and cannot replace their independently proven complete export inventory.
func (r bootstrapStageResult) retainedPayloadBytes() int64 {
	var total int64
	for _, data := range [][]byte{r.Evidence, r.Command, r.Stderr, r.Outer.Output, r.Outer.Stderr, r.Dependencies} {
		total += int64(len(data))
	}
	for _, text := range []string{r.Error, r.Bootstrap.Error, r.Outer.Error, r.Outer.Outer.Error, r.Bootstrap.Execution.Point, r.Outer.Outer.Execution.Point} {
		total += int64(len(text))
	}
	for _, history := range [][]bootstrapStep{r.Bootstrap.History, r.Outer.Outer.History} {
		for _, step := range history {
			total += int64(len(step.Stage)) + int64(len(step.Error))
		}
	}
	return total
}

type bootstrapStageRequest struct {
	Stage                            bootstrapStage
	Binding                          bootstrapAdmissionBinding
	Supervisor, Fixture              [32]byte
	PreparationLeft, CompileLeft     time.Duration
	GuestDeadline, HostGuardDeadline time.Time
	PrimaryLeft, ProcessesLeft       int
	BytesLeft                        int64
	Reserved                         bootstrapStageReservation
}

type bootstrapAdmissionOps struct {
	Entry  time.Time // Immutable guest-entry epoch, captured before authentication.
	Now    func() time.Time
	Permit *bootstrapRunPermit // Required once-consumed object; no raw host timestamp.
	// Fixed array copied before callbacks. The complete declared stage plan must
	// fit before any Run, including source originals/maps already retained.
	Inventory [7]bootstrapStageReservation
	// Already authenticated before compilation; copied and bound before Run.
	// Check/Validate must still prove current held inputs and dependency-file
	// ownership, complete reads and output closure. These rows cannot prove that.
	CompilerInputs []bootstrapCompilerInput
	// Original project bytes with independent expected identities. Generated
	// sources/maps are rebuilt and bound before Run, never learned from outputs.
	ProjectSources []bootstrapSourceFile
	// Independently admitted supervisor, fixture and probe profiles, in that order.
	// Loader/library routes and bytes remain Check's current native authority duty.
	ImageProfiles [3]bootstrapELFProfile
	// Check independently revalidates installed authentication, authorization,
	// held routes, profiles and VM ownership before/after every stage/read.
	Check func(context.Context, bootstrapStageRequest) error
	Run   func(context.Context, bootstrapStageRequest) (bootstrapStageResult, error)
	// Validate checks the trusted producer's complete original qualification,
	// queue/ABI/lineage/containment and budget evidence, including expected failed
	// fixtures. A success banner or nil Run error cannot replace this check.
	Validate func(context.Context, bootstrapStageRequest, bootstrapStageResult) error
	// Hold returns a caller-owned read-only descriptor after owned compilation,
	// output closure and independent validation. It must use the fixed authenticated
	// namespace, never a path supplied by a child banner.
	Hold func(context.Context, bootstrapStageRequest) (*os.File, error)
}

type bootstrapAdmissionItem struct {
	Stage               bootstrapStage
	Attempted, Accepted bool
	Started, Finished   time.Time
	Result              bootstrapStageResult
	Artifact            [32]byte
	Dependencies        [32]byte
	Error               string
}
type bootstrapAdmissionReceipt struct {
	Permit                       bootstrapPermitReceipt
	Sources                      bootstrapSourceSet
	Reserved                     [7]bootstrapStageReservation
	InventoryComplete            bool
	Items                        [7]bootstrapAdmissionItem
	PolicyAccepted               bool // Not native qualification or constructor authority.
	Supervisor, Probe            [32]byte
	PreparationUsed, CompileUsed time.Duration
	Primary, Processes, Compiles int
	Bytes                        int64
	RequiresVMTeardown           bool
	Error                        string
}

func (r bootstrapAdmissionReceipt) snapshot() bootstrapAdmissionReceipt {
	r.Sources = r.Sources.snapshot()
	for i := range r.Items {
		r.Items[i].Result = r.Items[i].Result.snapshot()
	}
	return r
}

// The trusted producer owns held artifact descriptors. Outputs start absent in
// one private namespace; after owned compilation the coordinator captures inode
// identity from the held descriptor and checks the independently fixed route.
// Quarantine relocation preserves identical supervisor/replay compiler vectors.
type bootstrapArtifact struct {
	file    *os.File
	path    string
	initial os.FileInfo
}

// The original guard brackets each bounded metadata/read operation. It remains
// cooperative: independent native owner/VM bounds must handle blocked syscalls.
func bootstrapInputOperation(guard func() error, operation func() error) error {
	if guard == nil {
		return errors.New("missing bootstrap input guard")
	}
	if err := guard(); err != nil {
		return err
	}
	original := operation()
	return errors.Join(original, guard())
}

func (a bootstrapArtifact) verify(uid uint32, guard func() error) error {
	if a.file == nil || a.initial == nil || !filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path {
		return errors.New("missing/noncanonical held bootstrap artifact")
	}
	if err := bootstrapInputOperation(guard, func() error {
		canonical, err := filepath.EvalSymlinks(a.path)
		if err != nil || canonical != a.path {
			return errors.Join(errors.New("bootstrap artifact symlink"), err)
		}
		return nil
	}); err != nil {
		return err
	}
	var held, route os.FileInfo
	if err := bootstrapInputOperation(guard, func() (err error) { held, err = a.file.Stat(); return }); err != nil {
		return err
	}
	if err := bootstrapInputOperation(guard, func() (err error) { route, err = os.Lstat(a.path); return }); err != nil {
		return err
	}
	return bootstrapInputOperation(guard, func() error {
		st, ok := held.Sys().(*syscall.Stat_t)
		access, ae := bootstrapAccess(a.file)
		flags, fe := bootstrapDescriptorFlags(a.file)
		if !ok || st == nil || held.Mode() != 0700 || !held.Mode().IsRegular() || st.Uid != uid || st.Nlink != 1 ||
			!filemeta.Same(a.initial, held) || !filemeta.Same(a.initial, route) || ae != nil || access != syscall.O_RDONLY || fe != nil || flags != syscall.FD_CLOEXEC || held.Size() <= 0 || held.Size() > 64<<20 {
			return errors.Join(errors.New("bootstrap artifact identity/owner/group/mode/access/size/time drift"), ae, fe)
		}
		return nil
	})
}

// ReadAt preserves borrowed descriptor offsets, checks exact counts and keeps
// both the original I/O error and a simultaneous original deadline failure.
func bootstrapInputRead(input io.ReaderAt, p []byte, off int64, guard func() error) error {
	return bootstrapInputOperation(guard, func() error {
		n, err := input.ReadAt(p, off)
		if n != len(p) || err != nil {
			return errors.Join(errors.New("incomplete held bootstrap input read"), err)
		}
		return nil
	})
}

func (a bootstrapArtifact) digest(uid uint32, guard func() error) ([32]byte, error) {
	var result [32]byte
	if err := a.verify(uid, guard); err != nil {
		return result, err
	}
	hash := sha256.New()
	buf := make([]byte, 128<<10)
	for off := int64(0); off < a.initial.Size(); {
		want := int(min(int64(len(buf)), a.initial.Size()-off))
		if err := bootstrapInputRead(a.file, buf[:want], off, guard); err != nil {
			return result, err
		}
		_, _ = hash.Write(buf[:want])
		off += int64(want)
	}
	if err := a.verify(uid, guard); err != nil {
		return result, err
	}
	copy(result[:], hash.Sum(nil))
	return result, nil
}

// Equality uses actual held bytes, not hashes. All inputs retain original facts
// through the complete pair; no alias opening, retry or offset movement occurs.
// Native authority must first prove compiler descendants absent/output closure.
func bootstrapArtifactsEqual(a, b bootstrapArtifact, uid uint32, guard func() error) error {
	for _, f := range []bootstrapArtifact{a, b} {
		if err := f.verify(uid, guard); err != nil {
			return err
		}
	}
	if a.initial.Size() != b.initial.Size() {
		return errors.New("bootstrap replay size mismatch")
	}
	buf, other := make([]byte, 32<<10), make([]byte, 32<<10)
	for off := int64(0); off < a.initial.Size(); {
		n := int(min(a.initial.Size()-off, int64(len(buf))))
		if err := bootstrapInputRead(a.file, buf[:n], off, guard); err != nil {
			return err
		}
		if err := bootstrapInputRead(b.file, other[:n], off, guard); err != nil {
			return err
		}
		if !bytes.Equal(buf[:n], other[:n]) {
			return errors.New("bootstrap replay byte mismatch")
		}
		off += int64(n)
	}
	for _, f := range []bootstrapArtifact{a, b} {
		if err := f.verify(uid, guard); err != nil {
			return err
		}
	}
	return nil
}

type bootstrapAdmission struct {
	mu   sync.Mutex
	used bool
}

// All callbacks are trusted bounded/cooperative native producer operations. No
// unowned timeout goroutine is spawned. Late callbacks fail the stage after their
// original result is retained; actual owners enforce execution/cleanup deadlines.
func (c *bootstrapAdmission) run(ctx context.Context, b bootstrapAdmissionBinding, paths [4]string, ops bootstrapAdmissionOps) (out bootstrapAdmissionReceipt, err error) {
	out.Reserved = ops.Inventory
	for i, s := range bootstrapStages() {
		out.Items[i].Stage = s
	}
	fail := func(e error) (bootstrapAdmissionReceipt, error) {
		out.PolicyAccepted = false
		out.RequiresVMTeardown = true
		out.Error = e.Error()
		return out.snapshot(), e
	}
	if !c.mu.TryLock() {
		out.Error = "bootstrap admission busy"
		return out, errors.New(out.Error)
	}
	defer c.mu.Unlock()
	if c.used {
		out.Error = "bootstrap admission already consumed"
		return out, errors.New(out.Error)
	}
	c.used = true // Failed attempts cannot reset clocks, allowances, or history.
	var permitErr error
	out.Permit, permitErr = ops.Permit.consume(b, out.Reserved, ops.Entry)
	if permitErr != nil {
		return fail(permitErr)
	}
	if ctx == nil || !b.valid() || ops.Now == nil || ops.Check == nil || ops.Run == nil || ops.Validate == nil || ops.Hold == nil {
		return fail(errors.New("missing trusted admission inputs/operations"))
	}
	closure, e := newBootstrapDependencyClosure(ops.CompilerInputs)
	if e != nil || closure.identity != b.CompilerInputs {
		return fail(errors.Join(errors.New("bootstrap compiler input closure binding"), e))
	}
	sources, e := newBootstrapSources(ops.ProjectSources)
	// Retain original source/composition evidence even when closure admission
	// fails, charging its payload floor against the existing export ceiling.
	out.Sources = sources
	out.Bytes = sources.payloadBytes()
	if e != nil {
		return fail(e)
	}
	e = sources.bind(closure)
	out.Sources = sources
	if e != nil {
		return fail(e)
	}
	if sources.Units[0].Source != b.SupervisorSource || sources.Units[1].Source != b.FixtureSource || sources.Units[2].Source != b.ProbeSource {
		return fail(errors.New("bootstrap complete source composition binding"))
	}
	if e := checkBootstrapReservations(out.Reserved, out.Bytes); e != nil {
		return fail(e)
	}
	var profiles [3]bootstrapELFProfile
	for i := range profiles {
		profiles[i] = ops.ImageProfiles[i].snapshot()
	}
	profileIdentity, e := bootstrapELFProfilesIdentity(profiles)
	if e != nil || profileIdentity != b.ImageProfiles {
		return fail(errors.Join(errors.New("bootstrap image profile binding"), e))
	}
	if e := closure.checkRuntimeProfiles(profiles); e != nil {
		return fail(e)
	}
	for _, s := range []bootstrapStage{bootstrapBuildSupervisor, bootstrapBuildFixture, bootstrapBuildProbe} {
		r, _ := bootstrapRecipe(s)
		vector := b.SupervisorVector
		if s == bootstrapBuildFixture {
			vector = b.FixtureVector
		} else if s == bootstrapBuildProbe {
			vector = b.ProbeVector
		}
		if _, admitted := closure.files[r.source]; !admitted || vector != bootstrapVectorIdentity(r.argv()) {
			return fail(errors.New("bootstrap fixed compiler source/vector admission"))
		}
	}
	start, pickup := ops.Entry, ops.Now()
	hostGuardDeadline := out.Permit.HostGuardDeadline
	if start.IsZero() || pickup.IsZero() || pickup.Before(start) || pickup.Sub(start) >= 120*time.Second || hostGuardDeadline.IsZero() || hostGuardDeadline.Sub(start) < 1080*time.Second || hostGuardDeadline.Sub(start) > 1800*time.Second {
		return fail(errors.New("bootstrap entry/projected host allowance"))
	}
	guestDeadline, last := start.Add(1080*time.Second), pickup
	observed := pickup
	out.PreparationUsed = pickup.Sub(start)
	uid := uint32(os.Geteuid())
	var artifacts [4]bootstrapArtifact
	var digests [4][32]byte
	var built [4]bool
	rootPath := filepath.Dir(paths[0])
	canonical, rootErr := filepath.EvalSymlinks(rootPath)
	if rootErr != nil || canonical != rootPath || !filepath.IsAbs(rootPath) || filepath.Clean(rootPath) != rootPath {
		return fail(errors.New("noncanonical bootstrap namespace"))
	}
	root, rootErr := os.Open(rootPath)
	if rootErr != nil {
		return fail(rootErr)
	}
	defer func() {
		if e := root.Close(); e != nil {
			err = errors.Join(err, e)
			out.PolicyAccepted = false
			out.RequiresVMTeardown = true
			out.Error = err.Error()
		}
	}()
	rootInfo, rootErr := root.Stat()
	if rootErr != nil {
		return fail(rootErr)
	}
	for i, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Dir(p) != rootPath {
			return fail(errors.New("invalid fixed bootstrap output route"))
		}
		for j := 0; j < i; j++ {
			if p == paths[j] {
				return fail(errors.New("aliased bootstrap output paths"))
			}
		}
		artifacts[i].path = p
	}
	request := func(s bootstrapStage) bootstrapStageRequest {
		return bootstrapStageRequest{Stage: s, Binding: b, Supervisor: digests[0], Fixture: digests[1], PreparationLeft: 120*time.Second - out.PreparationUsed,
			CompileLeft: 188*time.Second - out.CompileUsed, GuestDeadline: guestDeadline, HostGuardDeadline: hostGuardDeadline,
			PrimaryLeft: 32 - out.Primary, ProcessesLeft: 64 - out.Processes, BytesLeft: bootstrapExportLimit - out.Bytes,
			Reserved: out.Reserved[int(s)-1]}
	}
	clock := func() error {
		t := ops.Now()
		observed = t
		if t.IsZero() || t.Before(last) || !t.Before(guestDeadline) || !t.Before(hostGuardDeadline) {
			return errors.New("bootstrap admission monotonic deadline")
		}
		last = t
		return ctx.Err()
	}
	preparationClock := func() error {
		if err := clock(); err != nil {
			return err
		}
		out.PreparationUsed = last.Sub(start) - out.CompileUsed
		if out.PreparationUsed >= 120*time.Second {
			return errors.New("bootstrap artifact preparation deadline")
		}
		return nil
	}
	// Independent producer checks must not recursively hash the route inventory.
	readAuthority := func(q bootstrapStageRequest) error {
		if err := preparationClock(); err != nil {
			return err
		}
		original := ops.Check(ctx, q)
		return errors.Join(original, preparationClock())
	}
	routes := func(q bootstrapStageRequest) error {
		held, e := root.Stat()
		if e != nil {
			return e
		}
		route, e := os.Lstat(rootPath)
		if e != nil {
			return e
		}
		meta, ok := held.Sys().(*syscall.Stat_t)
		access, ae := bootstrapAccess(root)
		flags, fe := bootstrapDescriptorFlags(root)
		if !ok || meta.Uid != uid || held.Mode() != os.ModeDir|0700 || !os.SameFile(held, rootInfo) || !os.SameFile(held, route) || ae != nil || access != syscall.O_RDONLY || fe != nil || flags != syscall.FD_CLOEXEC {
			return errors.New("bootstrap namespace drift")
		}
		for i, a := range artifacts {
			if !built[i] {
				_, e := os.Lstat(a.path)
				if !errors.Is(e, os.ErrNotExist) {
					return errors.Join(errors.New("bootstrap output must start absent"), e)
				}
				continue
			}
			if e := a.verify(uid, preparationClock); e != nil {
				return e
			}
			for j := 0; j < i; j++ {
				if built[j] && os.SameFile(a.initial, artifacts[j].initial) {
					return errors.New("aliased bootstrap artifacts")
				}
			}
			h, e := a.digest(uid, func() error { return readAuthority(q) })
			if e != nil || h != digests[i] {
				return errors.Join(errors.New("quarantined bootstrap artifact drift"), e)
			}
		}
		for i, a := range artifacts {
			if built[i] {
				if err := a.verify(uid, preparationClock); err != nil {
					return err
				}
			}
		}

		return nil
	}
	check := func(q bootstrapStageRequest) error {
		if err := readAuthority(q); err != nil {
			return err
		}
		if err := routes(q); err != nil {
			return err
		}
		return preparationClock()
	}

	if e := routes(request(bootstrapStages()[0])); e != nil {
		return fail(e)
	}
	artifactIndex := 0
	for i := range out.Items {
		item := &out.Items[i]
		q := request(item.Stage)
		finish := func(e error) (bootstrapAdmissionReceipt, error) {
			item.Error = e.Error()
			return fail(e)
		}
		if e := check(q); e != nil {
			return finish(e)
		}
		// Preserve all eight arms (720s) and final export/teardown (52s).
		// Preparation and compile allocations are accumulated separately; gaps and
		// revalidation time count as preparation rather than creating new windows.
		elapsed := last.Sub(start)
		if elapsed < out.CompileUsed {
			return finish(errors.New("bootstrap phase accounting"))
		}
		out.PreparationUsed = elapsed - out.CompileUsed
		q = request(item.Stage)
		reserve := time.Duration(4-out.Compiles)*47*time.Second + 772*time.Second
		if !item.Stage.compile() && item.Stage != bootstrapAuthenticate {
			reserve += 47 * time.Second
		}
		if out.PreparationUsed >= 120*time.Second || guestDeadline.Sub(last) < reserve ||
			item.Stage.compile() && q.CompileLeft < 47*time.Second || !item.Stage.compile() && item.Stage != bootstrapAuthenticate && q.PreparationLeft < 47*time.Second ||
			q.PrimaryLeft < q.Reserved.Primary || q.ProcessesLeft < q.Reserved.Processes || q.BytesLeft < q.Reserved.Bytes {
			return finish(errors.New("bootstrap complete stage/cleanup/constructor reservation"))
		}
		item.Attempted, item.Started = true, last
		if item.Stage.compile() {
			out.Compiles++
		}
		r, runErr := ops.Run(ctx, q)
		// Capture callback-owned backing storage before validation or another job.
		item.Result = r.snapshot()
		r = item.Result.snapshot()
		clockErr := clock()
		item.Finished = observed
		duration := item.Finished.Sub(item.Started)
		if item.Stage.compile() && duration >= 0 {
			out.CompileUsed += duration
		}
		out.PreparationUsed = last.Sub(start) - out.CompileUsed
		retained := r.retainedPayloadBytes()
		inventoryOK := r.InventoryComplete && r.Primary >= 0 && r.Processes >= r.Primary && r.Primary <= q.PrimaryLeft && r.Processes <= q.ProcessesLeft && r.Bytes >= retained && r.Bytes <= q.BytesLeft
		if inventoryOK {
			out.Primary += r.Primary
			out.Processes += r.Processes
			out.Bytes += r.Bytes
			out.InventoryComplete = true
		} else {
			out.InventoryComplete = false
		}
		var reservationErr error
		if r.Primary > q.Reserved.Primary || r.Processes > q.Reserved.Processes || r.Bytes > q.Reserved.Bytes {
			reservationErr = errors.New("bootstrap stage exceeded reserved inventory")
		}
		if runErr != nil || clockErr != nil || r.Error != "" || reservationErr != nil {
			return finish(errors.Join(runErr, clockErr, admissionResultError(r.Error), reservationErr))
		}
		if !item.Stage.compile() && len(r.Dependencies) != 0 {
			return finish(errors.New("noncompiler stage supplied dependencies"))
		}
		if r.Truncated || !inventoryOK || r.Primary < item.Stage.minimumJobs() || r.Processes < item.Stage.minimumProcesses() || r.Binding != b || len(r.Evidence) == 0 || len(r.Evidence) > cOwnerHistoryMax || len(r.Command) > 4096 || len(r.Stderr) > 64<<10 ||
			len(r.Outer.Output) > 64<<10 || len(r.Outer.Stderr) > 64<<10 || len(r.Bootstrap.History) > 4096 || len(r.Outer.Outer.History) > 4096 ||
			out.PreparationUsed >= 120*time.Second || out.CompileUsed > 188*time.Second || item.Stage.compile() && duration > 47*time.Second {
			return finish(errors.New("bootstrap stage identity/inventory/duration"))
		}
		if e := ops.Validate(ctx, q, item.Result.snapshot()); e != nil {
			return finish(e)
		}
		if e := clock(); e != nil {
			return finish(e)
		}
		if item.Stage.compile() {
			if e := closure.check(r.Dependencies, item.Stage); e != nil {
				return finish(e)
			}
			if item.Stage == bootstrapReplaySupervisor && !bytes.Equal(r.Dependencies, out.Items[2].Result.Dependencies) {
				return finish(errors.New("bootstrap replay dependency bytes differ"))
			}
			item.Dependencies = sha256.Sum256(r.Dependencies)
			if e := clock(); e != nil {
				return finish(e)
			}
			source, vector := b.SupervisorSource, b.SupervisorVector
			if item.Stage == bootstrapBuildFixture {
				source, vector = b.FixtureSource, b.FixtureVector
			}
			if item.Stage == bootstrapBuildProbe {
				source, vector = b.ProbeSource, b.ProbeVector
			}
			if r.Source != source || r.Vector != vector || r.Primary < 1 || r.Processes < 1 || len(r.Stderr) != 0 {
				return finish(errors.New("bootstrap fixed compiler binding/stderr"))
			}
			if item.Stage.provisional() {
				if r.InnerPID != 0 || len(r.Command) != 0 || r.Outer.Kind != 0 || r.Outer.Outer.PID != 0 || len(r.Outer.Output) != 0 || len(r.Outer.Stderr) != 0 || r.Outer.Error != "" {
					return finish(errors.New("provisional compiler invented full status"))
				}
				if e := bootstrapQualificationStatus("zero", r.Bootstrap); e != nil {
					return finish(e)
				}
			} else {
				o := r.Outer.Outer
				if r.InnerPID <= 1 || r.InnerPID == os.Getpid() || r.InnerPID == o.PID || o.PID <= 1 || o.PID == os.Getpid() || o.Group != o.PID || o.Session != o.PID || o.Group == syscall.Getpgrp() || !o.Stopped || o.StopRaw != uint32(syscall.SIGSTOP)<<8|0x7f || !o.KillAttempted || !o.KillSent || o.TerminalRaw != uint32(syscall.SIGKILL) || o.Registered || o.Resumed || o.Observed || r.Outer.Error != "" || r.Outer.Kind != completionCompile || !o.Reaped || !o.Absent || o.OwnershipLost ||
					!bytes.Equal(r.Outer.Output, r.Command) || len(r.Outer.Stderr) != 0 || r.Outer.Outer.Error != "" {
					return finish(errors.New("full compiler outer completion"))
				}
				owner, e := parseCommandOwner(r.Command, r.InnerPID, b.ABI)
				if e != nil {
					return finish(e)
				}
				if e := checkCommandOwner(owner, r.InnerPID, uid, b.ABI); e != nil {
					return finish(e)
				}
			}
			held, he := ops.Hold(ctx, q)
			if he != nil {
				return finish(he)
			}
			if held == nil {
				return finish(errors.New("missing held compiler artifact"))
			}
			info, he := held.Stat()
			if he != nil {
				return finish(he)
			}
			artifacts[artifactIndex].file, artifacts[artifactIndex].initial = held, info
			if e := clock(); e != nil {
				return finish(e)
			}
			if e := artifacts[artifactIndex].verify(uid, preparationClock); e != nil {
				return finish(e)
			}
			profileIndex := 0
			if item.Stage == bootstrapBuildFixture {
				profileIndex = 1
			} else if item.Stage == bootstrapBuildProbe {
				profileIndex = 2
			}
			readGuard := func() error {
				if err := readAuthority(q); err != nil {
					return err
				}
				return artifacts[artifactIndex].verify(uid, preparationClock)
			}
			if e := readGuard(); e != nil {
				return finish(e)
			}
			h, e := artifacts[artifactIndex].digest(uid, readGuard)
			if e != nil {
				return finish(e)
			}
			if e := checkBootstrapELF(held, info.Size(), profiles[profileIndex], readGuard); e != nil {
				return finish(e)
			}
			after, e := artifacts[artifactIndex].digest(uid, readGuard)
			if e != nil || after != h {
				return finish(errors.Join(errors.New("bootstrap image changed across metadata admission"), e))
			}
			if e := readGuard(); e != nil {
				return finish(e)
			}
			built[artifactIndex], digests[artifactIndex], item.Artifact = true, h, h
			artifactIndex++
		}
		if e := check(request(item.Stage)); e != nil {
			return finish(e)
		}
		if item.Stage == bootstrapReplaySupervisor {
			if e := bootstrapArtifactsEqual(artifacts[0], artifacts[2], uid, func() error { return readAuthority(request(item.Stage)) }); e != nil {
				return finish(e)
			}
			if e := check(request(item.Stage)); e != nil {
				return finish(e)
			}
			out.Supervisor = digests[0]
		}
		// Validation, artifact reads and between-job checks consume preparation.
		out.PreparationUsed = last.Sub(start) - out.CompileUsed
		if out.PreparationUsed >= 120*time.Second || guestDeadline.Sub(last) < 772*time.Second || out.CompileUsed > 188*time.Second {
			return finish(errors.New("bootstrap final phase/constructor reserve"))
		}
		item.Accepted = true
	}
	if out.Compiles != 4 || out.Supervisor == ([32]byte{}) || digests[3] == ([32]byte{}) {
		return fail(errors.New("incomplete bootstrap stage sequence"))
	}
	out.PolicyAccepted, out.Probe = true, digests[3]
	return out.snapshot(), nil
}

func admissionResultError(s string) error {
	if s == "" {
		return nil
	}
	return errors.New(s)
}

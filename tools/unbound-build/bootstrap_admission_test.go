// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Real disposable held files, synthetic owner/status/authentication observations.
// These tests launch no child and establish no installed OpenBSD qualification.
type admissionModel struct {
	c              bootstrapAdmission
	b              bootstrapAdmissionBinding
	a              [4]bootstrapArtifact
	ops            bootstrapAdmissionOps
	now, hostGuard time.Time
	called         []bootstrapStage
	requests       []bootstrapStageRequest
	artifact       int
	change         func(bootstrapStageRequest, *bootstrapStageResult) error
	sourceBytes    int64
	permitPrepared bool
}

func newAdmissionModel(t *testing.T) *admissionModel {
	t.Helper()
	m := &admissionModel{now: time.Unix(1000, 0)}
	m.hostGuard = m.now.Add(1680 * time.Second) // Model 1800 remaining minus 100 transfer/entry and 20 teardown.
	for i, stage := range bootstrapStages() {
		m.ops.Inventory[i] = bootstrapStageReservation{Primary: stage.minimumJobs(), Processes: stage.minimumProcesses(), Bytes: stage.minimumBytes()}
	}
	m.b = bootstrapAdmissionBinding{VM: sha256.Sum256([]byte("synthetic VM/permit instance")), Controller: sha256.Sum256([]byte("synthetic controller image")), Inputs: sha256.Sum256([]byte("synthetic inputs")), ABI: commandTestABI}
	m.ops.ProjectSources = bootstrapSourcesModelFiles()
	sources, e := newBootstrapSources(m.ops.ProjectSources)
	if e != nil {
		t.Fatal(e)
	}
	m.sourceBytes = sources.payloadBytes()
	for _, stage := range []bootstrapStage{bootstrapBuildSupervisor, bootstrapBuildFixture, bootstrapBuildProbe} {
		r, _ := bootstrapRecipe(stage)
		i := len(m.ops.CompilerInputs)
		u := sources.Units[i]
		m.ops.CompilerInputs = append(m.ops.CompilerInputs, bootstrapCompilerInput{Path: r.source, Bytes: uint64(len(u.Data)), SHA256: u.File})
		digest := bootstrapVectorIdentity(r.argv())
		switch stage {
		case bootstrapBuildSupervisor:
			m.b.SupervisorVector = digest
		case bootstrapBuildFixture:
			m.b.FixtureVector = digest
		case bootstrapBuildProbe:
			m.b.ProbeVector = digest
		}
	}
	for _, f := range sources.Files {
		m.ops.CompilerInputs = append(m.ops.CompilerInputs, f.Input)
	}
	closure, e := newBootstrapDependencyClosure(m.ops.CompilerInputs)
	if e != nil {
		t.Fatal(e)
	}
	m.b.CompilerInputs = closure.identity
	if e := sources.bind(closure); e != nil {
		t.Fatal(e)
	}
	m.b.SupervisorSource, m.b.FixtureSource, m.b.ProbeSource = sources.Units[0].Source, sources.Units[1].Source, sources.Units[2].Source
	for i := range m.ops.ImageProfiles {
		m.ops.ImageProfiles[i] = bootstrapELFTestProfile(false)
	}
	m.b.ImageProfiles, e = bootstrapELFProfilesIdentity(m.ops.ImageProfiles)
	if e != nil {
		t.Fatal(e)
	}
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for i := range m.a {
		m.a[i].path = filepath.Join(root, fmt.Sprintf("artifact-%d", i))
		t.Cleanup(func() {
			if m.a[i].file != nil {
				if e := m.a[i].file.Close(); e != nil && !errors.Is(e, os.ErrClosed) {
					t.Error(e)
				}
			}
		})
	}
	m.ops.Hold = func(ctx context.Context, q bootstrapStageRequest) (*os.File, error) {
		index := 0
		switch q.Stage {
		case bootstrapBuildFixture:
			index = 1
		case bootstrapReplaySupervisor:
			index = 2
		case bootstrapBuildProbe:
			index = 3
		}
		f, e := os.Open(m.a[index].path)
		if e != nil {
			return nil, e
		}
		m.a[index].file = f
		m.a[index].initial, e = f.Stat()
		return f, e
	}
	m.ops.Entry = m.now
	m.ops.Now = func() time.Time { return m.now }
	m.ops.Check = func(ctx context.Context, q bootstrapStageRequest) error {
		if q.Binding != m.b || q.HostGuardDeadline != m.hostGuard || q.GuestDeadline != time.Unix(1000, 0).Add(1080*time.Second) {
			return errors.New("synthetic independent binding rejection")
		}
		return ctx.Err()
	}
	m.ops.Validate = func(ctx context.Context, q bootstrapStageRequest, r bootstrapStageResult) error {
		if q.Binding != m.b || r.Binding != m.b || len(r.Evidence) == 0 {
			return errors.New("synthetic missing qualification originals")
		}
		if q.Stage >= bootstrapQualifyC && (q.Supervisor == ([32]byte{}) || q.Fixture == ([32]byte{})) {
			return errors.New("synthetic qualification without artifacts")
		}
		return ctx.Err()
	}
	m.ops.Run = func(ctx context.Context, q bootstrapStageRequest) (bootstrapStageResult, error) {
		m.called = append(m.called, q.Stage)
		m.requests = append(m.requests, q)
		m.now = m.now.Add(time.Second)
		r := bootstrapStageResult{InventoryComplete: true, Binding: m.b, Evidence: []byte(fmt.Sprintf("synthetic original stage %d", q.Stage)), Bytes: 1024}
		if q.Stage == bootstrapQualifyGo {
			r.Primary, r.Processes = 7, 7
		}
		if q.Stage == bootstrapQualifyC {
			r.Primary, r.Processes = 11, 21
		}
		if q.Stage.compile() {
			recipe, _ := bootstrapRecipe(q.Stage)
			r.Dependencies = []byte(recipe.output + ": " + recipe.source + "\n")
			r.Source, r.Vector = m.b.SupervisorSource, m.b.SupervisorVector
			if q.Stage == bootstrapBuildFixture {
				r.Source, r.Vector = m.b.FixtureSource, m.b.FixtureVector
			}
			if q.Stage == bootstrapBuildProbe {
				r.Source, r.Vector = m.b.ProbeSource, m.b.ProbeVector
			}
			if q.Stage.provisional() {
				r.Primary, r.Processes = 1, 1
				r.Bootstrap = bootstrapInventoryModelReceipt("zero")
			} else {
				r.Primary, r.Processes = 1, 2
				r.InnerPID = 123
				outer := bootstrapInventoryModelReceipt("signal")
				outer.Registered, outer.Resumed, outer.Observed = false, false, false
				r.Outer = completionReceipt{Kind: completionCompile, Outer: outer}
				fields := commandTestFields()
				fields[7] = fmt.Sprint(os.Geteuid())
				r.Command = commandTestLine(fields)
				r.Outer.Output = bytes.Clone(r.Command)
			}
			data := []byte("identical supervisor binary\x00\xff")
			if q.Stage == bootstrapBuildFixture {
				data = []byte("fixture binary")
			}
			if q.Stage == bootstrapBuildProbe {
				data = []byte("probe binary")
			}
			data = bootstrapELFTestImage(bootstrapELFTestProfile(false), data)
			f, e := os.OpenFile(m.a[m.artifact].path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
			if e != nil {
				return r, e
			}
			_, e = f.Write(data)
			ce := f.Close()
			m.artifact++
			if e != nil || ce != nil {
				return r, errors.Join(e, ce)
			}
		}
		if m.change != nil {
			if e := m.change(q, &r); e != nil {
				return r, e
			}
		}
		return r, ctx.Err()
	}
	return m
}
func (m *admissionModel) run(ctx context.Context) (bootstrapAdmissionReceipt, error) {
	// Test-only issuance once, after model setup and before any callback. These
	// durations/identities are synthetic, not adopted native allowance defaults.
	if !m.permitPrepared {
		m.preparePermit()
	}
	var paths [4]string
	for i, a := range m.a {
		paths[i] = a.path
	}
	return m.c.run(ctx, m.b, paths, m.ops)
}

func (m *admissionModel) preparePermit() {
	m.permitPrepared = true
	facts := bootstrapPermitFacts{Binding: m.b, Inventory: m.ops.Inventory, HostRemaining: m.hostGuard.Sub(m.ops.Entry) + 120*time.Second, TransferEntry: 100 * time.Second, HostTeardown: 20 * time.Second}
	m.ops.Permit = newBootstrapRunPermit(facts, m.ops.Entry)
}

func admissionStoppedAt(t *testing.T, m *admissionModel, r bootstrapAdmissionReceipt, e error, stage bootstrapStage, attempted bool) {
	t.Helper()
	if e == nil || r.Error == "" || r.PolicyAccepted || !r.RequiresVMTeardown {
		t.Fatal("failed sequence was accepted", r, e)
	}
	for _, i := range r.Items {
		if i.Stage < stage && (!i.Accepted || !i.Attempted) {
			t.Fatal("lost earlier accepted stage", i.Stage)
		}
		if i.Stage == stage && (i.Accepted || i.Attempted != attempted || i.Error == "") {
			t.Fatal("failed stage missing", i)
		}
		if i.Stage > stage && (i.Attempted || i.Accepted || i.Error != "" || len(i.Result.Evidence) != 0) {
			t.Fatal("skipped stage fabricated", i)
		}
	}
	if len(m.called) > int(stage) {
		t.Fatal("later stage executed", m.called)
	}
}

func TestBootstrapAdmissionCompleteSequence(t *testing.T) {
	m := newAdmissionModel(t)
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted || r.RequiresVMTeardown || !r.InventoryComplete || r.Compiles != 4 || r.Primary != 22 || r.Processes != 34 || r.Bytes != m.sourceBytes+7*1024 || r.PreparationUsed != 3*time.Second || r.CompileUsed != 4*time.Second {
		t.Fatalf("complete synthetic sequence rejected: %v", e)
	}
	want := bootstrapStages()
	if !reflect.DeepEqual(m.called, want[:]) {
		t.Fatal("wrong sequence", m.called)
	}
	for _, i := range r.Items {
		if !i.Accepted || !i.Attempted || i.Error != "" {
			t.Fatal("incomplete stage", i.Stage)
		}
	}
	if r.Supervisor != sha256.Sum256(bootstrapELFTestImage(bootstrapELFTestProfile(false), []byte("identical supervisor binary\x00\xff"))) || r.Probe != sha256.Sum256(bootstrapELFTestImage(bootstrapELFTestProfile(false), []byte("probe binary"))) {
		t.Fatal("wrong held digests")
	}
	if !r.Items[2].Result.Bootstrap.EncodedZero || len(r.Items[2].Result.Command) != 0 || r.Items[2].Result.InnerPID != 0 {
		t.Fatal("provisional raw result rewritten")
	}
	if m.requests[2].Supervisor != ([32]byte{}) || m.requests[4].Supervisor != r.Supervisor || m.requests[4].Fixture != r.Items[3].Artifact {
		t.Fatal("quarantine binding order")
	}
	if m.requests[5].Binding.SupervisorVector != m.requests[2].Binding.SupervisorVector || m.requests[6].CompileLeft != 185*time.Second {
		t.Fatal("replay identity or cumulative compile budget")
	}
	// Same coordinator cannot reuse a successful reservation, even with fresh files.
	prior := len(m.called)
	again, e := m.run(context.Background())
	if e == nil || again.PolicyAccepted || len(m.called) != prior {
		t.Fatal("repeated admission")
	}
}

func TestBootstrapAdmissionCountsRetainedDiagnosticText(t *testing.T) {
	for _, field := range []string{"go-stage", "go-error", "outer-stage", "outer-error", "result-error", "go-owner-error", "completion-error", "outer-owner-error"} {
		t.Run(field, func(t *testing.T) {
			m := newAdmissionModel(t)
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage != bootstrapAuthenticate {
					return nil
				}
				switch field {
				case "go-stage", "outer-stage":
					history := make([]bootstrapStep, 10)
					for i := range history {
						history[i].Stage = strings.Repeat("s", 128)
					}
					if field == "go-stage" {
						r.Bootstrap.History = history
					} else {
						r.Outer.Outer.History = history
					}
				case "go-error", "outer-error":
					history := []bootstrapStep{{Stage: "original", Error: strings.Repeat("e", 2048)}}
					if field == "go-error" {
						r.Bootstrap.History = history
					} else {
						r.Outer.Outer.History = history
					}
				case "result-error":
					r.Error = strings.Repeat("e", 2048)
				case "go-owner-error":
					r.Bootstrap.Error = strings.Repeat("e", 2048)
				case "completion-error":
					r.Outer.Error = strings.Repeat("e", 2048)
				case "outer-owner-error":
					r.Outer.Outer.Error = strings.Repeat("e", 2048)
				}
				// Existing model allowance is 1024; each case exceeds it while
				// remaining within every individual field/row bound.
				return nil
			}
			r, e := m.run(context.Background())
			admissionStoppedAt(t, m, r, e, bootstrapAuthenticate, true)
			if r.InventoryComplete || r.Bytes != m.sourceBytes || len(m.called) != 1 || r.Items[0].Result.Truncated {
				t.Fatal("underreported diagnostic text accepted/discarded or mislabeled truncated")
			}
		})
	}
}

func TestBootstrapAdmissionDiagnosticPayloadBoundary(t *testing.T) {
	for _, declared := range []int64{32, 33} {
		t.Run(fmt.Sprint(declared), func(t *testing.T) {
			m := newAdmissionModel(t)
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage == bootstrapAuthenticate {
					r.Evidence = []byte("auth")                                                                 // 4 bytes.
					r.Bootstrap.History = []bootstrapStep{{Stage: "read"}, {Stage: "check", Error: "original"}} // 4+5+8.
					r.Outer.Outer.History = []bootstrapStep{{Stage: "close", Error: "warning"}}                 // 5+7.
					r.Bytes = declared                                                                          // Total retained text is 33, before native framing.
				}
				return nil
			}
			r, e := m.run(context.Background())
			if declared == 32 {
				admissionStoppedAt(t, m, r, e, bootstrapAuthenticate, true)
				if r.InventoryComplete {
					t.Fatal("one-byte diagnostic undercount accepted")
				}
			} else if e != nil || !r.PolicyAccepted || r.Bytes != m.sourceBytes+33+6*1024 {
				t.Fatal("exact retained-text floor rejected", e)
			}
			if got := r.Items[0].Result.Bootstrap.History[1].Error; got != "original" {
				t.Fatal("original diagnostic was dropped to fit the budget")
			}
		})
	}
}

func TestBootstrapAdmissionFailureBoundaries(t *testing.T) {
	for _, stage := range bootstrapStages() {
		for _, boundary := range []string{"run", "validate", "before", "after"} {
			t.Run(fmt.Sprintf("%d/%s", stage, boundary), func(t *testing.T) {
				m := newAdmissionModel(t)
				sentinel := errors.New("original independent failure")
				switch boundary {
				case "run":
					m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
						if q.Stage == stage {
							return sentinel
						}
						return nil
					}
				case "validate":
					previous := m.ops.Validate
					m.ops.Validate = func(ctx context.Context, q bootstrapStageRequest, r bootstrapStageResult) error {
						if q.Stage == stage {
							return sentinel
						}
						return previous(ctx, q, r)
					}
				default:
					previous := m.ops.Check
					m.ops.Check = func(ctx context.Context, q bootstrapStageRequest) error {
						started := len(m.called) >= int(stage)
						if q.Stage == stage && (boundary == "after") == started {
							return sentinel
						}
						return previous(ctx, q)
					}
				}
				r, e := m.run(context.Background())
				admissionStoppedAt(t, m, r, e, stage, boundary != "before")
				if !errors.Is(e, sentinel) {
					t.Fatal("lost original error", e)
				}
				if boundary != "before" && string(r.Items[stage-1].Result.Evidence) != fmt.Sprintf("synthetic original stage %d", stage) {
					t.Fatal("lost original evidence")
				}
				prior := len(m.called)
				if _, e = m.run(context.Background()); e == nil || len(m.called) != prior {
					t.Fatal("failed preparation retried")
				}
			})
		}
	}
}

func TestBootstrapAdmissionRejectsCompilerAndInventoryFailures(t *testing.T) {
	tests := map[string]struct {
		stage  bootstrapStage
		change func(*bootstrapStageResult)
	}{
		"unknown-inventory":         {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.InventoryComplete = false }},
		"input-drift":               {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Binding.Inputs[0]++ }},
		"missing-evidence":          {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Evidence = nil }},
		"retained-failure":          {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Error = "original qualification failure" }},
		"primary-overflow":          {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Primary = 33; r.Processes = 33 }},
		"process-overflow":          {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Processes = 65 }},
		"negative-count":            {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Primary = -1 }},
		"incomplete-process-count":  {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Processes = 0 }},
		"byte-overflow":             {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Bytes = 129 << 20 }},
		"negative-bytes":            {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Bytes = -1 }},
		"underreported-bytes":       {bootstrapQualifyGo, func(r *bootstrapStageResult) { r.Bytes = 0 }},
		"source-drift":              {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Source[0]++ }},
		"vector-drift":              {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Vector[0]++ }},
		"stderr":                    {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Stderr = []byte("original compiler diagnostic") }},
		"nonzero":                   {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Bootstrap = bootstrapInventoryModelReceipt("seventeen") }},
		"lost-bootstrap-owner":      {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Bootstrap.OwnershipLost = true }},
		"missing-bootstrap-cleanup": {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Bootstrap.Absent = false }},
		"invented-full":             {bootstrapBuildSupervisor, func(r *bootstrapStageResult) { r.Command = commandTestLine(commandTestFields()) }},
		"full-exit-alias": {bootstrapReplaySupervisor, func(r *bootstrapStageResult) {
			f := strings.Split(strings.TrimSpace(string(r.Command)), "\t")
			f[9] = "256"
			r.Command = commandTestLine(f)
			r.Outer.Output = bytes.Clone(r.Command)
		}},
		"full-exit-negative": {bootstrapReplaySupervisor, func(r *bootstrapStageResult) {
			f := strings.Split(strings.TrimSpace(string(r.Command)), "\t")
			f[9] = "-2147483648"
			r.Command = commandTestLine(f)
			r.Outer.Output = bytes.Clone(r.Command)
		}},
		"changed-summary":       {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Output = []byte("different summary") }},
		"wrong-command-pid":     {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.InnerPID++ }},
		"missing-outer-stop":    {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.Stopped = false }},
		"outer-resumed":         {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.Resumed = true }},
		"missing-outer-kill":    {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.KillSent = false }},
		"missing-outer-reap":    {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.Reaped = false }},
		"missing-outer-absence": {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.Absent = false }},
		"outer-cleanup-error":   {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.Error = "original cleanup error" }},
		"lost-outer-owner":      {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Outer.OwnershipLost = true }},
		"outer-noncompile":      {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Kind = completionOrdinary }},
		"outer-stderr":          {bootstrapReplaySupervisor, func(r *bootstrapStageResult) { r.Outer.Stderr = []byte("original supervisor diagnostic") }},
		"probe-source":          {bootstrapBuildProbe, func(r *bootstrapStageResult) { r.Source[0]++ }},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			m := newAdmissionModel(t)
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage == tc.stage {
					tc.change(r)
				}
				return nil
			}
			r, e := m.run(context.Background())
			admissionStoppedAt(t, m, r, e, tc.stage, true)
		})
	}
}

func TestBootstrapAdmissionArtifactAndReplayFailures(t *testing.T) {
	for _, mode := range []string{"byte-mismatch", "length-mismatch", "empty", "mode", "source-drift", "path-swap", "extra-link", "future-dirty", "descriptor-closed"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			stage := bootstrapReplaySupervisor
			if mode == "source-drift" || mode == "future-dirty" {
				stage = bootstrapQualifyC
			}
			if mode == "descriptor-closed" {
				old := m.ops.Hold
				m.ops.Hold = func(ctx context.Context, q bootstrapStageRequest) (*os.File, error) {
					f, e := old(ctx, q)
					if q.Stage == bootstrapReplaySupervisor && e == nil {
						e = f.Close()
					}
					return f, e
				}
			}
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage != stage {
					return nil
				}
				var e error
				switch mode {
				case "byte-mismatch":
					e = os.WriteFile(m.a[2].path, []byte("different supervisor binary!\x00\xff"), 0700)
				case "length-mismatch":
					e = os.WriteFile(m.a[2].path, []byte("different"), 0700)
				case "empty":
					e = os.Truncate(m.a[2].path, 0)
				case "mode":
					e = os.Chmod(m.a[2].path, 0600)
				case "source-drift":
					e = os.WriteFile(m.a[0].path, []byte("quarantined artifact drift"), 0700)
				case "path-swap":
					e = os.Rename(m.a[2].path, m.a[2].path+".old")
					if e == nil {
						e = os.WriteFile(m.a[2].path, []byte("replacement"), 0700)
					}
				case "extra-link":
					e = os.Link(m.a[2].path, m.a[2].path+".link")
				case "future-dirty":
					e = os.WriteFile(m.a[3].path, []byte("premature probe"), 0700)
				case "descriptor-closed":
					e = nil
				}
				return e
			}
			r, e := m.run(context.Background())
			admissionStoppedAt(t, m, r, e, stage, true)
			if r.Supervisor != ([32]byte{}) {
				t.Fatal("failed replay admitted supervisor")
			}
		})
	}
}

func TestBootstrapAdmissionClockBudgetAndCancellation(t *testing.T) {
	for _, mode := range []string{"zero", "rollback", "compile-late", "prepare-late", "vm-short", "vm-long", "cancel-before", "cancel-after", "validation-late", "clock-after-replay"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stage, attempted := bootstrapAuthenticate, true
			switch mode {
			case "vm-short":
				m.hostGuard = m.now.Add(1079 * time.Second)
				attempted = false
			case "vm-long":
				m.hostGuard = m.now.Add(1801 * time.Second)
				attempted = false
			case "cancel-before":
				cancel()
				attempted = false
			case "validation-late":
				old := m.ops.Validate
				m.ops.Validate = func(ctx context.Context, q bootstrapStageRequest, r bootstrapStageResult) error {
					m.now = m.now.Add(120 * time.Second)
					return old(ctx, q, r)
				}
			default:
				if mode == "compile-late" {
					stage = bootstrapBuildSupervisor
				}
				if mode == "clock-after-replay" {
					stage = bootstrapReplaySupervisor
				}
				m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
					if q.Stage != stage {
						return nil
					}
					switch mode {
					case "zero":
						m.now = time.Time{}
					case "rollback":
						m.now = m.now.Add(-2 * time.Second)
					case "compile-late":
						m.now = m.now.Add(47 * time.Second)
					case "prepare-late":
						m.now = m.now.Add(73 * time.Second) // Less than full next 47s reserve.
					case "cancel-after":
						cancel()
					case "clock-after-replay":
						m.now = m.now.Add(1080 * time.Second)
					}
					return nil
				}
			}
			r, e := m.run(ctx)
			if mode == "prepare-late" {
				stage, attempted = bootstrapQualifyGo, false
			}
			if mode == "vm-short" || mode == "vm-long" {
				if e == nil || len(m.called) != 0 || r.PolicyAccepted {
					t.Fatal("VM bound accepted")
				}
				return
			}
			admissionStoppedAt(t, m, r, e, stage, attempted)
			if mode == "zero" && !r.Items[0].Finished.IsZero() {
				t.Fatal("original zero clock replaced")
			}
		})
	}
}

func TestBootstrapAdmissionConcurrentAndImmutableSnapshots(t *testing.T) {
	m := newAdmissionModel(t)
	entered, release := make(chan struct{}), make(chan struct{})
	original := m.ops.Run
	m.ops.Run = func(ctx context.Context, q bootstrapStageRequest) (bootstrapStageResult, error) {
		if q.Stage == bootstrapAuthenticate {
			close(entered)
			<-release
		}
		return original(ctx, q)
	}
	finished := make(chan error, 1)
	go func() { _, e := m.run(context.Background()); finished <- e }()
	select {
	case <-entered:
	case e := <-finished:
		t.Fatalf("worker preflight failed: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("worker failed to enter bounded fixture")
	}
	_, e := m.run(context.Background())
	if e == nil || !strings.Contains(e.Error(), "busy") {
		t.Fatal("concurrent coordinator accepted", e)
	}
	close(release)
	if e := <-finished; e != nil {
		t.Fatal(e)
	}
	m = newAdmissionModel(t)
	var returned []byte
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if returned != nil {
			returned[0] = 'X'
		}
		returned = r.Evidence
		return nil
	}
	oldValidate := m.ops.Validate
	m.ops.Validate = func(ctx context.Context, q bootstrapStageRequest, r bootstrapStageResult) error {
		if len(r.Evidence) > 0 {
			r.Evidence[0] = 'Y'
		}
		return oldValidate(ctx, q, r)
	}
	r, e := m.run(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	returned[0] = 'Z'
	for _, i := range r.Items {
		if !bytes.HasPrefix(i.Result.Evidence, []byte("synthetic original")) {
			t.Fatal("callback storage changed prior receipt", i.Stage)
		}
	}
}

func TestBootstrapAdmissionCapsAndInitialRoutes(t *testing.T) {
	for _, mode := range []string{"evidence-cap", "history-cap", "stderr-cap", "aliased", "dirty", "symlink", "wrong-access", "missing-proof"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			attempted := false
			switch mode {
			case "evidence-cap", "history-cap", "stderr-cap":
				attempted = true
				m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
					if q.Stage == bootstrapAuthenticate {
						switch mode {
						case "evidence-cap":
							r.Evidence = make([]byte, cOwnerHistoryMax+100)
						case "history-cap":
							r.Bootstrap.History = make([]bootstrapStep, 5000)
						case "stderr-cap":
							r.Stderr = make([]byte, 100000)
						}
					}
					return nil
				}
			case "aliased":
				m.a[1] = m.a[0]
			case "dirty":
				if e := os.WriteFile(m.a[0].path, []byte("old artifact"), 0700); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				path := m.a[0].path + ".sym"
				if e := os.Symlink(m.a[0].path, path); e != nil {
					t.Fatal(e)
				}
				m.a[0].path = path
			case "wrong-access":
				attempted = true
				m.ops.Hold = func(ctx context.Context, q bootstrapStageRequest) (*os.File, error) {
					f, e := os.OpenFile(m.a[0].path, os.O_RDWR, 0)
					m.a[0].file = f
					return f, e
				}
			case "missing-proof":
				m.ops.Validate = nil
			}
			r, e := m.run(context.Background())
			if e == nil || r.PolicyAccepted {
				t.Fatal("invalid input accepted", mode)
			}
			if attempted {
				stage := bootstrapAuthenticate
				if mode == "wrong-access" {
					stage = bootstrapBuildSupervisor
				}
				admissionStoppedAt(t, m, r, e, stage, true)
				if mode != "wrong-access" && !r.Items[0].Result.Truncated {
					t.Fatal("cap violation lacks preserved truncation flag")
				}
			}
			if mode == "evidence-cap" && len(r.Items[0].Result.Evidence) != cOwnerHistoryMax+1 {
				t.Fatal("unbounded failed evidence retained")
			}
			if !attempted && len(m.called) != 0 {
				t.Fatal("invalid preflight launched stage")
			}
		})
	}
}

func TestBootstrapAdmissionReplayAcrossReadBoundary(t *testing.T) {
	for _, mode := range []string{"identical", "last-byte", "shorter"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			data := bootstrapELFTestImage(bootstrapELFTestProfile(false), bytes.Repeat([]byte{0, 0xff, 13, 10}, (32<<10)/4+17))
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage == bootstrapBuildSupervisor {
					return os.WriteFile(m.a[0].path, data, 0700)
				}
				if q.Stage == bootstrapReplaySupervisor {
					replay := bytes.Clone(data)
					if mode == "last-byte" {
						replay[len(replay)-1] ^= 1
					}
					if mode == "shorter" {
						replay = replay[:len(replay)-1]
					}
					return os.WriteFile(m.a[2].path, replay, 0700)
				}
				return nil
			}
			r, e := m.run(context.Background())
			if mode == "identical" {
				if e != nil || !r.PolicyAccepted {
					t.Fatal(e)
				}
			} else {
				admissionStoppedAt(t, m, r, e, bootstrapReplaySupervisor, true)
			}
		})
	}
}
func TestBootstrapAdmissionReentryKeepsActiveAuthority(t *testing.T) {
	for _, boundary := range []string{"check", "run", "validate", "hold"} {
		t.Run(boundary, func(t *testing.T) {
			m := newAdmissionModel(t)
			reenter := func() {
				r, e := m.run(context.Background())
				if e == nil || r.RequiresVMTeardown || r.PolicyAccepted {
					t.Fatal("reentry altered active authority", e)
				}
			}
			switch boundary {
			case "check":
				old := m.ops.Check
				m.ops.Check = func(ctx context.Context, q bootstrapStageRequest) error { reenter(); return old(ctx, q) }
			case "run":
				old := m.ops.Run
				m.ops.Run = func(ctx context.Context, q bootstrapStageRequest) (bootstrapStageResult, error) {
					reenter()
					return old(ctx, q)
				}
			case "validate":
				old := m.ops.Validate
				m.ops.Validate = func(ctx context.Context, q bootstrapStageRequest, r bootstrapStageResult) error {
					reenter()
					return old(ctx, q, r)
				}
			case "hold":
				old := m.ops.Hold
				m.ops.Hold = func(ctx context.Context, q bootstrapStageRequest) (*os.File, error) { reenter(); return old(ctx, q) }
			}
			r, e := m.run(context.Background())
			if e != nil || !r.PolicyAccepted || len(m.called) != 7 {
				t.Fatal("reentry disrupted outer sequence", e)
			}
		})
	}
}
func TestBootstrapAdmissionRetainsFailedInventory(t *testing.T) {
	m := newAdmissionModel(t)
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapBuildSupervisor {
			return errors.New("original failed compiler")
		}
		return nil
	}
	r, e := m.run(context.Background())
	admissionStoppedAt(t, m, r, e, bootstrapBuildSupervisor, true)
	if !r.InventoryComplete || r.Primary != 8 || r.Processes != 8 || r.Bytes != m.sourceBytes+3*1024 || r.Compiles != 1 {
		t.Fatal("failed known inventory discarded")
	}
	m = newAdmissionModel(t)
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapQualifyGo {
			r.InventoryComplete = false
			return errors.New("lost native inventory")
		}
		return nil
	}
	r, e = m.run(context.Background())
	admissionStoppedAt(t, m, r, e, bootstrapQualifyGo, true)
	if r.InventoryComplete || r.Items[1].Result.InventoryComplete {
		t.Fatal("unknown inventory fabricated")
	}
}

func TestBootstrapAdmissionCompleteStageReservations(t *testing.T) {
	for _, mode := range []string{"bytes", "primary", "processes", "reported-zero"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage == bootstrapAuthenticate {
					switch mode {
					case "bytes":
						r.Bytes = (128 << 20) - cOwnerHistoryMax - 4*(64<<10) + 1
					case "primary":
						r.Primary = 26
						r.Processes = 26
					case "processes":
						r.Processes = 58
					}
				}
				if q.Stage == bootstrapQualifyGo && mode == "reported-zero" {
					r.Primary = 0
					r.Processes = 0
				}
				return nil
			}
			r, e := m.run(context.Background())
			if mode == "reported-zero" {
				admissionStoppedAt(t, m, r, e, bootstrapQualifyGo, true)
			} else {
				// An earlier stage cannot spend later reservations, even if its
				// reported totals would still fit the global limits by themselves.
				admissionStoppedAt(t, m, r, e, bootstrapAuthenticate, true)
			}
		})
	}
}

func TestBootstrapAdmissionSeparatesLogicalJobsAndProcesses(t *testing.T) {
	m := newAdmissionModel(t)
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted || r.Primary != 22 || r.Processes != 34 {
		t.Fatalf("honest native job/process inventory rejected: %v", e)
	}
	for _, item := range r.Items {
		if item.Stage == bootstrapReplaySupervisor || item.Stage == bootstrapBuildProbe {
			if item.Result.Primary != 1 || item.Result.Processes != 2 {
				t.Fatal("one compiler job was inflated into two jobs")
			}
		}
	}
	m = newAdmissionModel(t)
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapReplaySupervisor {
			r.Processes = 1
		}
		return nil
	}
	r, e = m.run(context.Background())
	admissionStoppedAt(t, m, r, e, bootstrapReplaySupervisor, true)
	// Reserve each inventory independently before a full-status compiler starts.
	m = newAdmissionModel(t)
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapQualifyC {
			r.Processes = 55
		}
		return nil
	}
	r, e = m.run(context.Background())
	admissionStoppedAt(t, m, r, e, bootstrapQualifyC, true)
}

func TestBootstrapAdmissionInheritsEntryEpoch(t *testing.T) {
	m := newAdmissionModel(t)
	m.now = m.now.Add(30 * time.Second)
	receipt, e := m.run(context.Background())
	if e != nil || !receipt.PolicyAccepted || receipt.PreparationUsed != 33*time.Second {
		t.Fatalf("entry time renewed/lost: %+v %v", receipt, e)
	}
	if len(m.requests) == 0 || m.requests[0].PreparationLeft != 90*time.Second || m.requests[0].GuestDeadline != m.ops.Entry.Add(1080*time.Second) {
		t.Fatal("pickup granted a fresh guest/preparation window")
	}
}
func TestBootstrapAdmissionRejectsInvalidEntryEpoch(t *testing.T) {
	for _, mode := range []string{"absent", "future", "spent"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			switch mode {
			case "absent":
				m.ops.Entry = time.Time{}
			case "future":
				m.ops.Entry = m.now.Add(time.Nanosecond)
			case "spent":
				m.now = m.now.Add(120 * time.Second)
			}
			r, e := m.run(context.Background())
			if e == nil || r.PolicyAccepted || !r.RequiresVMTeardown || len(m.called) != 0 {
				t.Fatal("invalid epoch reached a stage")
			}
		})
	}
}

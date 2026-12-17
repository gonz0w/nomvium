// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type filterQualificationFixture struct {
	envelope    filterResourceEnvelope
	fail        bool
	onAdmission func()
}

func (q *filterQualificationFixture) admission(*filterStore, *publisherInstallation) error {
	if q.onAdmission != nil {
		q.onAdmission()
	}
	if q.fail {
		return ErrNativeQualification
	}
	return nil
}
func (q *filterQualificationFixture) resourceEnvelope() (filterResourceEnvelope, error) {
	return q.envelope, nil
}
func (q *filterQualificationFixture) executableDigest(path string) (string, error) {
	if path == filterManagementPath {
		return strings.Repeat("7", 64), nil
	}
	if path != filterUpdaterPath {
		return "", ErrInput
	}
	return strings.Repeat("d", 64), nil
}
func (q *filterQualificationFixture) manualAdmission(*filterStore, *os.File) error { return nil }

type filterChannelFixture struct {
	bytes.Buffer
	consume     func([]byte) error
	onDeadline  func()
	beforeRead  func() error
	beforeWrite func() error
	deadline    time.Time
	closeCount  int
	writes      int
	fault       string
}

func (c *filterChannelFixture) Write(b []byte) (int, error) {
	c.writes++
	if c.beforeWrite != nil {
		if e := c.beforeWrite(); e != nil {
			return 0, e
		}
	}
	if e := c.consume(b); e != nil {
		return 0, e
	}
	return len(b), nil
}
func (c *filterChannelFixture) Read(b []byte) (int, error) {
	if c.beforeRead != nil {
		if e := c.beforeRead(); e != nil {
			return 0, e
		}
	}
	n, err := c.Buffer.Read(b)
	if c.fault == "reply-error" && n > 0 && c.Buffer.Len() == 0 {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}
func (c *filterChannelFixture) Close() error {
	c.closeCount++
	if c.closeCount != 1 {
		panic("repeated privatechannel close")
	}
	if c.fault == "close" || c.fault == "setup-cancel-close" {
		return ErrUnavailable
	}
	return nil
}
func (c *filterChannelFixture) SetDeadline(t time.Time) error {
	if t.IsZero() {
		return ErrInput
	}
	c.deadline = t
	if c.onDeadline != nil {
		c.onDeadline()
	}
	return nil
}

func changeFilterWorkspace(t *testing.T, base, change string) {
	t.Helper()
	dir := filepath.Join(base, "work-8")
	var err error
	switch change {
	case "used":
		// Keep the original length and inode, change the consumed data.
		path := filepath.Join(dir, "run0")
		b, e := os.ReadFile(path)
		if e != nil || len(b) == 0 {
			t.Fatal("missing consumed run", e)
		}
		b[0] ^= 1
		err = os.WriteFile(path, b, 0o600)
		if err == nil {
			// Avoid relying on the fixture filesystem's timestamp resolution.
			stamp := time.Unix(10, 0)
			err = os.Chtimes(path, stamp, stamp)
		}
	case "unused":
		err = os.WriteFile(filepath.Join(dir, "run7"), []byte("late"), 0o600)
	case "timestamp":
		stamp := time.Unix(10, 0)
		err = os.Chtimes(filepath.Join(dir, "run0"), stamp, stamp)
	case "replacement":
		path := filepath.Join(dir, "run7")
		if err = os.Rename(path, filepath.Join(base, "original-run7")); err == nil {
			err = os.WriteFile(path, nil, 0o600)
		}
	case "extra":
		err = os.WriteFile(filepath.Join(dir, "unexpected"), []byte("unowned"), 0o600)
	default:
		t.Fatal("unknown workspace fault")
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestFilterActualFactoryInterception(t *testing.T) {
	for _, scenario := range []string{"none", "source", "binding", "start", "wait", "release", "close", "sync", "readback", "native",
		"run-unlisted", "run-length", "run-retired-current", "run-retired-unused",
		"manifest-source", "manifest-run", "manual-manifest-source",
		"work-input-extra", "manual-work-input-extra",
		"work-seal-used", "work-seal-unused", "work-seal-extra", "manual-work-seal-extra",
		"work-commit-timestamp", "work-commit-replacement", "work-commit-extra", "work-commit-scan", "manual-work-commit-extra",
		"work-handoff-used", "work-handoff-unused", "work-handoff-replacement", "work-handoff-extra", "manual-work-handoff-extra",
		"channel-deadline", "manual-channel-deadline", "setup-cancel", "manual-setup-cancel", "setup-cancel-close",
		"postlaunch-cancel", "manual-postlaunch-cancel", "exchange-read-cancel", "manual-exchange-write-cancel",
		"reply-header", "manual-reply-header",
		"retire-cancel", "manual-retire-cancel", "retire-timeout", "retire-unknown",
		"compile-seal-cancel", "manual-compile-edit-cancel",
		"apply-return", "manual-apply-return", "cleanup-expiry", "manual-cleanup-expiry",
		"pending-return", "manual-pending-return",
		"reservation-work", "manual-reservation-work", "reservation-launch", "manual-reservation-launch",
		"reservation-request", "manual-reservation-request", "reservation-release", "manual-reservation-release",
		"workspace-cancel", "manual-workspace-cancel",
		"prelaunch-cancel", "manual-prelaunch-cancel", "manual", "manual-binding", "manual-healthy-binding", "manual-wait", "manual-native",
		"manual-catalog-count", "manual-catalog-bytes", "reply-error", "manual-reply-error",
		"manual-catalog-reason", "manual-catalog-protection", "manual-catalog-extra-rule", "manual-catalog-missing-rule",
		"manual-catalog-rpz", "manual-catalog-serial", "manual-staged-rules", "manual-block", "manual-except", "manual-only-remove",
		"manual-reject-sync", "manual-complete-sync"} {
		checkDeadline := strings.HasSuffix(scenario, "setup-cancel") || strings.HasSuffix(scenario, "postlaunch-cancel") ||
			strings.HasSuffix(scenario, "reply-header") || strings.HasSuffix(scenario, "apply-return") ||
			strings.HasSuffix(scenario, "cleanup-expiry") || strings.HasSuffix(scenario, "workspace-cancel")
		testFilterInterrupt(t, scenario, checkDeadline, func(t *testing.T, ctx context.Context, cancel context.CancelFunc) {
			fault, manualMode := strings.CutPrefix(scenario, "manual")
			if manualMode {
				fault = strings.TrimPrefix(strings.TrimPrefix(fault, "-"), "healthy-")
				if fault == "" {
					fault = "none"
				}
			}
			runFault := strings.HasPrefix(fault, "run-")
			workFault, workspace := strings.CutPrefix(fault, "work-")
			point, change, _ := strings.Cut(workFault, "-")
			catalogFault := strings.HasPrefix(fault, "catalog-")
			setupCanceled := strings.HasPrefix(fault, "setup-cancel")
			exchangeCanceled := strings.HasPrefix(fault, "exchange-")
			postlaunchCanceled := fault == "postlaunch-cancel"
			retireFault := strings.HasPrefix(fault, "retire-")
			compileCanceled := strings.HasPrefix(fault, "compile-")
			success := fault == "none" || fault == "channel-deadline" || fault == "block" || fault == "except" || fault == "only-remove"
			s, rootFiles := filterStoreWithRoles(t, manualMode)
			var feedFailure string
			var receipt filtering.Receipt
			// Process, socket, wait, signal, limit and security boundaries are
			// intercepted. Keep uncertain files until assertions finish.
			base := t.TempDir()
			if e := os.Chmod(base, 0o700); e != nil {
				t.Fatal(e)
			}
			var e error
			manual := filepath.Join(base, "manual")
			if e = os.WriteFile(manual, []byte("alias.ads.example.\texcept\n"), 0o600); e != nil {
				t.Fatal(e)
			}
			if manualMode {
				s.state.LastAttempt, s.state.LastSuccess = 90000, 4000
				if scenario != "manual-healthy-binding" {
					feedFailure = "source-rejected"
				}
				s.state.Failure = feedFailure
				catalog := "NVFILTER2\nalias.ads.example.\t01\texcept\ntarget.ads.example.\t01\tfeed\n"
				rpz := filterGenerationSeven + "target.ads.example CNAME .\n"
				raw := "alias.ads.example\ntarget.ads.example"
				names := uint64(2)
				switch fault {
				case "catalog-count":
					raw, names = "alias.ads.example", 1
				case "catalog-bytes":
					raw = "alias.ads.example\na.b"
				case "catalog-reason":
					catalog = strings.Replace(catalog, "except", "manual", 1)
				case "catalog-protection":
					catalog = strings.Replace(catalog, "feed", "protected", 1)
				case "catalog-extra-rule":
					catalog += "z.ads.example.\t00\texcept\n"
				case "catalog-missing-rule":
					raw, names = "target.ads.example", 1
					catalog = "NVFILTER2\ntarget.ads.example.\t01\tfeed\n"
				case "only-remove":
					raw, names = "target.ads.example", 1
					catalog = strings.Replace(catalog, "01\texcept", "00\texcept", 1)
				case "catalog-rpz":
					rpz = strings.Replace(rpz, "target", "absent", 1)
				case "catalog-serial":
					rpz = strings.Replace(rpz, "( 7 ", "( 8 ", 1)
				}
				receipt = filtering.Receipt{Source: s.policy.Sources[0].Source, Bytes: int64(len(raw)), SHA256: publisherDigest([]byte(raw)), Names: names}
				s.state.Sources[0] = receipt
				s.state.Catalog = filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))}
				s.state.RPZ = filtering.Artifact{Bytes: int64(len(rpz)), SHA256: publisherDigest([]byte(rpz))}
				if e = os.WriteFile(filepath.Join(base, "filter.catalog"), []byte(catalog), 0o600); e != nil {
					t.Fatal(e)
				}
				sb, _ := json.Marshal(s.state)
				node := rootFiles.nodes[filterNames()[8]]
				node.data, node.facts.size = sb, int64(len(sb))
			}
			project := func(info os.FileInfo) (verifierFacts, error) {
				f, e := filterFileFacts(info)
				f.uid = 0
				f.gid = 0
				// Project the target directory-link premise only: macOS counts
				// regular names in st_nlink. OpenBSD directory semantics and
				// protected namespace custody still require native qualification.
				if info.IsDir() {
					f.links = 2
				}
				return f, e
			}
			info, e := os.Stat(base)
			if e != nil {
				t.Fatal(e)
			}
			facts, e := project(info)
			if e != nil {
				t.Fatal(e)
			}
			rootFiles.nodes[filterNames()[6]].facts = facts
			s.disk.closeLock()
			s, e = openFilterStore(rootFiles)
			if e != nil {
				t.Fatal(e)
			}
			install, err := acceptPublisherInstallation(newInstallFixture(), &entryQualificationFixture{})
			if err != nil {
				t.Fatal(err)
			}
			bound := publisherRoleBound{data: 4096, stack: 4096, nofile: 64, other: 4096, entry: 12288}
			q := &filterQualificationFixture{envelope: filterResourceEnvelope{p: bound, updater: bound, helper: bound, fixed: publisherFixedResources{resolver: 4096, authority: 4096, owner: 4096}}}
			if manualMode {
				q.envelope.management = bound
			}
			native := &filterNativeFixture{fault: fault == "native"}
			var cell filterInvocationCell
			inv, err := cell.start(s, install, q, native, time.Now().Add(time.Minute), 100000)
			if err != nil {
				t.Fatal(err)
			}
			j := inv.job
			if fault == "workspace-cancel" {
				q.onAdmission = func() {
					if s.state.Phase == "Updating" && j.work == nil {
						cancel()
						q.onAdmission = nil
					}
				}
			}
			manifestFault := strings.HasPrefix(fault, "manifest-")
			manifestChanged := false
			if manifestFault {
				q.onAdmission = func() {
					if manifestChanged || j.work == nil || j.work.sealed == nil || s.state.Phase != "Updating" {
						return
					}
					if fault == "manifest-run" {
						j.manifest.Runs[0].SHA256 = publisherDigest([]byte("changed run"))
					} else {
						j.manifest.Sources[0].SHA256 = publisherDigest([]byte("changed source"))
					}
					manifestChanged = true
				}
			}
			drift := fault == "pending-return"
			completion := fault == "apply-return" || fault == "cleanup-expiry" || drift
			if drift {
				native.beforeReturn = func() { rootFiles.nodes[filterNames()[8]].facts.inode++ }
				t.Cleanup(func() { closeFilterWorkFixture(t, j.work) })
			} else if fault == "apply-return" {
				native.beforeReturn = cancel
				t.Cleanup(func() { closeFilterWorkFixture(t, j.work) })
			}
			changedWorkspace := false
			if workspace {
				t.Cleanup(func() { closeFilterWorkFixture(t, j.work) })
				q.onAdmission = func() {
					if point == "commit" && !changedWorkspace && j.work != nil && j.work.sealed != nil && s.state.Phase == "Updating" {
						if change == "scan" {
							// Loss of the held directory reader after a successful scan.
							if err := j.work.dirSync.close(); err != nil {
								t.Fatal(err)
							}
						} else {
							changeFilterWorkspace(t, base, change)
						}
						changedWorkspace = true
					}
				}
				rootFiles.afterRename = func(phase string) {
					if point == "handoff" && phase == "Pending" {
						changeFilterWorkspace(t, base, change)
						changedWorkspace = true
					}
				}
			}
			callerDeadline, _ := ctx.Deadline()
			if manualMode {
				j.manualMode = true
				j.input, e = os.CreateTemp(base, "operator-input-")
				if e != nil {
					t.Fatal(e)
				}
			}
			manualOpens, lastRunObservations := 0, 0
			rpzSyncs := 0
			changedRules := false
			released, retiredDrift := false, false
			j.workCalls = &filterWorkCalls{openBase: func() (*os.Root, error) { return os.OpenRoot(base) }, statBase: func() (os.FileInfo, error) { return os.Stat(base) }, openManual: func() (*os.File, error) {
				manualOpens++
				return os.OpenFile(manual, os.O_RDONLY, 0)
			}, manualStat: func() (os.FileInfo, error) { return os.Lstat(manual) }, facts: func(info os.FileInfo) (verifierFacts, error) {
				facts, err := project(info)
				if strings.HasPrefix(fault, "run-retired-") && released && info.Name() == "run7" {
					lastRunObservations++
					if lastRunObservations == 2 {
						name := "run0"
						if fault == "run-retired-unused" {
							name = "run7"
						}
						// Change metadata after the final retirement observation.
						stamp := time.Unix(10, 0)
						if e := os.Chtimes(filepath.Join(base, "work-8", name), stamp, stamp); e != nil {
							t.Fatal(e)
						}
						retiredDrift = true
					}
				}
				return facts, err
			}, sync: func(f *os.File) error {
				name := filepath.Base(f.Name())
				if fault == "cleanup-expiry" && j.closed && f == j.work.dirSync.file {
					cancel()
				}
				if fault == "staged-rules" {
					// Substitute a valid same-length rule for compilation, then
					// restore the intended bytes before the seal reads them back.
					switch name {
					case "manual-next":
						if _, err := f.WriteAt([]byte("z"), 0); err != nil {
							t.Fatal(err)
						}
						changedRules = true
					case "catalog":
						if _, err := j.work.manualNext.file.WriteAt([]byte("a"), 0); err != nil {
							t.Fatal(err)
						}
					}
				}
				if name == "rpz" {
					rpzSyncs++
					if workspace && point == "seal" {
						changeFilterWorkspace(t, base, change)
						changedWorkspace = true
					}
				}
				if fault == "compile-edit-cancel" && name == "manual-next" ||
					fault == "compile-seal-cancel" && name == "catalog" {
					cancel()
				}
				if fault == "prelaunch-cancel" && filepath.Base(f.Name()) == "." {
					cancel()
				}
				if fault == "sync" {
					return ErrUnavailable
				}
				if fault == "readback" && filepath.Base(f.Name()) == "rpz" {
					_, _ = f.WriteAt([]byte("!"), 0)
				}
				return nil // Native fsync is not executed or qualified by this fixture.
			}}
			channel := &filterChannelFixture{fault: fault}
			reservationPoint, reservationFault := strings.CutPrefix(fault, "reservation-")
			if reservationFault {
				t.Cleanup(func() { closeFilterWorkFixture(t, j.work) })
				switch reservationPoint {
				case "work":
					q.onAdmission = func() {
						if s.state.Phase == "Updating" && j.work == nil {
							rootFiles.replaceInput("enrollment")
							q.onAdmission = nil
						}
					}
				case "launch":
					channel.onDeadline = func() { rootFiles.replaceInput("ledger") }
				}
			}
			if setupCanceled {
				channel.onDeadline = cancel
			}
			interrupted := false
			reads := 0
			if fault == "reply-header" {
				channel.beforeRead = func() error {
					reads++
					cancel()
					return nil
				}
			}
			if exchangeCanceled {
				wake := make(chan struct{})
				deadlines := 0
				channel.onDeadline = func() {
					deadlines++
					if deadlines == 2 {
						close(wake)
					}
				}
				block := func() error {
					cancel()
					select {
					case <-wake:
						interrupted = true
					case <-time.After(time.Second):
						// Let the regression finish on a parent that never wakes the channel.
					}
					return os.ErrDeadlineExceeded
				}
				if fault == "exchange-read-cancel" {
					channel.beforeRead = block
				} else {
					channel.beforeWrite = block
				}
			}
			var childFiles []*os.File
			channel.consume = func(b []byte) error {
				if manualMode {
					h, e := filtering.ReadManualHello(bytes.NewReader(b))
					if e != nil {
						return e
					}
					_, provider, bootstrap, _ := httpFixture(t, map[string]any{})
					bootstrap.value.policy = s.policy.Reference
					provider.arrange(int64(0), []string{"zero", "all255"})
					if fault == "binding" || fault == "reject-sync" {
						h.Binding.Base--
					}
					request := filterManualInput{Version: 1, Current: h.Binding, Edit: filtering.ManualEdit{Name: "alias.ads.example.", Action: "remove"}}
					switch fault {
					case "staged-rules", "block":
						request.Edit.Action = "block"
					case "except":
						request.Edit = filtering.ManualEdit{Name: "target.ads.example.", Action: "except"}
					}
					body, _ := json.Marshal(request)
					secret := publicPattern("ascending")
					if _, e = j.input.WriteString(base64.RawURLEncoding.EncodeToString(secret[:]) + "\n" + string(body)); e != nil {
						return e
					}
					if _, e = j.input.Seek(0, 0); e != nil {
						return e
					}
					return runFilterManualCLI(ctx, bootstrap, j.input, &channel.Buffer, h)
				}
				r, e := filtering.ReadWorkerRequest(bytes.NewReader(b))
				if e != nil {
					return e
				}
				if r.Binding.Generation != 8 || r.Binding.Policy != s.policyHash || len(r.Sources) != 1 {
					return ErrInput
				}
				var endpoints [filtering.MaxSources]io.Writer
				for i := range endpoints {
					endpoints[i] = childFiles[i]
				}
				text := "alias.ads.example\ntarget.ads.example\nx.home.arpa\nfeeds.example\n"
				if fault == "source" {
					text = "||unsupported.example^\n"
				}
				m, e := filtering.Prepare([]filtering.Input{{Source: r.Sources[0].Source, Reader: strings.NewReader(text)}}, endpoints)
				response := filtering.WorkerResponse{Version: 1, Binding: r.Binding, Kind: "Rejected"}
				if e == nil {
					switch fault {
					case "run-unlisted":
						if _, err := io.WriteString(endpoints[len(m.Runs)], "unlisted fixture data"); err != nil {
							t.Fatal(err)
						}
					case "run-length":
						m.Runs[0].Bytes--
					}
					response.Kind = "Compiled"
					response.Manifest = &m
				}
				if fault == "binding" {
					response.Binding.Generation++
				}
				return filtering.WriteWorkerResponse(&channel.Buffer, response)
			}
			fresh := func(name string) (*os.File, error) { return os.CreateTemp(base, name) }
			waits, kills, releases, starts := 0, 0, 0, 0
			manualRunFiles := 0
			j.calls = &publisherOSCalls{openNull: func() (*os.File, error) { return fresh("null-") }, pair: func() (publisherDeadlineChannel, *os.File, error) { f, e := fresh("channel-"); return channel, f, e }, start: func(path string, args []string, a *os.ProcAttr) (*os.Process, error) {
				starts++
				role, count, uid := "feed-updater", 12, s.policy.UpdaterUID
				if manualMode {
					role, count, uid = "filter-management", 4, s.policy.ManagementUID
					entries, err := os.ReadDir(filepath.Join(base, "work-8"))
					if err != nil {
						t.Fatal(err)
					}
					for _, entry := range entries {
						if strings.HasPrefix(entry.Name(), "run") {
							manualRunFiles++
						}
					}
				}
				if path != publisherEntryPath || len(args) != 2 || args[1] != role || len(a.Files) != count || !manualMode && a.Files[0] != a.Files[1] || a.Files[1] != a.Files[2] || a.Sys.Credential.Uid != uid || manualMode && a.Files[0] != j.input {
					t.Fatal("wrong fixedF launch")
				}
				if fault == "start" {
					return nil, ErrUnavailable
				}
				for i := 4; i < count; i++ {
					fd, e := syscall.Dup(int(a.Files[i].Fd()))
					if e != nil {
						return nil, e
					}
					childFiles = append(childFiles, os.NewFile(uintptr(fd), "fixture-F-writer"))
				}
				if postlaunchCanceled {
					cancel()
				}
				if fault == "reservation-request" {
					rootFiles.replaceInput("policy")
				}
				return &os.Process{Pid: 321}, nil // No native process is created/adopted.
			}, wait4: func(pid int, status *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
				waits++
				if pid != 321 {
					t.Fatal("foreignwait")
				}
				if fault == "wait" {
					return 0, ErrUnavailable
				}
				if retireFault {
					if fault != "retire-timeout" && waits == 1 {
						cancel()
					}
					if kills == 0 {
						if waits > 1 && fault != "retire-timeout" {
							return 0, ErrUnavailable
						}
						return 0, nil
					}
					if fault == "retire-unknown" {
						return 0, ErrUnavailable
					}
				}
				for _, f := range childFiles {
					if e := f.Close(); e != nil {
						t.Fatal(e)
					}
				}
				childFiles = nil
				*status = 0
				return 321, nil
			}, kill: func(p *os.Process) error {
				kills++
				if p.Pid != 321 {
					t.Fatal("foreignsignal")
				}
				return nil
			}, release: func(p *os.Process) error {
				releases++
				if p.Pid != 321 {
					t.Fatal("foreignrelease")
				}
				if fault == "release" {
					return ErrUnavailable
				}
				released = true
				if fault == "reservation-release" {
					rootFiles.replaceInput("stage")
				}
				if workspace && point == "input" {
					changeFilterWorkspace(t, base, change)
					changedWorkspace = true
				}
				return nil
			}}
			ledgerFault := fault == "reject-sync" || fault == "complete-sync"
			if ledgerFault {
				rootFiles.faultPhase, rootFiles.fault = "Clean", "dir-sync"
			}
			err = inv.run(ctx)
			if fault == "workspace-cancel" {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if filtering.ContextErr(ctx) == nil || err != ErrUnavailable || j.work != nil || j.started ||
					starts != 0 || channel.writes != 0 || native.calls != 0 || !os.IsNotExist(stageErr) ||
					s.state.Phase != "Clean" || s.state.MaxGeneration != 8 || rootFiles.lockHeld ||
					strings.Join(rootFiles.trace, ",") != "Updating,Clean" || !manualMode && s.state.LastAttempt != 0 {
					t.Fatalf("unused reservation: err=%v started=%t writes=%v", err, j.started, rootFiles.trace)
				}
			}
			if reservationFault {
				wantStarts, wantWrites := 0, 0
				if reservationPoint == "request" || reservationPoint == "release" {
					wantStarts = 1
				}
				if reservationPoint == "release" {
					wantWrites = 1
				}
				dir := filepath.Join(base, "work-8")
				entries, stageErr := os.ReadDir(dir)
				if err != ErrUnavailable || s.state.Phase != "Updating" || !rootFiles.lockHeld ||
					strings.Join(rootFiles.trace, ",") != "Updating" || native.calls != 0 || manualOpens != 0 || j.closed ||
					starts != wantStarts || waits != starts || releases != starts || channel.writes != wantWrites {
					t.Fatalf("reservation drift: err=%v calls=%d/%d/%d writes=%d opens=%d closed=%t trace=%v",
						err, starts, waits, releases, channel.writes, manualOpens, j.closed, rootFiles.trace)
				}
				if reservationPoint == "work" {
					if j.work != nil || !os.IsNotExist(stageErr) || channel.closeCount != 0 {
						t.Fatal("created workspace after reservation drift")
					}
				} else if stageErr != nil || j.work == nil || j.work.closed || len(entries) != len(j.work.created) ||
					channel.closeCount != 1 || !j.temporary[0].attempted || !j.temporary[1].attempted {
					t.Fatal("lost staged workspace or failed to retire endpoints")
				}
				if (reservationPoint == "request" || reservationPoint == "launch") && (!j.uncertain || j.charged == 0) {
					t.Fatal("refunded unresolved worker setup")
				}
			}
			if manifestFault {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if !manifestChanged || err != ErrInput || waits != 1 || releases != 1 || !j.closed || !os.IsNotExist(stageErr) ||
					strings.Join(rootFiles.trace, ",") != "Updating,Clean" || s.state.Failure != "source-rejected" {
					t.Fatalf("sealed manifest drift: changed=%t err=%v writes=%v closed=%t stage=%v", manifestChanged, err, rootFiles.trace, j.closed, stageErr)
				}
			}
			if completion {
				if (filtering.ContextErr(ctx) == nil) != drift || err != ErrUnavailable || s.pendingCurrent() == drift ||
					!rootFiles.lockHeld || s.state.Phase != "Pending" ||
					!native.received || native.calls != 1 || waits != 1 || releases != 1 ||
					strings.Join(rootFiles.trace, ",") != "Updating,Pending" {
					t.Fatalf("uncertain completion: err=%v native=%d writes=%v", err, native.calls, rootFiles.trace)
				}
				dir := filepath.Join(base, "work-8")
				if fault == "apply-return" || drift {
					entries, err := os.ReadDir(dir)
					if err != nil || j.closed || j.work.closed || len(entries) != len(j.work.created) || len(entries) == 0 {
						t.Fatal("resolver return lost the owned workspace")
					}
				} else if _, err := os.Stat(dir); !os.IsNotExist(err) || !j.closed || j.uncertain || !j.work.baseCloseTried {
					t.Fatal("interrupted cleanup did not finish disposal")
				}
			}
			cleanRejection := workspace && point != "handoff" && (change == "used" || change == "unused" || change == "timestamp")
			if workspace {
				if point == "input" && (manualOpens != 0 || j.work.manualNext.file != nil || j.work.catalog.file != nil || j.work.rpz.file != nil) {
					t.Error("unexpected workspace member reached protected inputs or compiler outputs")
				}
				if !changedWorkspace || waits != 1 || releases != 1 || channel.closeCount != 1 || native.received ||
					(j.work.sealed == nil) != (point == "input" || point == "seal") {
					t.Errorf("workspace drift: changed=%t sealed=%t readers=%t writes=%v", changedWorkspace, j.work.sealed != nil, native.received, rootFiles.trace)
				}
				dir := filepath.Join(base, "work-8")
				if cleanRejection {
					if _, stageErr := os.Stat(dir); !os.IsNotExist(stageErr) || err != ErrInput || !j.closed ||
						s.state.Failure != "source-rejected" || strings.Join(rootFiles.trace, ",") != "Updating,Clean" {
						t.Errorf("owned run rejection: err=%v writes=%v stage=%v", err, rootFiles.trace, stageErr)
					}
				} else {
					phase, writes, calls := "Updating", "Updating", 0
					if point == "handoff" {
						phase, writes, calls = "Pending", "Updating,Pending", 1
					}
					if err != ErrUnavailable || s.state.Phase != phase || strings.Join(rootFiles.trace, ",") != writes ||
						native.calls != calls || j.closed != (point != "handoff") || !rootFiles.lockHeld {
						t.Errorf("workspace ownership: err=%v writes=%v calls=%d closed=%t", err, rootFiles.trace, native.calls, j.closed)
					}
					for name := range j.work.created {
						if _, e := os.Lstat(filepath.Join(dir, name)); e != nil {
							t.Error("lost staging member", name, e)
						}
					}
					if change == "extra" {
						if data, e := os.ReadFile(filepath.Join(dir, "unexpected")); e != nil || string(data) != "unowned" {
							t.Error("unexpected file was removed or changed")
						}
					}
				}
			}
			if ledgerFault {
				phase, calls := "Updating", 0
				if fault == "complete-sync" {
					phase, calls = "Pending", 1
				}
				if err != ErrUnavailable || s.disk.outcome != checkpointCommitUnknown || s.state.Phase != phase ||
					native.calls != calls || !j.closed || waits != 1 || releases != 1 {
					t.Fatalf("manual ledger failure: err=%v phase=%s calls=%d closed=%t waits=%d releases=%d", err, s.state.Phase, native.calls, j.closed, waits, releases)
				}
			}
			if fault == "reply-error" {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if err != ErrInput || waits != 1 || releases != 1 || channel.closeCount != 1 ||
					!j.closed || manualOpens != 0 || native.calls != 0 || !os.IsNotExist(stageErr) ||
					strings.Join(rootFiles.trace, ",") != "Updating,Clean" {
					t.Fatalf("failed reply: err=%v writes=%v native=%d waits=%d releases=%d closes=%d", err, rootFiles.trace, native.calls, waits, releases, channel.closeCount)
				}
				if !manualMode && s.state.Failure != "source-rejected" {
					t.Fatal("failed feed reply lost the rejection record")
				}
			}
			if catalogFault || fault == "staged-rules" {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if err != ErrInput || !released || !j.closed || j.work.sealed != nil || native.calls != 0 || rpzSyncs != 0 ||
					rootFiles.lockHeld || !os.IsNotExist(stageErr) || strings.Join(rootFiles.trace, ",") != "Updating,Clean" {
					t.Fatalf("inconsistent manual inputs: err=%v writes=%v native=%d stage=%v", err, rootFiles.trace, native.calls, stageErr)
				}
				if fault == "staged-rules" && (!changedRules || j.work.catalog.file == nil || j.work.rpz.file == nil) {
					t.Fatal("staged substitution did not reach the compiler")
				}
				if catalogFault && (j.work.catalog.file != nil || j.work.rpz.file != nil) {
					t.Fatal("created candidate outputs before validating the acknowledged policy")
				}
				for path, want := range map[string]string{manual: s.state.AckManual, filepath.Join(base, "filter.catalog"): s.state.Catalog.SHA256} {
					data, readErr := os.ReadFile(path)
					if readErr != nil || publisherDigest(data) != want {
						t.Fatal("rejection changed an acknowledged file")
					}
				}
			}
			if compileCanceled {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if ctx.Err() == nil || err != ErrInput || native.calls != 0 || rootFiles.lockHeld ||
					s.state.Phase != "Clean" || !os.IsNotExist(stageErr) {
					t.Fatalf("canceled compilation lost the pre-effect cleanup path: err=%v phase=%s stage=%v", err, s.state.Phase, stageErr)
				}
				if rpzSyncs != 0 || j.work.sealed != nil || manualMode && j.work.currentCatalog.file != nil {
					t.Errorf("canceled compilation advanced into further sync or catalog work")
				}
			}
			if retireFault {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if kills != 1 || channel.closeCount != 1 || native.calls != 0 || manualOpens != 0 {
					t.Errorf("retirement limits were not honored: stops=%d closes=%d native=%d manual=%d",
						kills, channel.closeCount, native.calls, manualOpens)
				}
				if fault == "retire-unknown" {
					if err != ErrUnavailable || releases != 0 || j.closed || j.charged == 0 ||
						!rootFiles.lockHeld || s.state.Phase != "Updating" || stageErr != nil {
						t.Fatal("unknown retirement lost its owner or stage")
					}
				} else if err != ErrInput || releases != 1 || !j.closed || j.charged != 0 ||
					rootFiles.lockHeld || s.state.Phase != "Clean" || !os.IsNotExist(stageErr) {
					t.Errorf("known expired retirement retained its stage or accepted output: err=%v phase=%s releases=%d closed=%t stage=%v",
						err, s.state.Phase, releases, j.closed, stageErr)
				}
			}
			if exchangeCanceled || postlaunchCanceled || fault == "reply-header" {
				if fault == "reply-header" && (reads != 1 || channel.Len() == 0) {
					t.Errorf("consumed payload after header interruption: reads=%d remaining=%d", reads, channel.Len())
				}
				if postlaunchCanceled && channel.writes != 0 {
					t.Errorf("postlaunch cancellation sent a worker request")
				}
				if exchangeCanceled && (!interrupted || !channel.deadline.Before(callerDeadline)) {
					t.Errorf("canceled worker exchange stayed blocked at the original deadline")
				}
				if err != ErrInput || starts != 1 || waits != 1 || releases != 1 || channel.closeCount != 1 ||
					native.calls != 0 || !j.closed || rootFiles.lockHeld || j.charged != 0 {
					t.Fatalf("canceled exchange lost terminal cleanup: err=%v starts=%d waits=%d releases=%d closes=%d",
						err, starts, waits, releases, channel.closeCount)
				}
			}
			if fault == "channel-deadline" && !channel.deadline.Equal(callerDeadline) {
				t.Errorf("private channel missed earlier caller deadline: got %v, want %v", channel.deadline, callerDeadline)
			}
			if setupCanceled {
				_, stageErr := os.Stat(filepath.Join(base, "work-8"))
				if ctx.Err() == nil && time.Now().Before(callerDeadline) || starts != 0 || waits != 0 || releases != 0 || channel.closeCount != 1 || native.calls != 0 {
					t.Errorf("canceled channel setup advanced: starts=%d waits=%d releases=%d closes=%d native=%d",
						starts, waits, releases, channel.closeCount, native.calls)
				}
				if fault == "setup-cancel-close" {
					if err != ErrUnavailable || !j.uncertain || j.closed || j.charged == 0 ||
						!rootFiles.lockHeld || s.state.Phase != "Updating" || stageErr != nil {
						t.Fatal("uncertain channel cleanup lost the staged owner")
					}
				} else if err != ErrInput || !j.closed || rootFiles.lockHeld || s.state.Phase != "Clean" ||
					j.charged != 0 || !os.IsNotExist(stageErr) {
					t.Fatal("known unlaunched channel cleanup did not return to Clean")
				}
			}
			if manualMode && j.work != nil && (manualRunFiles != 0 || len(j.work.readers) != 0 || len(j.work.writers) != 0) {
				t.Errorf("manual workspace allocated feed endpoints: files=%d readers=%d writers=%d",
					manualRunFiles, len(j.work.readers), len(j.work.writers))
			}
			if fault == "prelaunch-cancel" {
				_, statErr := os.Stat(filepath.Join(base, "work-8"))
				if ctx.Err() == nil || err != ErrInput || starts != 0 || waits != 0 || releases != 0 ||
					j.osChild != nil || native.calls != 0 || j.charged != 0 || !j.closed || !os.IsNotExist(statErr) {
					t.Errorf("canceled workspace reached launch or was retained: err=%v starts=%d waits=%d releases=%d closed=%t stage=%v",
						err, starts, waits, releases, j.closed, statErr)
				}
			}
			if runFault {
				if strings.HasPrefix(fault, "run-retired-") && !retiredDrift {
					t.Fatal("run drift fixture did not reach retirement")
				}
				if err != ErrInput || manualOpens != 0 || !released || !j.closed {
					t.Fatalf("run handoff crossed the manual-input boundary: err=%v opened=%d released=%t closed=%t", err, manualOpens, released, j.closed)
				}
			}
			if manualMode && success {
				rules := ""
				triggers := "alias.ads.example CNAME .\ntarget.ads.example CNAME .\n"
				switch fault {
				case "block":
					rules = "alias.ads.example.\tblock\n"
				case "except":
					rules = "alias.ads.example.\texcept\ntarget.ads.example.\texcept\n"
					triggers = ""
				case "only-remove":
					triggers = "target.ads.example CNAME .\n"
				}
				nextRPZ := strings.Replace(filterGenerationSeven, "( 7 ", "( 8 ", 1) + triggers
				if s.state.AckManual != publisherDigest([]byte(rules)) || s.state.RPZ.SHA256 != publisherDigest([]byte(nextRPZ)) ||
					native.calls != 1 || manualOpens != 1 {
					t.Fatalf("wrong manual result: err=%v native=%d opens=%d", err, native.calls, manualOpens)
				}
			}
			if manualMode {
				if _, e = j.input.Stat(); e != nil {
					t.Fatal("P closed borrowed operator input")
				}
				_ = j.input.Close()
			}
			if cell.retained.Load() != inv || inv.job != j {
				t.Fatal("originalinvocationnotstronglyretained")
			}
			if _, e := cell.start(s, install, q, native, time.Now().Add(time.Minute), 100001); !errors.Is(e, ErrUnavailable) {
				t.Fatal("invocationcellreused")
			}
			if kills > 1 || starts > 1 || releases > 1 || !retireFault && (kills != 0 || waits > 1) {
				t.Fatal("duplicate/foreignprocessaction")
			}
			if success {
				if err != nil || s.state.Phase != "Clean" || s.state.AckGeneration != 8 || j.charged != 0 || rootFiles.lockHeld || !j.closed {
					t.Fatalf("actualfactoryfailed:%v", err)
				}
				if _, e = os.Stat(filepath.Join(base, "work-8")); !os.IsNotExist(e) {
					t.Fatal("ownedstagingnotreclaimed")
				}
			} else {
				if err == nil || s.state.AckGeneration != 7 {
					t.Fatal("failurepublished")
				}
				if manifestFault || fault == "source" || fault == "binding" || fault == "readback" || fault == "prelaunch-cancel" || fault == "workspace-cancel" ||
					catalogFault || fault == "staged-rules" || fault == "reply-error" || fault == "reply-header" ||
					fault == "setup-cancel" || runFault || cleanRejection || exchangeCanceled || postlaunchCanceled || compileCanceled || retireFault && fault != "retire-unknown" {
					if s.state.Phase != "Clean" || rootFiles.lockHeld || native.calls != 0 {
						t.Fatal("knownrejectionlostlastgood")
					}
				} else if !rootFiles.lockHeld || s.ready() {
					t.Fatal("uncertaintylostownership")
				}
				if fault == "wait" || fault == "release" || fault == "close" || fault == "start" {
					if j.charged == 0 {
						t.Fatal("unknownkernel/FDproofrefunded")
					}
				}
			}
			// These are test-owned duplicate fixtures, never real F descriptors or
			// reclamation evidence. Source reservations/retained state stay unchanged.
			for _, f := range childFiles {
				_ = f.Close()
			}
			if manualMode {
				var durable filterState
				if e := json.Unmarshal(rootFiles.nodes[filterNames()[8]].data, &durable); e != nil {
					t.Fatal(e)
				}
				if len(durable.Sources) != 1 || durable.Sources[0] != receipt {
					t.Fatal("manual update changed the acknowledged feed receipt")
				}
				if durable.LastAttempt != 90000 || durable.LastSuccess != 4000 || durable.Failure != feedFailure {
					t.Fatalf("manual update changed feed health: attempt=%d success=%d failure=%q, expected failure %q",
						durable.LastAttempt, durable.LastSuccess, durable.Failure, feedFailure)
				}
			}
		})
	}
}

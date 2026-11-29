// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Reuses the actual retained file fixture; only root-role metadata and inherited
// fd3 provenance/CLOEXEC are projected. Never dup into or change host fd3.
type factoryInstallFixture struct {
	*publicationFiles
	lease int
}

func (f *factoryInstallFixture) lstat(n string) (verifierFacts, error) {
	v, e := f.publicationFiles.lstat(n)
	if n == publisherInstallLock {
		v.uid = 0
	}
	return v, e
}
func (f *factoryInstallFixture) fstat(fd int) (verifierFacts, error) {
	if fd == 3 {
		fd = f.lease
	}
	v, e := f.publicationFiles.fstat(fd)
	if fd == f.lease {
		v.uid = 0
	}
	return v, e
}
func (f *factoryInstallFixture) installCloexec(fd int) error {
	if fd != 3 {
		return ErrUnavailable
	}
	return nil
}
func (f *factoryInstallFixture) installLock(int, bool) error {
	panic("P must not reacquire inherited lease")
}
func newFactoryInstallation(t *testing.T, f *publicationFiles) *publisherInstallation {
	t.Helper()
	// Prepare the fixture-only scratch namespace before freezing installation
	// ancestry. APFS link counts include content changes; do not weaken the
	// target identity rule merely to create later intercepted stdin/null handles.
	if err := os.MkdirAll(f.path("/runtime-fixtures"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path(publisherInstallLock), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := f.open(publisherInstallLock, false)
	if err != nil || fd == 3 {
		t.Fatal("fixture inherited descriptor", err)
	}
	w, err := acceptPublisherInstallation(&factoryInstallFixture{f, fd}, &entryQualificationFixture{})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestPublisherInstalledFactoryUsesOneHeldLedger(t *testing.T) {
	for _, fault := range []string{"success", "protocol-read", "ambiguous-start", "child-close", "output-short", "output-full-error", "output-panic", "output-nil"} {
		t.Run(fault, func(t *testing.T) { publisherFactoryTransaction(t, fault) })
	}
}
func publisherFactoryTransaction(t *testing.T, fault string) {
	outputFault := ""
	if strings.HasPrefix(fault, "output-") {
		outputFault, fault = fault, "success"
	}
	mf, rf, b, _, _, p := newPublicationFixture(t)
	base := installSyntheticPublisherExecutables(t, mf, rf, p)
	native, ops, zone := newPublisherNativeFixture(t, mf)
	_ = native
	w := newFactoryInstallation(t, rf)
	root, err := openPublisherStore(rf, true)
	if err != nil {
		t.Fatal(err)
	}
	locks := rf.calls["lock"]
	base.policy = root.policy
	raw := publicPattern("ascending")
	input := publisherRetainedInput(t, mf, base64.RawURLEncoding.EncodeToString(raw[:])+"\n"+reviewCandidate)
	i, err := wirePublisherInvocation(root, w, base, &publisherSettlementFixture{}, input, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal("factory", err)
	}
	if i.root != root || i.profile.root != root || i.launcher.root != root || i.control.root != root || i.native.root != root || i.launcher.policy != root.policy || i.control.policy != root.policy || i.launcher.profile != i.profile || i.control.profile != i.profile {
		t.Fatal("factory did not share actual root/policy/lifetime")
	}
	if _, ok := i.launcher.backend.(publisherOSProcessBackend); !ok {
		t.Fatal("factory installed a synthetic backend")
	}
	// Substitute only existing fixture namespaces and native process/DNS effects.
	i.management = mf
	i.launcher.files = rf
	i.native.files = zone
	i.native.owned = ops
	var childInvocation *publisherManagementInvocation
	var childStartup publisherManagementStartup
	backend := i.launcher.backend.(publisherOSProcessBackend)
	var stream publisherPipe
	var endpoint *publisherDeadlineFixture
	done := make(chan error, 1)
	joined := make(chan struct{})
	childStarted := false
	t.Cleanup(func() {
		// Release every fixture protocol edge before joining, including a fatal
		// assertion in the parent. These are in-memory pipes, never host fd3.
		if stream.r != nil {
			_ = stream.r.Close()
		}
		if stream.w != nil {
			_ = stream.w.Close()
		}
		if endpoint != nil && endpoint.closes == 0 {
			_ = endpoint.Close()
		}
		if childStarted {
			select {
			case <-joined:
			case <-time.After(2 * time.Second):
				t.Error("owned management fixture did not join")
			}
		}
	})
	releases := 0
	backend.calls = &publisherOSCalls{
		openNull: func() (*os.File, error) { return publisherRetainedInput(t, mf, ""), nil },
		pair: func() (publisherDeadlineChannel, *os.File, error) {
			ar, aw := io.Pipe()
			br, bw := io.Pipe()
			stream = publisherPipe{ar, bw}
			endpoint = &publisherDeadlineFixture{publisherPipeFixture: publisherPipeFixture{publisherPipe: publisherPipe{br, aw}}}
			if fault == "protocol-read" {
				endpoint.readErr = ErrUnavailable
			}
			return endpoint, publisherRetainedInput(t, mf, "unexecuted fd3 token"), nil
		},
		start: func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
			if path != publisherEntryPath || len(argv) != 2 || argv[1] != "management" || len(attr.Files) != 4 || attr.Files[0] != input || attr.Sys.Credential.Uid != p.UID || attr.Sys.Credential.Gid != p.GID || !endpoint.until.Equal(backend.deadline) {
				t.Fatal("fixed inherited launch/deadline")
			}
			binding := publisherBinding{root.state.Epoch, root.state.Policy, root.state.Incarnation, revisionOf(root.state.Catalog)}
			qualification := &managementQualificationFixture{input: attr.Files[0], policy: *root.policy, binding: binding}
			source := publisherManagementSource{target: "openbsd", files: mf, bootstrap: func() (*Bootstrap, error) { return b, nil }, raw: &publisherManagementRawCalls{
				cloexec: func(fd int) error {
					if fd != 3 {
						t.Error("child fd changed")
					}
					return nil
				},
				read: func(fd int, p []byte) (int, error) {
					if fd != 3 {
						t.Error("child fd changed")
					}
					return stream.Read(p)
				},
				write: func(fd int, p []byte) (int, error) {
					if fd != 3 {
						t.Error("child fd changed")
					}
					return stream.Write(p)
				},
				close: func(fd int) error {
					if fd != 3 {
						t.Error("child fd changed")
					}
					a := stream.r.Close()
					z := stream.w.Close()
					if a != nil || z != nil {
						return ErrUnavailable
					}
					if fault == "child-close" {
						return ErrUnavailable
					}
					return nil
				},
			}}
			childStarted = true
			go func() {
				defer close(joined)
				var err error
				childInvocation, err = childStartup.prepare(context.Background(), qualification, attr.Files[0], source)
				if err == nil {
					err = childInvocation.run(context.Background())
				}
				done <- err
			}()
			if fault == "ambiguous-start" {
				return &os.Process{Pid: 12345}, ErrUnavailable
			}
			return &os.Process{Pid: 12345}, nil
		},
		wait4: func(pid int, s *syscall.WaitStatus, flags int, _ *syscall.Rusage) (int, error) {
			if pid != 12345 || flags != syscall.WNOHANG {
				t.Fatal("exact kernel boundary")
			}
			select {
			case err := <-done:
				if err != nil {
					*s = 1 << 8
				}
				return pid, nil
			default:
				return 0, nil
			}
		},
		kill: func(*os.Process) error {
			if fault == "success" {
				t.Error("successful workflow requested stop")
			}
			return nil // Intercepted request; closing the paired pipes joins M.
		},
		release: func(p *os.Process) error { releases++; p.Pid = -1; return nil },
	}
	i.launcher.backend = backend
	var output bytes.Buffer
	writes := 0
	var writer io.Writer = publisherOutcomeWriterFunc(func(p []byte) (int, error) {
		writes++
		if outputFault == "output-panic" {
			panic("fixture-only output detail")
		}
		if outputFault == "output-short" {
			return output.Write(p[:len(p)-1])
		}
		n, e := output.Write(p)
		if outputFault == "output-full-error" {
			return n, ErrUnavailable
		}
		return n, e
	})
	if outputFault == "output-nil" {
		writer = nil
	}
	err = i.run(writer)
	if outputFault == "output-nil" {
		if err == nil || writes != 0 || childInvocation != nil || root.state.Epoch != 3 || root.state.Phase != "Clean" || root.disk.held[7] >= 0 || i.profile.roles.used != 0 {
			t.Fatal("nil output started effects or lost known pre-child cleanup", err)
		}
		if i.run(&output) == nil || output.Len() != 0 {
			t.Fatal("nil-output invocation reused")
		}
		return
	}
	select {
	case <-joined:
	case <-time.After(2 * time.Second):
		t.Fatal("management source did not finish")
	}
	if childInvocation == nil {
		t.Fatal("missing retained management invocation")
	}
	cell := &childInvocation.owner
	if fault == "child-close" {
		if err == nil || writes != 0 || root.state.Phase != "Observed" || ops.queries != 16 || !childInvocation.uncertain || childInvocation.firstFault != "Cleanup" || !cell.cleanupKnown() {
			t.Fatal("uncertain M channel close manufactured root success", err)
		}
		if _, err := input.Stat(); err != nil {
			t.Fatal("borrowed input closed")
		}
		if i.run(io.Discard) == nil {
			t.Fatal("failed invocation reused")
		}
		return
	}
	if fault != "success" {
		if err == nil || writes != 0 || root.state.Phase != "Busy" || root.disk.held[7] < 0 || releases != 1 || endpoint.closes != 1 || ops.queries != 0 || base.claims != 0 || fault == "protocol-read" && !cell.cleanupKnown() || fault == "ambiguous-start" && cell.attempted {
			t.Fatal("failed protocol lost recovery or owned cleanup", err)
		}
		if i.profile.roles.slots[0].released != (fault == "protocol-read") || i.profile.roles.poisoned != (fault == "ambiguous-start") {
			t.Fatal("uncertain start refunded or known failed cleanup lost")
		}
		if _, err := input.Stat(); err != nil {
			t.Fatal("borrowed input was closed")
		}
		if i.run(io.Discard) == nil {
			t.Fatal("failed invocation reused")
		}
		return
	}
	if (err == nil) != (outputFault == "") || writes != 1 {
		t.Fatal("held factory transaction", err)
	}
	if root.state.Phase != "Clean" || root.state.Serial != 42 || root.state.AckGeneration != 9 || ops.queries != 16 || rf.calls["lock"] != locks || base.claims != 0 || i.profile.roles.used != 1 || !i.profile.roles.slots[0].released || releases != 1 || endpoint.closes != 1 || !cell.cleanupKnown() {
		t.Fatal("factory failed actual completion or duplicated root writer")
	}
	if outputFault == "" {
		record, e := parsePublisherOutcomeRecord(output.Bytes())
		if e != nil || record.kind != "Applied" || record.epoch != 4 || record.policy != root.state.Policy || record.incarnation != root.state.Incarnation || record.checkpoint != publisherDigest(mustRead(t, rf.path(publisherNames()[8]))) {
			t.Fatal("actual invocation output did not bind the completed seal", e)
		}
	}
	beforeOutput := bytes.Clone(output.Bytes())
	if i.run(&output) == nil || !bytes.Equal(output.Bytes(), beforeOutput) {
		t.Fatal("invocation reused")
	}
	// Actual next/state creation and rename changed this directory's times.
	// Installation inode/role authority remains valid; own writes cannot deadlock it.
	if w.check() != nil {
		t.Fatal("own durable writes invalidated installation lease")
	}
}

type factoryCloseFixture struct{ *publicationFiles }

func (f factoryCloseFixture) close(fd int) error {
	name := f.held[fd]
	err := f.publicationFiles.close(fd)
	if err == nil && name == publisherNames()[8] {
		return ErrUnavailable
	}
	return err
}
func TestPublisherInstalledFactoryRefusesChangedAuthority(t *testing.T) {
	for _, fault := range []string{"missing-profile", "missing-settlement", "entry-window", "policy-copy", "policy-change", "profile", "epoch", "writer-identity", "close"} {
		t.Run(fault, func(t *testing.T) {
			_, rf, _, _, _, _ := newPublicationFixture(t)
			w := newFactoryInstallation(t, rf)
			root, err := openPublisherStore(rf, true)
			if err != nil {
				t.Fatal(err)
			}
			base := &publisherProfileFixture{policy: root.policy}
			var profile publisherInstalledQualification = base
			var settlement publisherReloadSettlement = &publisherSettlementFixture{}
			if fault == "missing-profile" {
				profile = nil
			}
			if fault == "missing-settlement" {
				settlement = nil
			}
			if fault == "entry-window" {
				w.ready = false
			}
			if fault == "close" {
				root.disk.files = factoryCloseFixture{rf}
				settlement = nil
			}
			i, err := wirePublisherInvocation(root, w, profile, settlement, strings.NewReader("synthetic"), time.Now().Add(time.Minute))
			if fault == "missing-profile" || fault == "missing-settlement" || fault == "entry-window" || fault == "close" {
				if err == nil || i.run(io.Discard) == nil {
					t.Fatal("missing authority admitted")
				}
				if fault == "close" && (!root.disk.uncertain || root.disk.held[7] < 0) {
					t.Fatal("unknown reader close refunded root lock")
				}
				if fault != "close" && root.disk.held[7] >= 0 {
					t.Fatal("known pre-child failure retained root lock")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "policy-copy":
				copy := *root.policy
				root.policy = &copy
			case "policy-change":
				root.policy.Reference = "changed"
			case "profile":
				root.enrollment.Profile = strings.Repeat("c", 64)
			case "epoch":
				root.state.Epoch += 2
			case "writer-identity":
				root.disk.facts[7].inode++
			}
			if i.profile.admission(root.policy) == nil {
				t.Fatal("changed authority admitted")
			}
			if _, err := i.profile.claimProcess(publisherProcessSpec{}); err == nil || base.claims != 0 {
				t.Fatal("changed authority claimed a process")
			}
			if _, err := i.profile.executableDigest(publisherEntryPath); err == nil {
				t.Fatal("changed authority looked up executable")
			}
			root.closeInputs()
			root.disk.closeLock()
		})
	}
	if _, err := prepareInstalledPublisher(nil, nil, nil, os.Stdin, time.Now().Add(time.Minute)); err != ErrNativeQualification {
		t.Fatal("missing native qualification did not refuse")
	}
}

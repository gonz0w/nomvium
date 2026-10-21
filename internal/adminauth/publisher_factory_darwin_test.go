// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"encoding/base64"
	"io"
	"os"
	"strings"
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
	input := strings.NewReader(base64.RawURLEncoding.EncodeToString(raw[:]) + "\n" + reviewCandidate)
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
	var cell recordOwnerCell
	backend := &publisherBackendFixture{}
	backend.onStart = func(spec publisherProcessSpec) (*publisherProcessFixture, *publisherPipeFixture) {
		binding := publisherBinding{root.state.Epoch, root.state.Policy, root.state.Incarnation, revisionOf(root.state.Catalog)}
		ar, aw := io.Pipe()
		br, bw := io.Pipe()
		process := &publisherProcessFixture{done: make(chan error, 1), known: true}
		pair := &publisherPipeFixture{publisherPipe: publisherPipe{br, aw}}
		go func() {
			err := runPairedRecordStream(b, &cell, mf, spec.input, publisherPipe{ar, bw}, binding)
			_ = ar.Close()
			_ = bw.Close()
			process.done <- err
		}()
		return process, pair
	}
	i.launcher.backend = backend
	if err := i.run(); err != nil {
		t.Fatal("held factory transaction", err)
	}
	if root.state.Phase != "Clean" || root.state.Serial != 42 || root.state.AckGeneration != 9 || ops.queries != 16 || rf.calls["lock"] != locks || base.claims != 1 || !cell.cleanupKnown() {
		t.Fatal("factory failed actual completion or duplicated root writer")
	}
	if i.run() == nil {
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
			var profile publisherInstalledProfile = base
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
				if err == nil || i.run() == nil {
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
			if _, err := i.profile.claimProcess(); err == nil || base.claims != 0 {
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

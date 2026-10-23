// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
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
	envelope filterResourceEnvelope
	fail     bool
}

func (q *filterQualificationFixture) admission(*filterStore, *publisherInstallation) error {
	if q.fail {
		return ErrNativeQualification
	}
	return nil
}
func (q *filterQualificationFixture) resourceEnvelope() (filterResourceEnvelope, error) {
	return q.envelope, nil
}
func (q *filterQualificationFixture) executableDigest(path string) (string, error) {
	if path != filterUpdaterPath {
		return "", ErrInput
	}
	return strings.Repeat("d", 64), nil
}

type filterChannelFixture struct {
	bytes.Buffer
	consume    func([]byte) error
	closeCount int
	fault      string
}

func (c *filterChannelFixture) Write(b []byte) (int, error) {
	if e := c.consume(b); e != nil {
		return 0, e
	}
	return len(b), nil
}
func (c *filterChannelFixture) Close() error {
	c.closeCount++
	if c.closeCount != 1 {
		panic("repeated privatechannel close")
	}
	if c.fault == "close" {
		return ErrUnavailable
	}
	return nil
}
func (c *filterChannelFixture) SetDeadline(t time.Time) error {
	if t.IsZero() {
		return ErrInput
	}
	return nil
}

func TestFilterActualFactoryInterception(t *testing.T) {
	for _, fault := range []string{"none", "source", "binding", "start", "wait", "release", "close", "sync", "readback", "native"} {
		t.Run(fault, func(t *testing.T) {
			s, rootFiles := newFilterStoreFixture(t)
			// New retained fixture directory and bounded file handles only. All
			// process/socket/wait/signal/limit/security boundaries are intercepted.
			base, e := os.MkdirTemp(filepath.Join("..", "..", ".tools"), "filter-owned-")
			if e != nil {
				t.Fatal(e)
			}
			manual := filepath.Join(base, "manual")
			if e = os.WriteFile(manual, []byte("alias.ads.example.\texcept\n"), 0o600); e != nil {
				t.Fatal(e)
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
			s.disk.facts[6] = facts
			install, err := acceptPublisherInstallation(newInstallFixture(), &entryQualificationFixture{})
			if err != nil {
				t.Fatal(err)
			}
			bound := publisherRoleBound{data: 4096, stack: 4096, nofile: 64, other: 4096, entry: 12288}
			q := &filterQualificationFixture{envelope: filterResourceEnvelope{p: bound, updater: bound, helper: bound, fixed: publisherFixedResources{resolver: 4096, authority: 4096, owner: 4096}}}
			native := &filterNativeFixture{fault: fault == "native"}
			var cell filterInvocationCell
			inv, err := cell.start(s, install, q, native, time.Now().Add(time.Minute), 100000)
			if err != nil {
				t.Fatal(err)
			}
			j := inv.job
			j.workCalls = &filterWorkCalls{openBase: func() (*os.Root, error) { return os.OpenRoot(base) }, openManual: func() (*os.File, error) { return os.OpenFile(manual, os.O_RDONLY, 0) }, manualStat: func() (os.FileInfo, error) { return os.Lstat(manual) }, facts: project, sync: func(f *os.File) error {
				if fault == "sync" {
					return ErrUnavailable
				}
				if fault == "readback" && filepath.Base(f.Name()) == "rpz" {
					_, _ = f.WriteAt([]byte("!"), 0)
				}
				return nil // Native fsync is not executed or qualified by this fixture.
			}}
			channel := &filterChannelFixture{fault: fault}
			var childFiles []*os.File
			channel.consume = func(b []byte) error {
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
			j.calls = &publisherOSCalls{openNull: func() (*os.File, error) { return fresh("null-") }, pair: func() (publisherDeadlineChannel, *os.File, error) { f, e := fresh("channel-"); return channel, f, e }, start: func(path string, args []string, a *os.ProcAttr) (*os.Process, error) {
				starts++
				if path != publisherEntryPath || len(args) != 2 || args[1] != "feed-updater" || len(a.Files) != 12 || a.Files[0] != a.Files[1] || a.Files[1] != a.Files[2] || a.Sys.Credential.Uid != s.policy.UpdaterUID {
					t.Fatal("wrong fixedF launch")
				}
				if fault == "start" {
					return nil, ErrUnavailable
				}
				for i := 4; i < 12; i++ {
					fd, e := syscall.Dup(int(a.Files[i].Fd()))
					if e != nil {
						return nil, e
					}
					childFiles = append(childFiles, os.NewFile(uintptr(fd), "fixture-F-writer"))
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
				return nil
			}}
			err = inv.run(context.Background())
			if cell.retained.Load() != inv || inv.job != j {
				t.Fatal("originalinvocationnotstronglyretained")
			}
			if _, e := cell.start(s, install, q, native, time.Now().Add(time.Minute), 100001); !errors.Is(e, ErrUnavailable) {
				t.Fatal("invocationcellreused")
			}
			if kills != 0 || starts > 1 || waits > 1 || releases > 1 {
				t.Fatal("duplicate/foreignprocessaction")
			}
			if fault == "none" {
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
				if fault == "source" || fault == "binding" || fault == "readback" {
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
		})
	}
}

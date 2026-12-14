// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type filterSettlementFixture struct {
	calls int
	fail  bool
	after func() error
}

func (*filterSettlementFixture) admission(*filterStore) error { return nil }
func (q *filterSettlementFixture) settle(context.Context, filterPlan) ([32]byte, error) {
	q.calls++
	if q.fail {
		return [32]byte{}, ErrUnavailable
	}
	if q.after != nil {
		if err := q.after(); err != nil {
			return [32]byte{}, err
		}
	}
	return [32]byte{9}, nil
}

type filterResolverCopyFixture struct {
	*filterJobFixture
	cancel context.CancelFunc
	extra  *strings.Reader
}

type filterManualWithTail struct {
	io.Reader
	size int64
}

func (r filterManualWithTail) Size() int64 { return r.size }

func (j filterResolverCopyFixture) artifacts(c filtering.Candidate) (io.Reader, io.Reader, filterManualReader, error) {
	catalog, rpz, manual, err := j.filterJobFixture.artifacts(c)
	if err != nil {
		return nil, nil, nil, err
	}
	if j.extra != nil {
		switch j.fault {
		case "extra-catalog":
			catalog = io.MultiReader(catalog, j.extra)
		case "extra-manual":
			manual = filterManualWithTail{io.MultiReader(manual, j.extra), manual.Size()}
		case "extra-rpz":
			rpz = io.MultiReader(rpz, j.extra)
		}
		return catalog, rpz, manual, nil
	}
	return filterCancelAfterRead{catalog, j.cancel}, rpz, manual, nil
}

type filterCancelAfterRead struct {
	io.Reader
	cancel context.CancelFunc
}

func (r filterCancelAfterRead) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.cancel()
	return n, err
}

func TestFilterReopenedPendingCannotApply(t *testing.T) {
	s, disk := newFilterStoreFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	job := &filterJobFixture{store: s}
	if runFilterRefresh(ctx, s, job, &filterNativeFixture{fault: true}, 100000) == nil || s.state.Phase != "Pending" {
		t.Fatal("expected an unresolved publication")
	}
	// Simulate loss of the original process in the in-memory file fixture.
	s.disk.closeLock()
	reopened, err := openFilterStore(disk)
	if err != nil || reopened.ready() {
		t.Fatalf("invalid recovery fixture: %v", err)
	}
	defer reopened.disk.closeLock()
	n := &filterResolverNative{root: reopened, settlement: &filterSettlementFixture{}, calls: &filterResolverCalls{
		openRoot: func(string) (*os.Root, error) {
			t.Fatal("reopened evidence reached resolver files")
			return nil, ErrUnavailable
		},
	}}
	plan := filterPlan{owner: reopened, candidate: *reopened.state.Pending, artifacts: job}
	if _, err := n.apply(ctx, plan); err != ErrNativeQualification {
		t.Fatalf("reopened publication reached artifact handoff: %v", err)
	}
}

func TestFilterActualResolverFiles(t *testing.T) {
	for _, fault := range []string{"none", "rotate-twice", "restrictive-create", "current-drift", "config-drift",
		"staged-readback", "staged-after-readback", "staged-directory-drift", "staged-config-drift", "settlement",
		"prior-drift", "late-prior-drift", "late-backup-appearance", "rotation-drift", "rotation-backup-drift", "rotation-directory-drift",
		"mid-rotation-current", "mid-rotation-stage", "mid-rotation-backup", "mid-rotation-config", "mid-rotation-canceled",
		"staged-rpz-replaced", "late-rpz-stage", "late-rpz-backup", "mid-rotation-rpz-stage",
		"late-prior-rpz", "installed-catalog", "installed-time", "installed-backup", "installed-next", "settlement-next",
		"resolver-cancel-copy", "resolver-cancel-sync", "resolver-cancel-readback",
		"extra-catalog", "extra-manual", "extra-rpz",
		"staged-ledger", "staged-policy", "staged-enrollment", "staged-next", "mid-rotation-ledger",
		"manual-root", "staged-parent", "mid-rotation-parent", "settlement-parent",
		"settlement-ledger", "settlement-memory", "settlement-lock",
		"settlement-drift", "settlement-backup-drift", "settlement-config-drift", "settlement-config-directory-drift"} {
		checkDeadline := strings.HasPrefix(fault, "resolver-cancel-") || fault == "mid-rotation-canceled"
		testFilterInterrupt(t, fault, checkDeadline, func(t *testing.T, ctx context.Context, cancel context.CancelFunc) {
			s, disk := newFilterStoreFixture(t)
			rotationDrift := strings.HasPrefix(fault, "rotation-")
			midRotation := strings.HasPrefix(fault, "mid-rotation-")
			afterCatalog := strings.HasPrefix(fault, "installed-")
			resolverCanceled := strings.HasPrefix(fault, "resolver-cancel-")
			excess := strings.HasPrefix(fault, "extra-")
			stageOwner := fault == "staged-ledger" || fault == "staged-policy" || fault == "staged-enrollment" || fault == "staged-next" || fault == "staged-parent"
			beforeRotation := fault == "manual-root" || fault == "staged-after-readback" || fault == "late-backup-appearance" ||
				fault == "staged-directory-drift" || fault == "staged-config-drift" || resolverCanceled ||
				stageOwner || excess || fault == "staged-rpz-replaced" || strings.HasPrefix(fault, "late-rpz-")
			latePrior := fault == "late-prior-drift" || fault == "late-prior-rpz"
			driftCase := strings.HasPrefix(fault, "settlement-") || rotationDrift || beforeRotation || midRotation || afterCatalog
			base := t.TempDir()
			var e error
			paths := map[string]string{filterNames()[6]: filepath.Join(base, "db"), filterNames()[2]: filepath.Join(base, "manual"), "/var/unbound/nomvium": filepath.Join(base, "rpz"), "/var/unbound/etc": filepath.Join(base, "config")}
			for _, p := range paths {
				if e = os.Mkdir(p, 0o700); e != nil {
					t.Fatal(e)
				}
			}
			currentCatalog := "NVFILTER2\nold.example.\t01\tfeed\n"
			currentRPZ := "old.example CNAME .\n"
			config := filtering.ResolverFragment
			for name, data := range map[string]string{filepath.Join(paths[filterNames()[6]], "filter.catalog"): currentCatalog, filepath.Join(paths[filterNames()[2]], "filter.manual"): "alias.ads.example.\texcept\n", filepath.Join(paths["/var/unbound/nomvium"], "filter.rpz"): currentRPZ, filepath.Join(paths["/var/unbound/etc"], "unbound.conf"): config} {
				mode := os.FileMode(0o600)
				if strings.HasSuffix(name, "filter.rpz") {
					mode = 0o644
				}
				if e = os.WriteFile(name, []byte(data), mode); e != nil {
					t.Fatal(e)
				}
			}
			s.policy.ResolverConfig = publisherDigest([]byte(config))
			pb, _ := json.Marshal(s.policy)
			s.policyHash = publisherDigest(pb)
			s.state.Policy = s.policyHash
			s.state.Catalog = filtering.Artifact{Bytes: int64(len(currentCatalog)), SHA256: publisherDigest([]byte(currentCatalog))}
			s.state.RPZ = filtering.Artifact{Bytes: int64(len(currentRPZ)), SHA256: publisherDigest([]byte(currentRPZ))}
			sb, _ := json.Marshal(s.state)
			eb, _ := json.Marshal(struct {
				Version     uint8  `json:"v"`
				Policy      string `json:"policy"`
				Incarnation string `json:"incarnation"`
				Profile     string `json:"profile"`
			}{1, s.policyHash, s.policy.Incarnation, s.policy.Profile})
			for name, data := range map[string][]byte{filterNames()[3]: pb, filterNames()[8]: sb, filterNames()[9]: eb} {
				disk.nodes[name].data = data
				disk.nodes[name].facts.size = int64(len(data))
			}
			s.enrollmentHash = publisherDigest(eb)
			s.disk.staged = bytes.Clone(sb)
			project := func(i os.FileInfo) (verifierFacts, error) {
				f, e := filterFileFacts(i)
				f.uid, f.gid = 0, 0
				if i.IsDir() {
					f.links = 2
				}
				return f, e
			}
			for _, index := range []int{2, 6} {
				name := filterNames()[index]
				info, err := os.Stat(paths[name])
				if err != nil {
					t.Fatal(err)
				}
				facts, err := project(info)
				if err != nil {
					t.Fatal(err)
				}
				disk.nodes[name].facts = facts
				s.disk.facts[index] = facts
			}
			if fault == "current-drift" {
				if e = os.WriteFile(filepath.Join(paths[filterNames()[6]], "filter.catalog"), []byte("bad"), 0o600); e != nil {
					t.Fatal(e)
				}
			}
			if fault == "config-drift" {
				if e = os.WriteFile(filepath.Join(paths["/var/unbound/etc"], "unbound.conf"), []byte("bad"), 0o600); e != nil {
					t.Fatal(e)
				}
			}
			drifted := false
			replaceOwnerFile := func(index int) {
				name := filterNames()[index]
				other := *disk.nodes[name]
				other.facts.inode += 10000 // Same contents, different object.
				disk.nodes[name] = &other
				drifted = true
			}
			disturb := func(path string) error {
				bytes, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				bytes[0] ^= 1
				info, err := os.Stat(path)
				if err != nil {
					return err
				}
				if err := os.WriteFile(path, bytes, info.Mode().Perm()); err != nil {
					return err
				}
				drifted = true
				return nil
			}
			configPath := filepath.Join(paths["/var/unbound/etc"], "unbound.conf")
			catalogPath := filepath.Join(paths[filterNames()[6]], "filter.catalog")
			manualPath := filepath.Join(paths[filterNames()[2]], "filter.manual")
			rpzPath := filepath.Join(paths["/var/unbound/nomvium"], "filter.rpz")
			replaceDirectory := func(path, name string) error {
				// Keep the original fixture directory held, then put the
				// same file bytes at the now different named directory.
				contents, err := os.ReadFile(filepath.Join(path, name))
				if err != nil {
					return err
				}
				info, err := os.Stat(filepath.Join(path, name))
				if err != nil {
					return err
				}
				if err := os.Rename(path, path+".held"); err != nil {
					return err
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(path, name), contents, info.Mode().Perm()); err != nil {
					return err
				}
				drifted = true
				return nil
			}
			const unverifiedBackup = "fixture backup changed after validation"
			const unexpectedCurrent = "unexpected file during rotation"
			cancelResolver := func() {
				drifted = true
				cancel()
			}
			armedBackup := ""
			rpzSynced := false
			nextObservations := 0
			fileSyncs, dirSyncs := 0, 0
			q := &filterSettlementFixture{fail: fault == "settlement"}
			if fault == "settlement-ledger" || fault == "settlement-memory" || fault == "settlement-lock" || fault == "settlement-parent" {
				q.after = func() error {
					switch fault {
					case "settlement-parent":
						replaceOwnerFile(1)
					case "settlement-ledger":
						replaceOwnerFile(8)
					case "settlement-lock":
						replaceOwnerFile(7)
					case "settlement-memory":
						s.state.Manifest.Sources[0].SHA256 = publisherDigest([]byte("different"))
						drifted = true
					}
					return nil
				}
			}
			if fault == "settlement-drift" {
				q.after = func() error { return disturb(catalogPath) }
			}
			if fault == "settlement-next" {
				q.after = func() error {
					drifted = true
					return os.WriteFile(rpzPath+".next", []byte(unexpectedCurrent), 0o644)
				}
			}
			if fault == "settlement-backup-drift" {
				q.after = func() error { return disturb(catalogPath + ".previous") }
			}
			if fault == "settlement-config-drift" {
				q.after = func() error { return disturb(configPath) }
			}
			if fault == "settlement-config-directory-drift" {
				q.after = func() error { return replaceDirectory(paths["/var/unbound/etc"], "unbound.conf") }
			}
			calls := &filterResolverCalls{openRoot: func(p string) (*os.Root, error) {
				if paths[p] == "" {
					t.Fatal("unexpected native path")
				}
				if fault == "manual-root" && p == filterNames()[2] {
					if err := replaceDirectory(paths[p], "filter.manual"); err != nil {
						t.Fatal(err)
					}
				}
				if armedBackup != "" && p == "/var/unbound/etc" {
					if e := os.WriteFile(armedBackup, []byte(unverifiedBackup), 0o600); e != nil {
						t.Fatal(e)
					}
				}
				return os.OpenRoot(paths[p])
			}, statPath: func(p string) (os.FileInfo, error) {
				if paths[p] == "" {
					t.Fatal("unexpected native directory path")
				}
				return os.Stat(paths[p])
			}, facts: func(info os.FileInfo) (verifierFacts, error) {
				facts, err := project(info)
				if rpzSynced && !drifted && info.Name() == "filter.catalog" {
					// The RPZ readback has finished. Change a later member
					// while checking the first one for rotation.
					if e := disturb(rpzPath + ".next"); e != nil {
						t.Fatal(e)
					}
				}
				if err == nil && (fault == "staged-after-readback" || resolverCanceled) && info.Name() == "filter.catalog.next" {
					nextObservations++
					if fault == "resolver-cancel-readback" && nextObservations == 2 {
						cancelResolver()
					}
					if fault == "staged-after-readback" && nextObservations == 4 {
						if e := disturb(catalogPath + ".next"); e != nil {
							t.Fatal(e)
						}
					}
				}
				return facts, err
			}, sync: func(f *os.File) error {
				if fault == "staged-rpz-replaced" && strings.HasSuffix(f.Name(), "filter.catalog.next") {
					if err := os.WriteFile(rpzPath+".replacement", []byte(currentRPZ), 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(rpzPath+".replacement", rpzPath); err != nil {
						t.Fatal(err)
					}
					drifted = true
				}
				if strings.HasSuffix(f.Name(), "filter.rpz.next") {
					switch fault {
					case "late-rpz-stage":
						rpzSynced = true
					case "late-rpz-backup":
						drifted = true
						return os.WriteFile(rpzPath+".previous", []byte(unverifiedBackup), 0o644)
					}
				}
				if afterCatalog && !drifted && filepath.Base(f.Name()) == "." {
					_, previous := os.Stat(catalogPath + ".previous")
					_, next := os.Lstat(catalogPath + ".next")
					if previous == nil && os.IsNotExist(next) {
						switch fault {
						case "installed-catalog":
							return disturb(catalogPath)
						case "installed-time":
							drifted = true
							past := time.Unix(1000, 0)
							if err := os.Chtimes(catalogPath, past, past); err != nil {
								t.Fatal(err)
							}
						case "installed-backup":
							return disturb(catalogPath + ".previous")
						case "installed-next":
							drifted = true
							return os.WriteFile(catalogPath+".next", []byte(unexpectedCurrent), 0o600)
						}
					}
				}
				if resolverCanceled && strings.HasSuffix(f.Name(), "filter.catalog.next") {
					fileSyncs++
					if fault == "resolver-cancel-sync" {
						cancelResolver()
					}
				}
				if resolverCanceled && filepath.Base(f.Name()) == "." {
					dirSyncs++
				}
				if midRotation && !drifted && filepath.Base(f.Name()) == "." {
					if _, err := os.Stat(catalogPath + ".previous"); err == nil {
						if _, err = os.Stat(catalogPath + ".next"); err == nil {
							drifted = true
							switch fault {
							case "mid-rotation-parent":
								replaceOwnerFile(5)
							case "mid-rotation-ledger":
								replaceOwnerFile(8)
							case "mid-rotation-current":
								return os.WriteFile(catalogPath, []byte(unexpectedCurrent), 0o600)
							case "mid-rotation-stage":
								return disturb(catalogPath + ".next")
							case "mid-rotation-rpz-stage":
								return disturb(rpzPath + ".next")
							case "mid-rotation-backup":
								return disturb(catalogPath + ".previous")
							case "mid-rotation-config":
								return disturb(configPath)
							case "mid-rotation-canceled":
								cancel()
							}
						}
					}
				}
				if stageOwner && strings.HasSuffix(f.Name(), "filter.catalog.next") {
					switch fault {
					case "staged-parent":
						replaceOwnerFile(4)
					case "staged-ledger":
						replaceOwnerFile(8)
					case "staged-policy":
						replaceOwnerFile(3)
					case "staged-enrollment":
						replaceOwnerFile(9)
					case "staged-next":
						disk.nodes[filterNext] = &filterNode{}
						drifted = true
					}
				}
				if fault == "staged-directory-drift" && strings.HasSuffix(f.Name(), "filter.catalog.next") {
					return replaceDirectory(paths["/var/unbound/nomvium"], "filter.rpz")
				}
				if fault == "staged-config-drift" && strings.HasSuffix(f.Name(), "filter.catalog.next") {
					return disturb(configPath)
				}
				if fault == "staged-readback" && strings.HasSuffix(f.Name(), "filter.rpz.next") {
					_, _ = f.WriteAt([]byte("!"), 0)
				}
				if fault == "late-backup-appearance" && strings.HasSuffix(f.Name(), "filter.rpz.next") {
					if e := os.WriteFile(catalogPath+".previous", []byte(unverifiedBackup), 0o600); e != nil {
						t.Fatal(e)
					}
					drifted = true
				}
				if rotationDrift && !drifted && filepath.Base(f.Name()) == "." {
					rpzDir := paths["/var/unbound/nomvium"]
					_, previous := os.Stat(filepath.Join(rpzDir, "filter.rpz.previous"))
					_, next := os.Stat(filepath.Join(rpzDir, "filter.rpz.next"))
					if previous == nil && os.IsNotExist(next) {
						if fault == "rotation-backup-drift" {
							return disturb(catalogPath + ".previous")
						}
						if fault == "rotation-directory-drift" {
							return replaceDirectory(rpzDir, "filter.rpz")
						}
						return disturb(catalogPath)
					}
				}
				return nil // Native durability is explicitly intercepted/unqualified.
			}}
			if fault == "restrictive-create" {
				calls.create = func(r *os.Root, name string, _ os.FileMode) (*os.File, error) {
					return r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
				}
			}
			n := &filterResolverNative{root: s, settlement: q, calls: calls}
			cleanupFixture := func(owner *filterResolverNative) {
				// These are handles on the test's temporary files.
				for i := range owner.targets {
					target := &owner.targets[i]
					if target.root == nil {
						continue
					}
					if !target.created.attempted {
						if err := target.created.close(); err != nil {
							t.Error(err)
						}
					}
					if err := target.dir.close(); err != nil {
						t.Error(err)
					}
					if err := target.root.Close(); err != nil {
						t.Error(err)
					}
				}
				if owner.configRoot != nil {
					if err := owner.configRoot.Close(); err != nil {
						t.Error(err)
					}
				}
			}
			j := &filterJobFixture{store: s}
			var job filterUpdateIO = j
			const suffixBytes = 65536
			var tail *strings.Reader
			if fault == "resolver-cancel-copy" {
				job = filterResolverCopyFixture{filterJobFixture: j, cancel: cancelResolver}
			}
			if excess {
				j.fault = fault
				tail = strings.NewReader(strings.Repeat("x", suffixBytes))
				job = filterResolverCopyFixture{filterJobFixture: j, extra: tail}
			}
			e = runFilterRefresh(ctx, s, job, n, 100000)
			if excess {
				drifted = tail.Len() != suffixBytes
			}
			if fault == "none" || fault == "prior-drift" || latePrior || fault == "restrictive-create" || fault == "rotate-twice" {
				if e != nil || s.state.AckGeneration != 8 || s.state.Previous == nil || s.state.Previous.Generation != 7 || q.calls != 1 {
					t.Fatalf("actual install failed %v", e)
				}
				for name, want := range map[string]string{filepath.Join(paths[filterNames()[6]], "filter.catalog.previous"): currentCatalog, filepath.Join(paths["/var/unbound/nomvium"], "filter.rpz.previous"): currentRPZ} {
					got, e := os.ReadFile(name)
					if e != nil || string(got) != want {
						t.Fatal("previous generation not durably retained")
					}
				}
				for _, r := range n.reads {
					if r.file != nil && !r.attempted {
						t.Fatal("verification reader leaked")
					}
				}
				if fault == "prior-drift" {
					if e = os.WriteFile(filepath.Join(paths[filterNames()[6]], "filter.catalog.previous"), []byte("bad"), 0o600); e != nil {
						t.Fatal(e)
					}
					s, e = openFilterStore(disk)
					if e != nil {
						t.Fatal(e)
					}
					n2 := &filterResolverNative{root: s, settlement: q, calls: calls}
					if runFilterRefresh(ctx, s, &filterJobFixture{store: s}, n2, 200000) == nil || s.state.Phase != "Pending" || s.state.AckGeneration != 8 || q.calls != 1 {
						t.Fatal("unproved prior generation discarded")
					}
				}
				if latePrior {
					s, e = openFilterStore(disk)
					if e != nil {
						t.Fatal(e)
					}
					armedBackup = catalogPath + ".previous"
					if fault == "late-prior-rpz" {
						armedBackup = rpzPath + ".previous"
					}
					n2 := &filterResolverNative{root: s, settlement: q, calls: calls}
					e = runFilterRefresh(ctx, s, &filterJobFixture{store: s}, n2, 200000)
					if e != nil {
						t.Cleanup(func() { cleanupFixture(n2) })
					}
					backup, readErr := os.ReadFile(armedBackup)
					if e == nil || s.state.Phase != "Pending" || s.state.AckGeneration != 8 || q.calls != 1 ||
						!disk.lockHeld || readErr != nil || string(backup) != unverifiedBackup {
						t.Fatal("changed superseded backup was retired or the update settled")
					}
					if fault == "late-prior-rpz" {
						backup, err := os.ReadFile(catalogPath + ".previous")
						if err != nil || string(backup) != currentCatalog {
							t.Fatal("retired catalog backup after RPZ backup drift")
						}
					}
					return
				}
				if fault == "rotate-twice" {
					s, e = openFilterStore(disk)
					if e != nil {
						t.Fatal(e)
					}
					n2 := &filterResolverNative{root: s, settlement: q, calls: calls}
					if e = runFilterRefresh(ctx, s, &filterJobFixture{store: s}, n2, 200000); e != nil || s.state.Previous == nil || s.state.Previous.Generation != 8 || s.state.AckGeneration != 9 || q.calls != 2 {
						t.Fatalf("second bounded rotation failed %v", e)
					}
					prior, e := os.ReadFile(filepath.Join(paths["/var/unbound/nomvium"], "filter.rpz.previous"))
					if e != nil || !bytes.Contains(prior, []byte("( 8 ")) {
						t.Fatal("backup did not become immediately prior generation")
					}
				}
			} else if e == nil || s.state.Phase != "Pending" || s.state.AckGeneration != 7 || !disk.lockHeld {
				t.Fatalf("partial/uncertain install acknowledged: err=%v phase=%s generation=%d", e, s.state.Phase, s.state.AckGeneration)
			}
			if driftCase {
				t.Cleanup(func() { cleanupFixture(n) })
				wantCalls := 1
				if rotationDrift || beforeRotation || midRotation || afterCatalog {
					wantCalls = 0
				}
				if !drifted || q.calls != wantCalls || j.closed != 0 || strings.Join(disk.trace, ",") != "Updating,Pending" {
					t.Fatal("wrong drift, settlement or durable state sequence")
				}
				if beforeRotation {
					if fault == "manual-root" {
						if _, err := os.Lstat(catalogPath + ".next"); !os.IsNotExist(err) || n.targets[2].root != nil {
							t.Fatal("resolver advanced after opening a different manual directory")
						}
					}
					current, err := os.ReadFile(catalogPath)
					if err != nil || string(current) != currentCatalog {
						t.Fatal("catalog rotated after detecting drift before rotation")
					}
					if fault == "late-backup-appearance" {
						backup, err := os.ReadFile(catalogPath + ".previous")
						if err != nil || string(backup) != unverifiedBackup {
							t.Fatal("unexpected backup was overwritten")
						}
					}
				}
				if fault == "late-rpz-backup" {
					backup, err := os.ReadFile(rpzPath + ".previous")
					if err != nil || string(backup) != unverifiedBackup {
						t.Fatal("unexpected RPZ backup lost")
					}
				}
				if fault == "installed-next" || fault == "settlement-next" {
					path := catalogPath
					if fault == "settlement-next" {
						path = rpzPath
					}
					data, err := os.ReadFile(path + ".next")
					if err != nil || string(data) != unexpectedCurrent {
						t.Fatal("unexpected stage lost")
					}
				}
				if afterCatalog || fault == "mid-rotation-rpz-stage" || strings.HasPrefix(fault, "late-rpz-") {
					if _, err := os.Lstat(manualPath + ".previous"); !os.IsNotExist(err) {
						t.Fatal("manual rotation started after drift in a different file")
					}
					if _, err := os.Stat(manualPath + ".next"); err != nil {
						t.Fatal("manual stage lost", err)
					}
				}
				if fault == "staged-config-drift" || fault == "staged-rpz-replaced" || stageOwner {
					if _, err := os.Stat(catalogPath + ".next"); err != nil {
						t.Fatal("owned stage was not retained", err)
					}
					if _, err := os.Lstat(manualPath + ".next"); !os.IsNotExist(err) {
						t.Fatal("staging continued after drift", err)
					}
				}
				if excess {
					path, want := catalogPath, j.catalog.Bytes()
					switch fault {
					case "extra-manual":
						path, want = manualPath, []byte("alias.ads.example.\texcept\n")
					case "extra-rpz":
						path, want = rpzPath, j.rpz.Bytes()
					}
					got, err := os.ReadFile(path + ".next")
					if err != nil || !bytes.Equal(got, want) || tail.Len() != suffixBytes-1 {
						t.Fatalf("read %d extra bytes, staged %d want %d: %v", suffixBytes-tail.Len(), len(got), len(want), err)
					}
				}
				if resolverCanceled {
					stage, err := os.Stat(catalogPath + ".next")
					if err != nil {
						t.Fatal("canceled resolver stage was not retained", err)
					}
					switch fault {
					case "resolver-cancel-copy":
						if stage.Size() != 0 || fileSyncs != 0 || dirSyncs != 0 {
							t.Error("canceled resolver copy wrote or synced staged bytes")
						}
					case "resolver-cancel-sync":
						if fileSyncs != 1 || dirSyncs != 0 || nextObservations != 0 {
							t.Error("canceled resolver sync advanced to directory sync or readback")
						}
					case "resolver-cancel-readback":
						if nextObservations != 2 {
							t.Error("canceled resolver readback advanced past its initial observations")
						}
					}
				}
				if midRotation {
					if _, err := os.Stat(catalogPath + ".next"); err != nil {
						t.Fatal("staged file was installed after the first rename", err)
					}
					current, err := os.ReadFile(catalogPath)
					if fault == "mid-rotation-current" {
						if err != nil || string(current) != unexpectedCurrent {
							t.Fatal("unexpected current file was replaced")
						}
					} else if !os.IsNotExist(err) {
						t.Fatal("current file was installed despite a failed midpoint check")
					}
				}
				return
			}
			if fault != "none" && fault != "rotate-twice" && fault != "prior-drift" && fault != "restrictive-create" && fault != "settlement" && q.calls != 0 {
				t.Fatal("native settlement before exact staged input")
			}
		})
	}
}

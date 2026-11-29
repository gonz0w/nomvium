// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestFilterActualResolverFiles(t *testing.T) {
	for _, fault := range []string{"none", "rotate-twice", "restrictive-create", "current-drift", "config-drift", "staged-readback", "settlement", "prior-drift", "rotation-drift", "rotation-backup-drift", "settlement-drift", "settlement-backup-drift", "settlement-config-drift"} {
		t.Run(fault, func(t *testing.T) {
			s, disk := newFilterStoreFixture(t)
			rotationDrift := strings.HasPrefix(fault, "rotation-")
			driftCase := strings.HasPrefix(fault, "settlement-") || rotationDrift
			var base string
			var e error
			if driftCase {
				base = t.TempDir()
			} else {
				base, e = os.MkdirTemp(filepath.Join("..", "..", ".tools"), "filter-resolver-")
				if e != nil {
					t.Fatal(e)
				}
			}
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
			info, e := os.Stat(paths[filterNames()[6]])
			if e != nil {
				t.Fatal(e)
			}
			facts, e := project(info)
			if e != nil {
				t.Fatal(e)
			}
			disk.nodes[filterNames()[6]].facts = facts
			s.disk.facts[6] = facts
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
			catalogPath := filepath.Join(paths[filterNames()[6]], "filter.catalog")
			q := &filterSettlementFixture{fail: fault == "settlement"}
			if fault == "settlement-drift" {
				q.after = func() error { return disturb(catalogPath) }
			}
			if fault == "settlement-backup-drift" {
				q.after = func() error { return disturb(catalogPath + ".previous") }
			}
			if fault == "settlement-config-drift" {
				q.after = func() error { return disturb(filepath.Join(paths["/var/unbound/etc"], "unbound.conf")) }
			}
			calls := &filterResolverCalls{openRoot: func(p string) (*os.Root, error) {
				if paths[p] == "" {
					t.Fatal("unexpected native path")
				}
				return os.OpenRoot(paths[p])
			}, facts: project, sync: func(f *os.File) error {
				if fault == "staged-readback" && strings.HasSuffix(f.Name(), "filter.rpz.next") {
					_, _ = f.WriteAt([]byte("!"), 0)
				}
				if rotationDrift && !drifted && filepath.Base(f.Name()) == "." {
					rpzDir := paths["/var/unbound/nomvium"]
					_, previous := os.Stat(filepath.Join(rpzDir, "filter.rpz.previous"))
					_, next := os.Stat(filepath.Join(rpzDir, "filter.rpz.next"))
					if previous == nil && os.IsNotExist(next) {
						if fault == "rotation-backup-drift" {
							return disturb(catalogPath + ".previous")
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
			j := &filterJobFixture{store: s}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			e = runFilterRefresh(ctx, s, j, n, 100000)
			if fault == "none" || fault == "prior-drift" || fault == "restrictive-create" || fault == "rotate-twice" {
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
				t.Fatal("partial/uncertain install acknowledged")
			}
			if driftCase {
				wantCalls := 1
				if rotationDrift {
					wantCalls = 0
				}
				if !drifted || q.calls != wantCalls || strings.Join(disk.trace, ",") != "Updating,Pending" {
					t.Fatal("wrong drift, settlement or durable state sequence")
				}
				// Only the test tears down these deliberately retained synthetic handles.
				for i := range n.targets {
					target := &n.targets[i]
					if err := target.dir.close(); err != nil {
						t.Error(err)
					}
					if err := target.root.Close(); err != nil {
						t.Error(err)
					}
				}
				if err := n.configRoot.Close(); err != nil {
					t.Error(err)
				}
				return
			}
			if fault != "none" && fault != "rotate-twice" && fault != "prior-drift" && fault != "restrictive-create" && fault != "settlement" && q.calls != 0 {
				t.Fatal("native settlement before exact staged input")
			}
		})
	}
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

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

func TestStockFilterModeAndGenerationGap(t *testing.T) {
	s, _ := newFilterStoreFixture(t)
	if !s.state.validate(s.policy, s.policyHash) {
		t.Fatal("legacy state changed")
	}
	s.state.Slot = "a"
	if s.state.validate(s.policy, s.policyHash) {
		t.Fatal("legacy slot silently adopted")
	}
	s.policy.ResolverMode = "unknown"
	if _, err := s.policy.compilerPolicy(); err == nil || s.state.resolverSlots(s.policy) {
		t.Fatal("unknown mode")
	}
	s.policy.ResolverMode = filtering.StockResolverMode
	pb, _ := json.Marshal(s.policy)
	s.policyHash = publisherDigest(pb)
	s.state.Policy = s.policyHash
	for _, invalid := range []string{"", "c"} {
		s.state.Slot = invalid
		if s.state.validate(s.policy, s.policyHash) {
			t.Fatal("missing/invalid stock current slot")
		}
	}
	s.state.Slot, s.state.Phase, s.state.MaxGeneration = "a", "Updating", 10
	s.state.LastAttempt = 1
	p, err := s.compilerPolicy()
	if err != nil || p.RPZSlot != "b" {
		t.Fatal("generation parity selected active slot", err)
	}
	s.state.Pending = &filtering.Candidate{Slot: "a"}
	if s.state.resolverSlots(s.policy) {
		t.Fatal("same-slot Pending")
	}
	s.state.Pending = &filtering.Candidate{Slot: "b"}
	s.state.Previous = &filterPrevious{Slot: "a"}
	if s.state.resolverSlots(s.policy) {
		t.Fatal("same-slot Previous")
	}
	s.state.Previous.Slot = "b"
	if !s.state.resolverSlots(s.policy) {
		t.Fatal("opposite-slot binding")
	}
}

type stockFileSettlementFixture struct {
	calls int
	fail  bool
}

func (*stockFileSettlementFixture) admission(*filterStore) error { return nil }
func (*stockFileSettlementFixture) stockProfile(s *filterStore) error {
	if s.policy.ResolverMode != filtering.StockResolverMode || !s.state.resolverSlots(s.policy) {
		return ErrNativeQualification
	}
	return nil
}
func (q *stockFileSettlementFixture) settle(context.Context, filterPlan) ([32]byte, error) {
	q.calls++
	if q.fail {
		return [32]byte{}, ErrUnavailable
	}
	return [32]byte{9}, nil
}

// Actual file adapter, synthetic root metadata and intercepted durability/native
// settlement. Intercepted cases do not qualify installed behavior.
func TestStockFilterInactiveFilePublication(t *testing.T) {
	for _, fault := range []string{"first", "prior", "unexpected-standby", "active-drift", "prior-drift", "staged-sync", "settlement"} {
		t.Run(fault, func(t *testing.T) {
			s, disk := newFilterStoreFixture(t)
			base := t.TempDir()
			paths := map[string]string{filterNames()[6]: filepath.Join(base, "db"), filterNames()[2]: filepath.Join(base, "manual"), "/var/unbound/nomvium": filepath.Join(base, "rpz"), "/var/unbound/etc": filepath.Join(base, "config")}
			for _, path := range paths {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			catalog, manual := "NVFILTER2\nold.example.\t01\tfeed\n", "alias.ads.example.\texcept\n"
			active := "$ORIGIN nomvium-rpz-a.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 7 60 60 86400 60 )\n@ IN NS localhost.\nold.example CNAME .\n"
			standby := strings.Replace(strings.Replace(active, "nomvium-rpz-a.", "nomvium-rpz-b.", 1), "( 7 ", "( 6 ", 1)
			inputs := map[string]string{filepath.Join(paths[filterNames()[6]], "filter.catalog"): catalog, filepath.Join(paths[filterNames()[2]], "filter.manual"): manual, filepath.Join(paths["/var/unbound/nomvium"], "filter-a.rpz"): active, filepath.Join(paths["/var/unbound/etc"], "unbound.conf"): filtering.StockResolverFragment}
			s.policy.ResolverMode, s.state.Slot = filtering.StockResolverMode, "a"
			s.policy.ResolverConfig = publisherDigest([]byte(filtering.StockResolverFragment))
			s.state.Catalog = filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))}
			s.state.RPZ = filtering.Artifact{Bytes: int64(len(active)), SHA256: publisherDigest([]byte(active))}
			if fault == "prior" || fault == "prior-drift" {
				s.state.Previous = &filterPrevious{Slot: "b", Generation: 6, Catalog: s.state.Catalog, RPZ: filtering.Artifact{Bytes: int64(len(standby)), SHA256: publisherDigest([]byte(standby))}, Manual: s.state.AckManual}
				inputs[filepath.Join(paths[filterNames()[6]], "filter.catalog.previous")] = catalog
				inputs[filepath.Join(paths[filterNames()[2]], "filter.manual.previous")] = manual
				inputs[filepath.Join(paths["/var/unbound/nomvium"], "filter-b.rpz")] = standby
			}
			if fault == "unexpected-standby" || fault == "prior-drift" {
				inputs[filepath.Join(paths["/var/unbound/nomvium"], "filter-b.rpz")] = "unexpected\n"
			}
			if fault == "active-drift" {
				inputs[filepath.Join(paths["/var/unbound/nomvium"], "filter-a.rpz")] = "changed\n"
			}
			for name, data := range inputs {
				mode := os.FileMode(0o600)
				if strings.HasSuffix(name, ".rpz") {
					mode = 0o644
				}
				if err := os.WriteFile(name, []byte(data), mode); err != nil {
					t.Fatal(err)
				}
			}
			pb, _ := json.Marshal(s.policy)
			s.policyHash = publisherDigest(pb)
			s.state.Policy = s.policyHash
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
				for i, path := range filterNames() {
					if name == path {
						s.disk.facts[i] = disk.nodes[name].facts
					}
				}
			}
			s.enrollmentHash, s.disk.staged = publisherDigest(eb), bytes.Clone(sb)
			project := func(info os.FileInfo) (verifierFacts, error) {
				f, err := filterFileFacts(info)
				f.uid, f.gid = 0, 0
				if info.IsDir() {
					f.links = 2
				}
				return f, err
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
				disk.nodes[name].facts, s.disk.facts[index] = facts, facts
			}
			q := &stockFileSettlementFixture{fail: fault == "settlement"}
			n := &filterResolverNative{root: s, settlement: q, calls: &filterResolverCalls{openRoot: func(path string) (*os.Root, error) {
				if paths[path] == "" {
					t.Fatal("unexpected resolver path")
				}
				return os.OpenRoot(paths[path])
			}, statPath: func(path string) (os.FileInfo, error) { return os.Stat(paths[path]) }, facts: project, sync: func(f *os.File) error {
				if fault == "staged-sync" && strings.HasSuffix(f.Name(), "filter-b.rpz.next") {
					return ErrUnavailable
				}
				return nil
			}}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if fault != "first" && fault != "prior" {
				t.Cleanup(func() { cleanupResolverFixture(t, n) })
			}
			err := runFilterRefresh(ctx, s, &filterJobFixture{store: s}, n, 100000)
			if fault == "first" || fault == "prior" {
				if err != nil || s.state.Slot != "b" || s.state.Previous == nil || s.state.Previous.Slot != "a" || q.calls != 1 {
					t.Fatal("stock publication did not acknowledge opposite slot", err)
				}
				data, readErr := os.ReadFile(filepath.Join(paths["/var/unbound/nomvium"], "filter-b.rpz"))
				if readErr != nil || !bytes.HasPrefix(data, []byte("$ORIGIN nomvium-rpz-b.\n")) {
					t.Fatal("wrong inactive material")
				}
			} else if err == nil || s.state.Phase != "Pending" || s.state.Slot != "a" || !disk.lockHeld {
				t.Fatal("partial/uncertain native update acknowledged")
			}
			data, readErr := os.ReadFile(filepath.Join(paths["/var/unbound/nomvium"], "filter-a.rpz"))
			wantActive := active
			if fault == "active-drift" {
				wantActive = "changed\n"
			}
			if readErr != nil || string(data) != wantActive {
				t.Fatal("active RPZ modified by staging")
			}
		})
	}
}

func cleanupResolverFixture(t *testing.T, owner *filterResolverNative) {
	t.Helper()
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

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Only for handles on test-owned temporary files retained after assertions.
func closeFilterWorkFixture(t *testing.T, work *filterWork) {
	t.Helper()
	if work == nil {
		return
	}
	closeFile := func(item *filterHeldFile) {
		if !item.attempted {
			if err := item.close(); err != nil {
				t.Error(err)
			}
		}
	}
	for _, group := range [][]filterHeldFile{work.writers, work.readers} {
		for i := range group {
			closeFile(&group[i])
		}
	}
	for _, item := range []*filterHeldFile{&work.catalog, &work.rpz, &work.manualNext, &work.manual, &work.currentCatalog, &work.dirSync, &work.baseSync} {
		closeFile(item)
	}
	if work.dir != nil && !work.dirCloseTried {
		if err := work.dir.Close(); err != nil {
			t.Error(err)
		}
	}
	if work.base != nil && !work.baseCloseTried {
		if err := work.base.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestFilterWorkspaceCleanupPreservesUncertainStage(t *testing.T) {
	for _, fault := range []string{"unexpected", "missing", "replaced", "detached-base"} {
		t.Run(fault, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "base")
			if err := os.Mkdir(base, 0o700); err != nil {
				t.Fatal(err)
			}
			project := func(info os.FileInfo) (verifierFacts, error) {
				facts, err := filterFileFacts(info)
				facts.uid, facts.gid = 0, 0
				if info.IsDir() {
					facts.links = 2
				}
				return facts, err
			}
			s, disk := newFilterStoreFixture(t)
			info, err := os.Stat(base)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := project(info)
			if err != nil {
				t.Fatal(err)
			}
			disk.nodes[filterNames()[6]].facts = facts
			s.disk.facts[6] = facts
			next := *s.state
			next.Phase = "Updating"
			next.LastAttempt = 100000
			next.MaxGeneration++
			if err := s.put(next); err != nil {
				t.Fatal(err)
			}
			calls := filterWorkCalls{
				openBase: func() (*os.Root, error) { return os.OpenRoot(base) },
				statBase: func() (os.FileInfo, error) { return os.Stat(base) },
				facts:    project,
				sync:     func(*os.File) error { return nil },
			}
			work, err := newFilterWork(s, &calls)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeFilterWorkFixture(t, work) })
			if work.closeWriters() != nil || work.markRetired() != nil {
				t.Fatal("fixture retirement failed")
			}
			dir := filepath.Join(base, work.name)
			last := filepath.Join(dir, "run7")
			switch fault {
			case "unexpected":
				if err := os.WriteFile(filepath.Join(dir, "unexpected"), []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "missing", "replaced":
				if err := os.Rename(last, filepath.Join(base, "held-run7")); err != nil {
					t.Fatal(err)
				}
				if fault == "replaced" {
					if err := os.WriteFile(last, []byte("replacement"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			case "detached-base":
				if err := os.Rename(base, base+".held"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(base, 0o700); err != nil {
					t.Fatal(err)
				}
				dir = filepath.Join(base+".held", work.name)
			}
			closeErr := work.close()
			if _, statErr := os.Stat(filepath.Join(dir, "run0")); closeErr == nil || statErr != nil {
				t.Fatalf("uncertain cleanup removed staging: close=%v, retained file=%v", closeErr, statErr)
			}
		})
	}
}

// Independent expected bytes for the acknowledged generation in both the
// held-file and connected manual publisher fixtures.
const filterGenerationSeven = "$ORIGIN nomvium-rpz.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 7 60 60 86400 60 )\n@ IN NS localhost.\n"

func TestFilterManualHeldFiles(t *testing.T) {
	for _, fault := range []string{"none", "stale", "catalog-hash", "manual-drift", "legacy", "manual-readback", "missing-catalog-source", "hosts-preamble", "late-catalog", "late-rpz", "late-manual-next", "late-current", "late-manual", "handoff-rpz", "handoff-manual", "handoff-current"} {
		t.Run(fault, func(t *testing.T) {
			var extra []filtering.EnrolledSource
			if fault == "hosts-preamble" {
				extra = append(extra, filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://second.example/list"})
			}
			s, disk := filterStoreWithRoles(t, true, extra...)
			// Keep a private child so explicit empty-directory checks still
			// run before the test harness removes the synthetic fixture.
			base := filepath.Join(t.TempDir(), "base")
			if e := os.Mkdir(base, 0o700); e != nil {
				t.Fatal(e)
			}
			var e error
			manual := "alias.ads.example.\texcept\n"
			catalog := "NVFILTER2\nalias.ads.example.\t01\texcept\nx.home.arpa.\t01\tprotected\n"
			priorRPZ := filterGenerationSeven
			raw := "alias.ads.example\nx.home.arpa"
			s.state.Sources[0] = filtering.Receipt{Source: s.policy.Sources[0].Source, Bytes: int64(len(raw)), SHA256: publisherDigest([]byte(raw)), Names: 2}
			if fault == "missing-catalog-source" {
				catalog = "NVFILTER2\nalias.ads.example.\t00\texcept\n"
			}
			if fault == "hosts-preamble" {
				rawHosts := ":: localhost.otherdomain"
				s.state.Sources[1] = filtering.Receipt{Source: extra[0].Source, Bytes: int64(len(rawHosts)), SHA256: publisherDigest([]byte(rawHosts)), Names: 1}
				catalog = "NVFILTER2\nalias.ads.example.\t01\texcept\nlocalhost.localdomain.\t02\tfeed\nx.home.arpa.\t01\tprotected\n"
				priorRPZ += "localhost.localdomain CNAME .\n"
			}
			if fault == "legacy" {
				catalog = "x.home.arpa.\t01\tfeed\n"
			}
			manualPath := filepath.Join(base, "manual")
			if e = os.WriteFile(manualPath, []byte(manual), 0o600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(base, "filter.catalog"), []byte(catalog), 0o600); e != nil {
				t.Fatal(e)
			}
			s.state.Catalog = filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))}
			s.state.RPZ = filtering.Artifact{Bytes: int64(len(priorRPZ)), SHA256: publisherDigest([]byte(priorRPZ))}
			if fault == "catalog-hash" {
				s.state.Catalog.SHA256 = strings.Repeat("e", 64)
			}
			b, _ := json.Marshal(s.state)
			disk.nodes[filterNames()[8]].data = bytes.Clone(b)
			disk.nodes[filterNames()[8]].facts.size = int64(len(b))
			project := func(info os.FileInfo) (verifierFacts, error) {
				f, e := filterFileFacts(info)
				f.uid, f.gid = 0, 0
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
			disk.nodes[filterNames()[6]].facts = facts
			s.disk.closeLock()
			s, e = openFilterStore(disk)
			if e != nil {
				t.Fatal(e)
			}
			expected := s.manualRevision()
			next := *s.state
			next.Phase = "Updating"
			next.Operation = "Manual"
			next.MaxGeneration++
			if e = s.put(next); e != nil {
				t.Fatal(e)
			}
			var w *filterWork
			injected := false
			calls := filterWorkCalls{openBase: func() (*os.Root, error) { return os.OpenRoot(base) }, statBase: func() (os.FileInfo, error) { return os.Stat(base) }, openManual: func() (*os.File, error) { return os.OpenFile(manualPath, os.O_RDONLY, 0) }, manualStat: func() (os.FileInfo, error) { return os.Lstat(manualPath) }, facts: project, sync: func(f *os.File) error {
				if fault == "manual-readback" && filepath.Base(f.Name()) == "manual-next" {
					_, _ = f.WriteAt([]byte("!"), 0)
				}
				if w != nil && f == w.dirSync.file && strings.HasPrefix(fault, "late-") && !injected {
					injected = true
					switch fault {
					case "late-manual":
						return os.WriteFile(manualPath, []byte("alias.ads.example.\tblock\n"), 0o600)
					case "late-current":
						return os.WriteFile(filepath.Join(base, "filter.catalog"), []byte("changed after catalog readback"), 0o600)
					default:
						member := strings.TrimPrefix(fault, "late-")
						path := filepath.Join(base, w.name, member)
						file, err := os.OpenFile(path, os.O_WRONLY, 0)
						if err != nil {
							return err
						}
						_, err = file.WriteAt([]byte("!"), 0)
						return errors.Join(err, file.Close())
					}
				}
				return nil
			}}
			w, e = newFilterWork(s, &calls)
			if e != nil {
				t.Fatal(e)
			}
			// Intercepted terminal premise only; never presented as real M proof.
			if w.closeWriters() != nil || w.markRetired() != nil {
				t.Fatal("fixture setup")
			}
			if fault == "stale" {
				expected.generation--
			}
			if fault == "manual-drift" {
				if e = os.WriteFile(manualPath, []byte("alias.ads.example.\tblock\n"), 0o600); e != nil {
					t.Fatal(e)
				}
			}
			c, m, e := w.compileManual(context.Background(), s, expected, filtering.ManualEdit{Name: "alias.ads.example.", Action: "remove"})
			if fault != "none" && !strings.HasPrefix(fault, "handoff-") {
				if strings.HasPrefix(fault, "late-") && !injected {
					t.Fatal("final directory sync fault was not exercised")
				}
				if e == nil || w.sealed != nil {
					t.Fatal("bad current state sealed")
				}
				badProvenance := fault == "missing-catalog-source" || fault == "hosts-preamble"
				if badProvenance {
					gotCatalog, catalogErr := os.ReadFile(filepath.Join(base, "filter.catalog"))
					gotManual, manualErr := os.ReadFile(manualPath)
					if c != (filtering.Candidate{}) || m != (filtering.Artifact{}) ||
						s.state.Phase != "Updating" || catalogErr != nil || manualErr != nil ||
						string(gotCatalog) != catalog || string(gotManual) != manual {
						t.Fatal("invalid catalog changed the acknowledged files or produced a candidate")
					}
				}
				if badProvenance || strings.HasPrefix(fault, "late-") {
					if c != (filtering.Candidate{}) || m != (filtering.Artifact{}) || s.state.Phase != "Updating" {
						t.Fatal("failed seal returned a candidate or moved the owner past Updating")
					}
					if err := w.close(); err != nil {
						t.Fatal(err)
					}
					for _, path := range []string{manualPath, filepath.Join(base, "filter.catalog"), base} {
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
					}
				}
				return
			}
			if e != nil || c.Records != 1 || m.Bytes != 0 || m.SHA256 != publisherDigest(nil) {
				t.Fatalf("manual compile failed %v", e)
			}
			if strings.HasPrefix(fault, "handoff-") {
				paths := map[string]string{
					"handoff-rpz":     filepath.Join(base, w.name, "rpz"),
					"handoff-manual":  manualPath,
					"handoff-current": filepath.Join(base, "filter.catalog"),
				}
				path := paths[fault]
				original, err := os.ReadFile(path)
				if err != nil || len(original) == 0 {
					t.Fatal("handoff fixture", err)
				}
				original[0] ^= 1
				if err := os.WriteFile(path, original, 0o600); err != nil {
					t.Fatal(err)
				}
				cat, rpz, manual, err := w.artifacts(c)
				if err == nil || cat != nil || rpz != nil || manual != nil {
					t.Error("changed files released at sealed handoff")
				}
				if err := w.close(); err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{manualPath, filepath.Join(base, "filter.catalog"), base} {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			cat, rpz, mr, e := w.artifacts(c)
			if e != nil {
				t.Fatal(e)
			}
			catBytes, _ := io.ReadAll(cat)
			rpzBytes, _ := io.ReadAll(rpz)
			manualBytes, _ := io.ReadAll(mr)
			if string(catBytes) != "NVFILTER2\nalias.ads.example.\t01\tfeed\nx.home.arpa.\t01\tprotected\n" || !strings.HasSuffix(string(rpzBytes), "alias.ads.example CNAME .\n") || len(manualBytes) != 0 {
				t.Fatal("wrong held candidate")
			}
			old, e := os.ReadFile(manualPath)
			if e != nil || string(old) != manual {
				t.Fatal("current manual was modified before Pending/publication")
			}
			if w.close() != nil {
				t.Fatal("known staging cleanup failed")
			}
			if _, e = os.Stat(filepath.Join(base, "filter.catalog")); e != nil {
				t.Fatal("current catalog disposed")
			}
			if _, _, _, e = w.artifacts(c); e == nil {
				t.Fatal("closed artifacts reused")
			}
		})
	}
}

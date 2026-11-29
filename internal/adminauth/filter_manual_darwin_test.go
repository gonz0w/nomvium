// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func TestFilterManualHeldFiles(t *testing.T) {
	for _, fault := range []string{"none", "stale", "catalog-hash", "manual-drift", "legacy", "manual-readback", "missing-catalog-source", "late-catalog", "late-rpz", "late-manual-next", "late-current", "late-manual", "handoff-rpz", "handoff-manual", "handoff-current"} {
		t.Run(fault, func(t *testing.T) {
			s, disk := newFilterStoreFixture(t)
			base, e := os.MkdirTemp(filepath.Join("..", "..", ".tools"), "filter-manual-")
			if e != nil {
				t.Fatal(e)
			}
			// Newly-created retained synthetic files only. Root/target metadata
			// and sync are intercepted; no credentials, child or socket is used.
			manual := "alias.ads.example.\texcept\n"
			catalog := "NVFILTER2\nalias.ads.example.\t01\texcept\nx.home.arpa.\t01\tprotected\n"
			if fault == "missing-catalog-source" {
				catalog = "NVFILTER2\nalias.ads.example.\t00\texcept\n"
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
			if fault == "catalog-hash" {
				s.state.Catalog.SHA256 = strings.Repeat("e", 64)
			}
			b, _ := json.Marshal(s.state)
			disk.nodes[filterNames()[8]].data = bytes.Clone(b)
			disk.nodes[filterNames()[8]].facts.size = int64(len(b))
			s.disk.staged = bytes.Clone(b)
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
			s.disk.facts[6] = facts
			expected := s.manualRevision()
			next := *s.state
			next.Phase = "Updating"
			next.MaxGeneration++
			if e = s.put(next); e != nil {
				t.Fatal(e)
			}
			var w *filterWork
			injected := false
			calls := filterWorkCalls{openBase: func() (*os.Root, error) { return os.OpenRoot(base) }, openManual: func() (*os.File, error) { return os.OpenFile(manualPath, os.O_RDONLY, 0) }, manualStat: func() (os.FileInfo, error) { return os.Lstat(manualPath) }, facts: project, sync: func(f *os.File) error {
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
			c, m, e := w.compileManual(s, expected, filtering.ManualEdit{Name: "alias.ads.example.", Action: "remove"})
			if fault != "none" && !strings.HasPrefix(fault, "handoff-") {
				if strings.HasPrefix(fault, "late-") && !injected {
					t.Fatal("final directory sync fault was not exercised")
				}
				if e == nil || w.sealed != nil {
					t.Fatal("bad current state sealed")
				}
				if fault == "missing-catalog-source" {
					gotCatalog, catalogErr := os.ReadFile(filepath.Join(base, "filter.catalog"))
					gotManual, manualErr := os.ReadFile(manualPath)
					if c != (filtering.Candidate{}) || m != (filtering.Artifact{}) ||
						s.state.Phase != "Updating" || catalogErr != nil || manualErr != nil ||
						string(gotCatalog) != catalog || string(gotManual) != manual {
						t.Fatal("incomplete catalog changed the acknowledged files or produced a candidate")
					}
				}
				if fault == "missing-catalog-source" || strings.HasPrefix(fault, "late-") {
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

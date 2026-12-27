// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package filtering

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedFixtureBase(t *testing.T) string {
	t.Helper()
	// The producer rejects shared temporary ancestors, including /tmp.
	base, err := filepath.Abs("../../.tools")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 || os.Getgid() == 0 || offlineAncestors(base, os.Getuid()) != nil {
		t.Skip("requires nonroot checkout with protected .tools ancestry")
	}
	return base
}

func TestOfflineSeedFiles(t *testing.T) {
	base := seedFixtureBase(t)
	for _, fault := range []string{"valid", "malformed", "existing", "symlink", "hardlink", "unsafe", "bad-plan", "bad-manual", "missing", "empty-manual"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.MkdirTemp(base, "seed-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(root); err != nil {
					t.Error(err)
				}
			})
			input, out := filepath.Join(root, "input"), filepath.Join(root, "output")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.Mkdir(input, 0700))
			source := filepath.Join(input, "source-0")
			plan := filepath.Join(input, "seed.plan")
			manual := filepath.Join(input, "manual")
			const rules = "ads.example.\texcept\n"
			must(os.WriteFile(source, []byte("ADS.EXAMPLE\nprivate.home.arpa\ntracker.example\n"), 0600))
			must(os.WriteFile(plan, []byte(offlinePlanLiteral), 0600))
			must(os.WriteFile(manual, []byte(rules), 0600))
			switch fault {
			case "malformed":
				must(os.WriteFile(source, []byte("example.com\n*.reject.example\n"), 0600))
			case "existing":
				must(os.Mkdir(out, 0700))
			case "symlink":
				must(os.Rename(source, source+".real"))
				must(os.Symlink(source+".real", source))
			case "hardlink":
				must(os.Link(source, source+".alias"))
			case "unsafe":
				must(os.Chmod(source, 0620))
			case "bad-plan":
				must(os.WriteFile(plan, []byte("{}"), 0600))
			case "bad-manual":
				must(os.WriteFile(manual, []byte("ads.example.\tallow\n"), 0600))
			case "empty-manual":
				must(os.Truncate(manual, 0))
			case "missing":
				must(os.Remove(source))
			}
			var owner offlineSeedOwner
			err = owner.run(input, out)
			success := fault == "valid" || fault == "empty-manual"
			if (err == nil) != success {
				t.Fatalf("unexpected result %v", err)
			}
			for _, f := range owner.job.Load().files {
				if f.fd >= 0 && !f.closeAttempted {
					t.Fatal("unretired file")
				}
			}
			if owner.run(input, out+"-retry") == nil {
				t.Fatal("reused invocation")
			}
			declaration := filepath.Join(out, "filter.seed")
			if !success {
				if _, err := os.Lstat(declaration); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unexpected declaration", err)
				}
				return
			}
			read := func(name string) []byte {
				path := filepath.Join(out, name)
				info, err := os.Lstat(path)
				must(err)
				if info.Mode() != 0600 {
					t.Fatal("wrong output mode")
				}
				data, err := os.ReadFile(path)
				must(err)
				return data
			}
			var d offlineSeedDeclaration
			must(json.Unmarshal(read("filter.seed"), &d))
			wantRules, action := rules, "except"
			if fault == "empty-manual" {
				wantRules, action = "", "feed"
			}
			expectedManual, _ := offlineDigest(strings.NewReader(wantRules))
			expectedCatalog, _ := offlineDigest(strings.NewReader(string(read("seed.catalog"))))
			if d.Catalog != expectedCatalog || d.Manual != expectedManual.SHA256 {
				t.Fatal("staged digests mismatch")
			}
			if len(d.Sources) != 1 || d.Sources[0].Names != 3 || string(read("seed.manual")) != wantRules ||
				string(read("seed.catalog")) != "NVFILTER2\nads.example.\t01\t"+action+"\nprivate.home.arpa.\t01\tprotected\ntracker.example.\t01\tfeed\n" {
				t.Fatal("wrong seed contents")
			}
			if new(offlineSeedOwner).run(input, out) == nil {
				t.Fatal("existing seed overwritten")
			}
		})
	}
}

func TestOfflineSeedReadbackAndDrift(t *testing.T) {
	base := seedFixtureBase(t)
	for _, fault := range []string{"wrong-digest", "replace-sealed", "truncate-input"} {
		t.Run(fault, func(t *testing.T) {
			dir, err := os.MkdirTemp(base, "seed-drift-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(dir); err != nil {
					t.Error(err)
				}
			})
			j := offlineSeedJob{uid: os.Getuid(), gid: os.Getgid()}
			defer func() {
				if (j.close() != nil) != (fault == "wrong-digest") {
					t.Error("wrong terminal result")
				}
			}()
			path := filepath.Join(dir, "data")
			if fault == "truncate-input" {
				if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
					t.Fatal(err)
				}
				f, err := j.open(path, false, false, 3)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(path, 1); err != nil {
					t.Fatal(err)
				}
				if _, err := offlineDigest(offlineRead(f)); err == nil || j.guard() == nil {
					t.Fatal("truncated input accepted")
				}
				return
			}
			f, err := j.open(path, false, true, 3)
			if err != nil {
				t.Fatal(err)
			}
			w := offlineWriter{job: &j, file: f}
			if _, err := w.Write([]byte("abc")); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("d")); err == nil {
				t.Fatal("excess output accepted")
			}
			if fault == "wrong-digest" {
				wrong, _ := offlineDigest(strings.NewReader("abd"))
				if j.seal(f, wrong) == nil || j.guard() == nil || f.sealed {
					t.Fatal("readback mismatch accepted")
				}
				return
			}
			want, _ := offlineDigest(strings.NewReader("abc"))
			if err := j.seal(f, want); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			if j.guard() == nil {
				t.Fatal("same-content replacement accepted")
			}
		})
	}
}

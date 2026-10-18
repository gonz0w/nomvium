// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthenticatedBundleRejectsDirectoryHistoryAndLateDrift(t *testing.T) {
	for _, kind := range []string{"restored-mode", "restored-membership", "late-member", "late-root-route"} {
		t.Run(kind, func(t *testing.T) {
			b, out := mediaFixture(t)
			must := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			before, e := os.Stat(b.path)
			must(e)
			mutate := func() {
				switch kind {
				case "restored-mode":
					must(os.Chmod(b.path, 0755))
					must(os.Chmod(b.path, 0700))
				case "restored-membership":
					name := filepath.Join(b.path, "transient")
					must(os.WriteFile(name, []byte("synthetic"), 0600))
					must(os.Remove(name))
					must(os.Chtimes(b.path, before.ModTime(), before.ModTime()))
				case "late-member":
					must(os.WriteFile(filepath.Join(b.path, "late"), []byte("synthetic"), 0600))
				case "late-root-route":
					must(os.Rename(b.path, filepath.Join(out, "held-bundle")))
					must(os.Mkdir(b.path, 0700))
				}
			}
			late := strings.HasPrefix(kind, "late-")
			if !late {
				mutate()
			}
			calls := 0
			e = b.CheckRoutes(func() error {
				calls++
				// The second guard runs after the initial directory observation.
				// Expectations must still come from authentication, not this read.
				if late && calls == 2 {
					mutate()
				}
				return nil
			})
			if e == nil || !strings.Contains(e.Error(), "authority namespace") {
				t.Fatal("authenticated directory drift accepted or misreported", e)
			}
			if calls > 2*len(b.assets)+12 {
				t.Fatal("unbounded bundle route closure", calls)
			}
			check := func() error { return nil }
			if b.RecheckBytes(check) == nil {
				t.Fatal("byte recheck discarded namespace failure")
			}
			if _, e := b.InstalledInventory(check); e == nil {
				t.Fatal("installed index discarded namespace failure")
			}
			for _, write := range []func(string, func() error) (string, error){b.WriteInstallerBoot, b.WriteInstallerMedia, b.WritePatchMedia} {
				name := filepath.Join(out, "must-not-create.iso")
				if digest, e := write(name, check); e == nil || digest != "" {
					t.Fatal("drifted bundle produced a media receipt", digest, e)
				}
				if _, e := os.Lstat(name); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("failed preflight created an output", e)
				}
			}
		})
	}
}

func TestBundleRouteFailuresRetainOriginalReadAndDeadline(t *testing.T) {
	t.Run("census", func(t *testing.T) {
		b, _ := mediaFixture(t)
		deadline := errors.New("original census deadline")
		calls := 0
		e := b.CheckRoutes(func() error {
			calls++
			if calls == 2 {
				return os.WriteFile(filepath.Join(b.path, "late"), []byte("synthetic"), 0600)
			}
			if calls >= 3 {
				return deadline
			}
			return nil
		})
		if !errors.Is(e, deadline) || !strings.Contains(e.Error(), "authority namespace inventory drift") {
			t.Fatal("census drift/original deadline failure lost", e)
		}
	})
	t.Run("namespace", func(t *testing.T) {
		b, out := mediaFixture(t)
		if e := os.Rename(b.path, filepath.Join(out, "held-bundle")); e != nil {
			t.Fatal(e)
		}
		deadline := errors.New("original namespace read deadline")
		calls := 0
		e := b.CheckRoutes(func() error {
			calls++
			if calls >= 2 {
				return deadline
			}
			return nil
		})
		if !errors.Is(e, os.ErrNotExist) || !errors.Is(e, deadline) || !strings.Contains(e.Error(), "authority namespace drift") {
			t.Fatal("namespace read/drift/deadline failure lost", e)
		}
	})
	t.Run("held-file", func(t *testing.T) {
		b, _ := mediaFixture(t)
		if e := b.assets["base79.tgz"].file.Close(); e != nil {
			t.Fatal(e)
		}
		deadline := errors.New("original held-file read deadline")
		joined := false
		// Sweep a bounded range of original guards; do not rely on map ordering.
		for failAt := 1; failAt <= 2*len(b.assets)+12 && !joined; failAt++ {
			calls := 0
			e := b.CheckRoutes(func() error {
				calls++
				if calls >= failAt {
					return deadline
				}
				return nil
			})
			if e == nil {
				t.Fatal("closed authenticated input passed")
			}
			joined = errors.Is(e, os.ErrClosed) && errors.Is(e, deadline)
		}
		if !joined {
			t.Fatal("no held-file read retained its simultaneous original deadline")
		}
	})
}

func TestBundleFailedWorkerRetainsDeadlineAfterJoining(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "closed.bin")
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	b := &Bundle{assets: map[string]heldAsset{"closed.bin": {file: f, pin: Asset{Bytes: 1}}}}
	r := BundleReport{Digests: map[string]string{}}
	deadline := errors.New("original deadline at joined-reader completion")
	calls := 0
	e = b.verifyAssets(func() error {
		calls++
		if calls >= 2 {
			return deadline
		}
		return nil
	}, &r, map[string]bool{})
	if !errors.Is(e, os.ErrClosed) || !errors.Is(e, deadline) || len(r.Work) != 1 || r.Work[0].Error == "" || r.SignatureVerified || r.NativeAdmission {
		t.Fatal("joined reader lost its original I/O/deadline or invented success", r, e)
	}
}

func TestBundleConcurrentFailuresRetainEveryObservedAsset(t *testing.T) {
	// Closed actual host files produce independent ReadAt failures. Source mode
	// retains each attempted worker's diagnostic; every such failure must also
	// survive in the returned error. Cancellation may prevent queued attempts.
	for attempt := range 32 {
		b := &Bundle{assets: map[string]heldAsset{}, indexes: map[string]Inventory{}}
		for _, name := range []string{"a.bin", "b.bin"} {
			f, e := os.CreateTemp(t.TempDir(), name)
			if e != nil {
				t.Fatal(e)
			}
			if e = f.Close(); e != nil {
				t.Fatal(e)
			}
			b.assets[name] = heldAsset{file: f, pin: Asset{Bytes: 1}}
		}
		r := BundleReport{Digests: map[string]string{}}
		e := b.verifyAssets(func() error { return nil }, &r, map[string]bool{})
		if e == nil || r.SignatureVerified || r.NativeAdmission || r.Assets != 0 || len(r.Work) < 1 || len(r.Work) > 2 {
			t.Fatal("failed readers accepted or attempted work lost", r, e)
		}
		for _, work := range r.Work {
			if work.Error == "" || !strings.Contains(e.Error(), work.Asset+": "+work.Error) {
				t.Fatalf("attempt %d: observed %s failure discarded: %v", attempt, work.Asset, e)
			}
		}
	}
}

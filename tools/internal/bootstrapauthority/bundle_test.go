// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func syntheticBundle(t *testing.T) (string, []byte, []byte, Pins) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	makeKey := func() ([]byte, ed25519.PrivateKey, []byte) {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		id := make([]byte, 8)
		if _, e = rand.Read(id); e != nil {
			t.Fatal(e)
		}
		return []byte("untrusted comment: generated only in test memory\n" + base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id...), pub...)) + "\n"), priv, id
	}
	base, bpriv, bid := makeKey()
	patch, ppriv, pid := makeKey()
	sign := func(body []byte, priv ed25519.PrivateKey, id []byte) []byte {
		return append([]byte("untrusted comment: ephemeral test fixture\n"+base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id...), ed25519.Sign(priv, body)...))+"\n"), body...)
	}
	pins := Pins{Keys: map[string]Key{"base": {SHA256: fmt.Sprintf("%x", sha256.Sum256(base))}, "syspatch": {SHA256: fmt.Sprintf("%x", sha256.Sum256(patch))}}, Assets: map[string]Asset{}}
	put := func(name string, body []byte) {
		if e := os.WriteFile(filepath.Join(dir, name), body, 0600); e != nil {
			t.Fatal(e)
		}
		pins.Assets[name] = Asset{Bytes: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256(body))}
	}
	checksum := func(name string) string { return fmt.Sprintf("SHA256 (%s) = %s\n", name, pins.Assets[name].SHA256) }
	for _, n := range []string{"base79.tgz", "comp79.tgz", "bsd.mp", "bsd", "miniroot79.img", "INSTALL.amd64", "src.tar.gz", "sys.tar.gz"} {
		if n == "base79.tgz" || n == "comp79.tgz" {
			put(n, testArchive(t, []*tar.Header{{Name: "usr/include", Typeflag: tar.TypeDir, Mode: 0755}}, [][]byte{nil}))
		} else {
			put(n, []byte("synthetic public content "+n))
		}
	}
	var binary strings.Builder
	embedded, e := PinnedInputs()
	if e != nil {
		t.Fatal(e)
	}
	var binaries []string
	for name := range embedded.Assets {
		if strings.HasPrefix(name, "syspatch79-") {
			binaries = append(binaries, name)
		}
	}
	slices.Sort(binaries)
	for n := 1; n <= 34; n++ {
		name := binaries[n-1]
		put(name, testArchive(t, nil, nil))
		binary.WriteString(checksum(name))
		put(fmt.Sprintf("%03d_fixture.patch.sig", n), sign([]byte(fmt.Sprint("source patch fixture", n)), bpriv, bid))
	}
	put("release-manifest.sig", sign([]byte(checksum("base79.tgz")+checksum("comp79.tgz")+checksum("bsd.mp")+checksum("bsd")+checksum("miniroot79.img")+checksum("INSTALL.amd64")), bpriv, bid))
	put("source-manifest.sig", sign([]byte(checksum("src.tar.gz")+checksum("sys.tar.gz")), bpriv, bid))
	put("syspatch-manifest.sig", sign([]byte(binary.String()), ppriv, pid))
	return dir, base, patch, pins
}
func TestBundleAuthenticationAndDrift(t *testing.T) {
	dir, base, patch, pins := syntheticBundle(t)
	check := func() error { return nil }
	b, r, e := verifyBundle(dir, base, patch, check, pins)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if r.Assets != 79 || r.SourcePatches != 34 || r.BinaryPatches != 34 || !r.SignatureVerified || r.NativeAdmission {
		t.Fatalf("unjustified authority report: %+v", r)
	}
	if e = b.RecheckBytes(check); e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(dir, "base79.tgz")
	data, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	data[0] ^= 1
	if e = os.WriteFile(name, data, 0600); e != nil {
		t.Fatal(e)
	}
	if e = b.RecheckBytes(check); e == nil {
		t.Fatal("changed public asset accepted")
	}
	if e = b.Close(); e != nil {
		t.Fatal(e)
	}
	if b.CheckRoutes(check) == nil {
		t.Fatal("closed bundle remains usable")
	}
}
func TestBundleRejectsUnownedOrIncompleteInputs(t *testing.T) {
	for _, mode := range []string{"key", "extra", "missing", "symlink", "hardlink", "mode", "bytes", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			dir, base, patch, pins := syntheticBundle(t)
			check := func() error { return nil }
			name := filepath.Join(dir, "base79.tgz")
			must := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			switch mode {
			case "key":
				base = append(base, 'x')
			case "extra":
				must(os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0600))
			case "missing":
				must(os.Remove(name))
			case "symlink":
				outside := filepath.Join(t.TempDir(), "outside")
				must(os.Rename(name, outside))
				must(os.Symlink(outside, name))
			case "hardlink":
				must(os.Link(name, filepath.Join(t.TempDir(), "outside")))
			case "mode":
				must(os.Chmod(name, 0644))
			case "bytes":
				data, e := os.ReadFile(name)
				must(e)
				data[0] ^= 1
				must(os.WriteFile(name, data, 0600))
			case "cancelled":
				check = func() error { return errors.New("original preparation deadline") }
			}
			b, r, e := verifyBundle(dir, base, patch, check, pins)
			if b != nil {
				defer b.Close()
			}
			if e == nil || r.SignatureVerified || r.NativeAdmission {
				t.Fatal("invalid bundle admitted")
			}
		})
	}
}
func TestEmbeddedPinsIndependentAndNativeKeyBoundary(t *testing.T) {
	first, e := PinnedInputs()
	if e != nil {
		t.Fatal(e)
	}
	delete(first.Assets, "base79.tgz")
	again, e := PinnedInputs()
	if e != nil || len(again.Assets) != 79 {
		t.Fatal("mutable embedded policy")
	}
	if _, _, e = ReadInstalledKeys(); e == nil && (runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Geteuid() != 0) {
		t.Fatal("host identity adopted as native")
	}
}

func TestBundleFailedReadersAreJoinedBeforeReturn(t *testing.T) {
	dir, base, patch, pins := syntheticBundle(t)
	var calls atomic.Int64
	original := errors.New("original read guard failure")
	check := func() error {
		if calls.Add(1) >= 400 {
			return original
		}
		return nil
	}
	b, report, e := verifyBundle(dir, base, patch, check, pins)
	if b != nil {
		defer b.Close()
	}
	if e == nil || !errors.Is(e, original) || report.SignatureVerified {
		t.Fatal("reader failure lost or accepted", e)
	}
	stopped := calls.Load()
	time.Sleep(10 * time.Millisecond)
	if calls.Load() != stopped {
		t.Fatal("a failed factory returned with unowned reader work")
	}
}

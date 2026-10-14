// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mediaFixture(t *testing.T) (*Bundle, string) {
	t.Helper()
	dir, base, patch, pins := syntheticBundle(t)
	b, _, e := verifyBundle(dir, base, patch, func() error { return nil }, pins)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = b.Close() })
	out, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return b, out
}
func TestFixedMediaReadbackAndRockRidgeNames(t *testing.T) {
	b, out := mediaFixture(t)
	check := func() error { return nil }
	name := filepath.Join(out, "install.iso")
	digest, e := b.WriteInstallerMedia(name, check)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	if digest != hashText(data) {
		t.Fatal("unbound media receipt")
	}
	if string(data[16*sector+1:16*sector+6]) != "CD001" || binary.LittleEndian.Uint32(data[16*sector+80:]) != uint32(len(data)/sector) {
		t.Fatal("ISO volume/length")
	}
	// Walk directory records independently of the writer, checking all exact
	// extent payloads and Rock Ridge case. No link/device/continuation allowed.
	var names []string
	for off := 20 * sector; data[off] != 0; off += int(data[off]) {
		r := data[off : off+int(data[off])]
		n := int(r[32])
		start := 33 + n
		if start%2 != 0 {
			start++
		}
		extra := r[start:]
		if n == 1 && r[33] < 2 {
			if r[33] == 0 && !bytes.HasPrefix(extra, []byte{'S', 'P', 7, 1, 0xbe, 0xef, 0}) {
				t.Fatal("SUSP root")
			}
			continue
		}
		if len(r)%2 != 0 || len(extra) < 44 || string(extra[:2]) != "PX" || extra[2] != 44 || binary.LittleEndian.Uint32(extra[4:]) != 0100444 || binary.LittleEndian.Uint32(extra[12:]) != 1 {
			t.Fatal("invalid POSIX file attributes")
		}
		extra = extra[44:]
		if len(extra) < 5 || string(extra[:2]) != "NM" || int(extra[2]) > len(extra) || extra[3] != 1 || extra[4] != 0 {
			t.Fatal("non-fixed RR extension")
		}
		nm := string(extra[5:extra[2]])
		names = append(names, nm)
		first := int(binary.LittleEndian.Uint32(r[2:])) * sector
		size := int(binary.LittleEndian.Uint32(r[10:]))
		var expected []byte
		if nm == "install.conf" {
			expected = []byte(InstallerResponse)
		} else {
			source := nm
			if source == "SHA256.sig" {
				source = "release-manifest.sig"
			}
			a := b.assets[source]
			expected = make([]byte, a.pin.Bytes)
			if _, e := a.file.ReadAt(expected, 0); e != nil {
				t.Fatal(e)
			}
		}
		if !bytes.Equal(data[first:first+size], expected) {
			t.Fatal("wrong extent payload", nm)
		}
	}
	if strings.Join(names, ",") != "base79.tgz,bsd,bsd.mp,comp79.tgz,INSTALL.amd64,install.conf,SHA256.sig" {
		t.Fatal(names)
	}
	if _, e = b.WriteInstallerMedia(name, check); e == nil {
		t.Fatal("existing image overwritten")
	}
	boot := filepath.Join(out, "miniroot79.img")
	if _, e = b.WriteInstallerBoot(boot, check); e != nil {
		t.Fatal(e)
	}
	if _, e = b.WriteInstallerBoot(boot, check); e == nil {
		t.Fatal("existing boot image overwritten")
	}
	if strings.Contains(InstallerResponse, "ssh-ed25519") || !strings.Contains(InstallerResponse, "Start sshd(8) by default = no") || !strings.Contains(InstallerResponse, "*************") {
		t.Fatal("public construction config acquired access")
	}
}
func hashText(b []byte) string { return fmtDigest(sha256.Sum256(b)) }
func fmtDigest(d [32]byte) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 64)
	for i, v := range d {
		b[i*2] = digits[v>>4]
		b[i*2+1] = digits[v&15]
	}
	return string(b)
}
func TestMediaRejectsChangedBytesPaddingAndInventory(t *testing.T) {
	var files []mediaFile
	for _, n := range []string{"base79.tgz", "bsd", "bsd.mp", "comp79.tgz", "INSTALL.amd64", "install.conf", "SHA256.sig"} {
		b := []byte(n)
		files = append(files, mediaFile{n, bytes.NewReader(b), int64(len(b)), sha256.Sum256(b)})
	}
	l, e := newMediaLayout(files)
	if e != nil {
		t.Fatal(e)
	}
	check := func() error { return nil }
	var w bytes.Buffer
	if e = l.write(&w, check); e != nil {
		t.Fatal(e)
	}
	data := w.Bytes()
	for _, off := range []int{0, 16*sector + 80, 18*sector + 2, 20*sector + 33, 21 * sector, len(data) - 1} {
		bad := bytes.Clone(data)
		bad[off] ^= 1
		if l.compare(bytes.NewReader(bad), int64(len(bad)), check) == nil {
			t.Fatal("changed media accepted", off)
		}
	}
	if l.compare(bytes.NewReader(data), int64(len(data)-1), check) == nil {
		t.Fatal("truncated image accepted")
	}
	for _, bad := range [][]mediaFile{files[:5], append(append([]mediaFile{}, files...), files[0])} {
		if _, e := newMediaLayout(bad); e == nil {
			t.Fatal("wrong inventory accepted")
		}
	}
	files[0].name = "../escape"
	if _, e := newMediaLayout(files); e == nil {
		t.Fatal("wrong name accepted")
	}
	files[0].name = "base79.tgz"
	files[0].size = 513 << 20
	if _, e := newMediaLayout(files); e == nil {
		t.Fatal("oversized file accepted")
	}
	original := errors.New("original owner deadline")
	if e = l.compare(bytes.NewReader(data), int64(len(data)), func() error { return original }); !errors.Is(e, original) {
		t.Fatal("deadline hidden", e)
	}
}
func TestMediaFailsSourceMutationCancellationAndOutputLinks(t *testing.T) {
	for _, kind := range []string{"source", "expired", "symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			b, out := mediaFixture(t)
			name := filepath.Join(out, "image.iso")
			check := func() error { return nil }
			switch kind {
			case "source":
				a := b.assets["bsd"]
				if e := os.WriteFile(a.file.Name(), bytes.Repeat([]byte{'x'}, int(a.pin.Bytes)), 0600); e != nil {
					t.Fatal(e)
				}
			case "expired":
				check = func() error { return io.ErrClosedPipe }
			case "symlink":
				if e := os.Symlink("not-created", name); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				original := filepath.Join(out, "original")
				if e := os.WriteFile(original, []byte("preserve"), 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Link(original, name); e != nil {
					t.Fatal(e)
				}
			}
			if digest, e := b.WriteInstallerMedia(name, check); e == nil || digest != "" {
				t.Fatal("invalid media sealed", digest, e)
			}
		})
	}
}

func TestMediaRejectsNamespaceGrowthAfterAuthentication(t *testing.T) {
	b, out := mediaFixture(t)
	if e := os.WriteFile(filepath.Join(b.path, "unreviewed"), []byte("extra"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := b.CheckRoutes(func() error { return nil }); e == nil {
		t.Fatal("late namespace member accepted")
	}
	if digest, e := b.WriteInstallerMedia(filepath.Join(out, "image.iso"), func() error { return nil }); e == nil || digest != "" {
		t.Fatal("late namespace member sealed")
	}
}

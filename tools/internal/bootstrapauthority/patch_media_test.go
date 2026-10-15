// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPatchMediaHasCompleteNonStraddlingClosedNamespace(t *testing.T) {
	b, out := mediaFixture(t)
	path := filepath.Join(out, "patch.iso")
	digest, e := b.WritePatchMedia(path, func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(path)
	if e != nil || hashText(data) != digest {
		t.Fatal("patch media receipt", e)
	}
	rootSize := int(binary.LittleEndian.Uint32(data[16*sector+166:]))
	if rootSize <= sector || rootSize > 16*sector {
		t.Fatal("multiple sector directory not exercised", rootSize)
	}
	pins, _ := PinnedInputs()
	expected, e := expectedPatchList(pins)
	if e != nil {
		t.Fatal(e)
	}
	names := map[string]bool{}
	for off := 20 * sector; off < 20*sector+rootSize; {
		n := int(data[off])
		if n == 0 {
			off = (off/sector + 1) * sector
			continue
		}
		if off/sector != (off+n-1)/sector {
			t.Fatal("record straddles sector")
		}
		r := data[off : off+n]
		off += n
		length := int(r[32])
		if length == 1 && r[33] < 2 {
			continue
		}
		start := 33 + length
		if start%2 != 0 {
			start++
		}
		extra := r[start:]
		if len(extra) < 49 || string(extra[:2]) != "PX" || extra[2] != 44 || string(extra[44:46]) != "NM" {
			t.Fatal("RR fields")
		}
		name := string(extra[49 : 44+int(extra[46])])
		if names[name] {
			t.Fatal("duplicate media member")
		}
		names[name] = true
		var want []byte
		switch name {
		case "image-stage.sh":
			want = imageStage
		case "expected.lst":
			want = expected
		default:
			source := name
			if name == "SHA256.sig" {
				source = "syspatch-manifest.sig"
			}
			a, ok := b.assets[source]
			if !ok {
				t.Fatal("unknown media member", name)
			}
			want = make([]byte, a.pin.Bytes)
			if _, e := a.file.ReadAt(want, 0); e != nil {
				t.Fatal(e)
			}
		}
		first, size := int(binary.LittleEndian.Uint32(r[2:]))*sector, int(binary.LittleEndian.Uint32(r[10:]))
		if !bytes.Equal(want, data[first:first+size]) {
			t.Fatal("wrong patch extent", name)
		}
	}
	if len(names) != 37 {
		t.Fatal("incomplete patch media", len(names))
	}
	for _, name := range patchMediaNames() {
		if !names[name] {
			t.Fatal("missing patch media member", name)
		}
	}
	if _, e = b.WritePatchMedia(path, func() error { return nil }); e == nil {
		t.Fatal("existing patch media overwritten")
	}
}
func TestPatchApplicabilityPinsSelectedSetsAndEveryPatch(t *testing.T) {
	pins, e := PinnedInputs()
	if e != nil {
		t.Fatal(e)
	}
	expected, e := expectedPatchList(pins)
	if e != nil {
		t.Fatal(e)
	}
	list := strings.Split(strings.TrimSpace(string(expected)), "\n")
	if len(list) != 31 {
		t.Fatal("applicability count")
	}
	for _, name := range []string{"001_xserver", "020_xserver", "032_xserver"} {
		if strings.Contains(string(expected), name) {
			t.Fatal("absent X set falsely patched")
		}
	}
	for _, name := range []string{"base79.tgz", "comp79.tgz", "bsd.mp", "syspatch79-030_uidrange.tgz"} {
		old := pins.Assets[name]
		changed := old
		changed.SHA256 = strings.Repeat("0", 64)
		pins.Assets[name] = changed
		if _, e := expectedPatchList(pins); e == nil {
			t.Fatal("stale applicability accepted", name)
		}
		pins.Assets[name] = old
	}
}

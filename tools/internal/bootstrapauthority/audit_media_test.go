// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func auditImageFixture(t *testing.T, dir string) string {
	t.Helper()
	data := make([]byte, 128)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 12})
	binary.LittleEndian.PutUint16(data[16:], 2)
	binary.LittleEndian.PutUint16(data[18:], 62)
	name := filepath.Join(dir, "host-cross-build")
	if e := os.WriteFile(name, data, 0500); e != nil {
		t.Fatal(e)
	}
	return name
}
func TestConstructionAuditMediaExactAssetsAndBoundedCrossBuild(t *testing.T) {
	b, out := mediaFixture(t)
	image := auditImageFixture(t, out)
	output := filepath.Join(out, "audit.iso")
	r, e := b.WriteConstructionAuditMedia(output, image, func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(output)
	if e != nil || r.Files != 85 || hashText(data) != r.SHA256 {
		t.Fatal(r, e)
	}
	contents := map[string][]byte{}
	size := int(binary.LittleEndian.Uint32(data[16*sector+166:]))
	for off := 20 * sector; off < 20*sector+size; {
		n := int(data[off])
		if n == 0 {
			off = (off/sector + 1) * sector
			continue
		}
		if off/sector != (off+n-1)/sector {
			t.Fatal("straddling record")
		}
		record := data[off : off+n]
		off += n
		l := int(record[32])
		if l == 1 && record[33] < 2 {
			continue
		}
		start := 33 + l
		if start%2 != 0 {
			start++
		}
		rr := record[start:]
		if len(rr) < 49 || string(rr[:2]) != "PX" || string(rr[44:46]) != "NM" {
			t.Fatal("RR shape")
		}
		name := string(rr[49 : 44+int(rr[46])])
		if _, ok := contents[name]; ok {
			t.Fatal("duplicate name")
		}
		first := int(binary.LittleEndian.Uint32(record[2:])) * sector
		bytes := int(binary.LittleEndian.Uint32(record[10:]))
		contents[name] = data[first : first+bytes]
	}
	if len(contents) != 85 {
		t.Fatal(len(contents))
	}
	names := strings.Split(strings.TrimSpace(string(contents["assets.lst"])), "\n")
	if len(names) != 79 {
		t.Fatal("bundle list")
	}
	for _, name := range names {
		a, ok := b.assets[name]
		if !ok {
			t.Fatal(name)
		}
		want := make([]byte, a.pin.Bytes)
		if _, e := a.file.ReadAt(want, 0); e != nil || !bytes.Equal(want, contents[name]) {
			t.Fatal("asset bytes", name, e)
		}
	}
	want, e := os.ReadFile(image)
	if e != nil || !bytes.Equal(want, contents["audit.bin"]) || string(contents["audit.sha256"]) != hashText(want)+"\n" || r.AuditImageSHA256 != hashText(want) {
		t.Fatal("cross-build binding", e)
	}
	if _, e := b.WriteConstructionAuditMedia(output, image, func() error { return nil }); e == nil {
		t.Fatal("overwrite")
	}
	for _, mode := range []string{"foreign", "symlink", "expired"} {
		t.Run(mode, func(t *testing.T) {
			b, out := mediaFixture(t)
			image := auditImageFixture(t, out)
			check := func() error { return nil }
			switch mode {
			case "foreign":
				if e := os.Chmod(image, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(image, bytes.Repeat([]byte("x"), 128), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				alias := filepath.Join(out, "alias")
				if e := os.Symlink(image, alias); e != nil {
					t.Fatal(e)
				}
				image = alias
			case "expired":
				check = func() error { return errors.New("original deadline") }
			}
			r, e := b.WriteConstructionAuditMedia(filepath.Join(out, "rejected.iso"), image, check)
			if e == nil || r.SHA256 != "" {
				t.Fatal(r, e)
			}
		})
	}
}

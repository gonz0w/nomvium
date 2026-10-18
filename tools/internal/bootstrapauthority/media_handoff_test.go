// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMediaCompletionUsesOriginalOutputAndBundle(t *testing.T) {
	for _, mode := range []string{"good", "output-bytes", "output-route", "source", "closed-and-late", "missing-and-late", "nil-guard"} {
		t.Run(mode, func(t *testing.T) {
			b, dir := mediaFixture(t)
			name := filepath.Join(dir, "private-output")
			f, e := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			if _, e = f.WriteString("original"); e != nil {
				t.Fatal(e)
			}
			before, e := f.Stat()
			if e != nil {
				t.Fatal(e)
			}
			must := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			deadline := errors.New("original media completion deadline")
			check := func() error { return nil }
			switch mode {
			case "output-bytes":
				must(os.WriteFile(name, []byte("modified"), 0600))
				must(os.Chtimes(name, before.ModTime(), before.ModTime()))
			case "output-route":
				must(os.Rename(name, name+".old"))
				must(os.WriteFile(name, []byte("original"), 0600))
			case "source":
				must(os.Chmod(b.assets["base79.tgz"].file.Name(), 0400))
			case "closed-and-late":
				must(f.Close())
			case "missing-and-late":
				must(os.Remove(name))
			case "nil-guard":
				check = nil
			}
			if strings.HasSuffix(mode, "-and-late") {
				calls := 0
				check = func() error {
					calls++
					if calls > 1 {
						return deadline
					}
					return nil
				}
			}
			e = b.checkMediaOutput(f, before, name, check)
			if mode == "good" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("drifted/late output or source admitted")
			}
			if strings.HasSuffix(mode, "-and-late") {
				want := os.ErrClosed
				if mode == "missing-and-late" {
					want = os.ErrNotExist
				}
				if !errors.Is(e, want) || !errors.Is(e, deadline) {
					t.Fatal("media read/route/deadline lost", e)
				}
			}
		})
	}
}

func TestMediaPublicWritersWithholdReceiptsOnOriginalDeadline(t *testing.T) {
	for _, mode := range []string{"installer", "boot", "patch", "audit"} {
		t.Run(mode, func(t *testing.T) {
			b, dir := mediaFixture(t)
			output := filepath.Join(dir, "unqualified.iso")
			image := auditImageFixture(t, dir)
			deadline := errors.New("original deadline after media creation")
			check := func() error {
				if _, e := os.Lstat(output); e == nil {
					return deadline
				}
				return nil
			}
			var digest string
			var e error
			switch mode {
			case "installer":
				digest, e = b.WriteInstallerMedia(output, check)
			case "boot":
				digest, e = b.WriteInstallerBoot(output, check)
			case "patch":
				digest, e = b.WritePatchMedia(output, check)
			case "audit":
				var r AuditMediaReport
				r, e = b.WriteConstructionAuditMedia(output, image, check)
				digest = r.SHA256
				if r.Files != 0 || r.InstalledObjects != 0 || r.AuditImageSHA256 != "" {
					t.Fatal("failed media carried successful report", r)
				}
			}
			if digest != "" || !errors.Is(e, deadline) {
				t.Fatal("failed media sealed a digest or lost original deadline", digest, e)
			}
			// Failed private output is deliberately preserved, never retried/repaired.
			if _, e := os.Lstat(output); e != nil {
				t.Fatal("failed output evidence discarded", e)
			}
		})
	}
}

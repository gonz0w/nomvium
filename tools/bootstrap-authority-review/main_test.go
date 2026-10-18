// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditOriginalDeadlinePrecedesKeysAndOutputCreation(t *testing.T) {
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	for _, mode := range []string{"--review", "--review-sources", "--prepare-media", "--prepare-patch-media", "--prepare-audit-media", "--native-audit", "--native-construction-audit"} {
		t.Run(mode, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "must-not-create")
			os.Args = []string{"audit", mode}
			if mode != "--native-audit" && mode != "--native-construction-audit" {
				os.Args = append(os.Args, "missing-bundle", "missing-base-key", "missing-patch-key")
				if mode == "--prepare-audit-media" {
					os.Args = append(os.Args, "missing-image")
				}
				if mode != "--review" && mode != "--review-sources" {
					os.Args = append(os.Args, out)
				}
			}
			var r auditResult
			e := run(time.Now().Add(-121*time.Second), &r)
			if !errors.Is(e, context.DeadlineExceeded) || r.InstalledKeys || r.InstalledCompared || r.Report.SignatureVerified || r.Report.NativeAdmission || r.AuditMedia != nil || r.InstallerMediaSHA256 != "" || r.InstallerBootSHA256 != "" || r.PatchMediaSHA256 != "" {
				t.Fatal("expired original entry performed or claimed work", r, e)
			}
			if _, e := os.Lstat(out); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("expired entry created output", e)
			}
		})
	}
}

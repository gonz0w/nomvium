// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Explicit host-only profiling of the fixed, public, authenticated lab corpus.
// Ordinary tests need no downloaded assets. This never qualifies a native
// runtime, accepts a supplied target or changes an authentication/time bound.
func BenchmarkReviewSourceCost(b *testing.B) {
	if runtime.GOOS == "openbsd" {
		b.Skip("host profile only; use the independently owned native audit")
	}
	root, e := filepath.Abs("../../..")
	if e != nil {
		b.Fatal(e)
	}
	base, e := os.ReadFile(filepath.Join(root, ".tools/openbsd-unbound-source/openbsd-79-base.pub"))
	if e != nil {
		b.Fatal("prepare the fixed public lab assets first: ", e)
	}
	patch, e := os.ReadFile(filepath.Join(root, ".tools/openbsd-patches/openbsd-79-syspatch.pub"))
	if e != nil {
		b.Fatal(e)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		bundle, report, e := VerifyBundleSources(filepath.Join(root, ".tools/bootstrap-authority-inputs/bundle"), base, patch, ctx.Err)
		if e != nil {
			cancel()
			b.Fatal(e)
		}
		e = bundle.Close()
		cancel()
		if e != nil {
			b.Fatal(e)
		}
		s := report.SourceLineage
		if !report.SignatureVerified || report.NativeAdmission || report.Assets != 79 || s == nil || s.NativeAdmission || s.Files != 490 || s.SignedHeadersCompared != 8 || s.SHA256 != "52d93608b771cb80b14b2344090fef28fb8ced5f2c4f47fcb81e91aefeb3e92d" {
			b.Fatal("changed or incomplete public source corpus")
		}
	}
}

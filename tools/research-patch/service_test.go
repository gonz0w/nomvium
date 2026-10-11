// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestServiceFoundationIndependentValues(t *testing.T) {
	patch, plan := ServiceFoundation()
	if sha256.Sum256(patch) != plan.PatchSHA256 || len(plan.Files) != 6 {
		t.Fatal("reviewed partial patch identity differs")
	}
	patch[0] ^= 1
	delete(plan.Files, "daemon/worker.c")
	other, independent := ServiceFoundation()
	if sha256.Sum256(other) != independent.PatchSHA256 || len(independent.Files) != 6 {
		t.Fatal("caller modified compiled-in reviewed state")
	}
}

func TestServiceFoundationManifestAgreesWithCompiledPlan(t *testing.T) {
	data, err := os.ReadFile("fixtures/udp-service.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Scope string                                    `json:"scope"`
		Patch string                                    `json:"patch_sha256"`
		Files map[string]struct{ Before, After string } `json:"files"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	_, plan := ServiceFoundation()
	if manifest.Scope != "partial-service-foundation-v1" || serviceDigest(manifest.Patch) != plan.PatchSHA256 || len(manifest.Files) != len(plan.Files) {
		t.Fatal("review artifact differs from compiled trust boundary")
	}
	for name, id := range manifest.Files {
		if (Identity{Before: serviceDigest(id.Before), After: serviceDigest(id.After)}) != plan.Files[name] {
			t.Fatal("reviewed target differs", name)
		}
	}
}

// Explicit opt-in supplies public hash-pinned reconstructed preimages. This is
// a read-only portable exact-application check, not native authentication/copy.
func TestServiceFoundationPinnedSources(t *testing.T) {
	root := os.Getenv("NOMVIUM_SERVICE_SOURCE")
	if root == "" {
		t.Skip("set NOMVIUM_SERVICE_SOURCE to six public pinned source preimages")
	}
	sources := make(map[string][]byte)
	for _, name := range Targets() {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		sources[name] = data
	}
	patch, plan := ServiceFoundation()
	outputs, err := Check(patch, sources, plan)
	if err != nil || len(outputs) != 6 {
		t.Fatalf("partial patch rejected: %v", err)
	}
	for name, data := range outputs {
		if sha256.Sum256(data) != plan.Files[name].After {
			t.Fatal("postimage disagreement", name)
		}
		still, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || !bytes.Equal(still, sources[name]) {
			t.Fatal("original source changed", name, err)
		}
	}
	// A later target mismatch must reject every output without partial admission.
	sources["daemon/unbound.c"][0] ^= 1
	if partial, err := Check(patch, sources, plan); err == nil || partial != nil {
		t.Fatal("altered final preimage admitted partial output")
	}
	t.Log("six exact partial postimages accepted, original files unchanged, drift rejected without partial output")
}

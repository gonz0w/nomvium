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

func TestPendingLifetimeFoundationIdentitiesAndIndependence(t *testing.T) {
	data, err := os.ReadFile("fixtures/udp-pending.json")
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
	patch, plan := PendingLifetimeFoundation()
	if manifest.Scope != "partial-pending-lifetime-v1" || sha256.Sum256(patch) != plan.PatchSHA256 || serviceDigest(manifest.Patch) != plan.PatchSHA256 || len(manifest.Files) != 6 {
		t.Fatal("cumulative reviewed identities differ")
	}
	for name, id := range manifest.Files {
		if (Identity{Before: serviceDigest(id.Before), After: serviceDigest(id.After)}) != plan.Files[name] {
			t.Fatal("reviewed target differs", name)
		}
	}
	patch[0] ^= 1
	delete(plan.Files, "util/netevent.c")
	other, independent := PendingLifetimeFoundation()
	if sha256.Sum256(other) != independent.PatchSHA256 || len(independent.Files) != 6 {
		t.Fatal("caller mutated later cumulative plan")
	}
	_, earlier := InitialTimerFoundation()
	if earlier.Files["util/netevent.c"].After == independent.Files["util/netevent.c"].After {
		t.Fatal("historical initial-timer artifact was replaced")
	}
}

// Read-only portable application; source provenance/native copying are separate.
func TestPendingLifetimeFoundationPinnedSources(t *testing.T) {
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
	patch, plan := PendingLifetimeFoundation()
	outputs, err := Check(patch, sources, plan)
	if err != nil || len(outputs) != 6 {
		t.Fatalf("cumulative pending patch rejected: %v", err)
	}
	for name, data := range outputs {
		if sha256.Sum256(data) != plan.Files[name].After {
			t.Fatal("cumulative postimage disagreement", name)
		}
		still, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || !bytes.Equal(still, sources[name]) {
			t.Fatal("original source changed", name, err)
		}
	}
	sources["daemon/unbound.c"][0] ^= 1
	if partial, err := Check(patch, sources, plan); err == nil || partial != nil {
		t.Fatal("final preimage drift admitted partial output")
	}
	t.Log("six cumulative postimages accepted, originals unchanged, drift rejected without partial output")
}

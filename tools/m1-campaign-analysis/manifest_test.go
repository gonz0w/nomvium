// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestManifest(t *testing.T, body string) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.sha256")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path, fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
}

func TestManifestPilot(t *testing.T) {
	dir := t.TempDir()
	var capture bytes.Buffer
	err := generated(2048, 55)(func(b []byte) error { _, err := capture.Write(b); return err })
	if err != nil {
		t.Fatal(err)
	}
	// These two files form one byte stream in canonical numeric chunk order.
	packet := capture.Bytes()
	split := 1024 * (headerBytes + 2)
	for i, chunk := range [][]byte{packet[:split], packet[split:]} {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%04d.bin", i)), chunk, 0600); err != nil {
			t.Fatal(err)
		}
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(packet))
	path, digest := writeTestManifest(t, hash+"  pilot\n")
	args := []string{"--capture-manifest", path, digest, "pilot", dir}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	rows := json.NewDecoder(&out)
	var minute, complete intervalReport
	if err := rows.Decode(&minute); err != nil {
		t.Fatal(err)
	}
	if err := rows.Decode(&complete); err != nil {
		t.Fatal(err)
	}
	if minute.ManifestDigest != "" || complete.ManifestDigest != digest || complete.Digest != hash || complete.Kind != "interval_complete" || complete.Chunks != 2 {
		t.Fatal("missing or premature capture evidence")
	}
	packet[len(packet)-1] ^= 1 // Structurally valid replacement of retained reply data.
	if err := os.WriteFile(filepath.Join(dir, "0001.bin"), packet[split:], 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(args, &out); err == nil || !strings.Contains(err.Error(), "capture SHA-256 mismatch") || strings.Contains(out.String(), "interval_complete") {
		t.Fatalf("accepted changed capture: %v", err)
	}
	args[2] = strings.Repeat("0", 64)
	out.Reset()
	if err := run(args, &out); err == nil || out.Len() != 0 {
		t.Fatal("accepted unpinned manifest or emitted evidence")
	}
}

func TestCampaignCaptureRoles(t *testing.T) {
	specs := append([]intervalSpec(nil), campaign...)
	var sources []chunkSource
	var lines []string
	for i := range specs {
		specs[i].slots = 8
		source := generated(8, uint32(i+1))
		sources = append(sources, source)
		h := sha256.New()
		if err := source(func(b []byte) error { _, err := h.Write(b); return err }); err != nil {
			t.Fatal(err)
		}
		lines = append([]string{fmt.Sprintf("%x  %s", h.Sum(nil), specs[i].name)}, lines...)
	}
	body := strings.Join(lines, "\n") + "\n"
	path, digest := writeTestManifest(t, body)
	m, err := loadCaptureManifest(path, digest, specs)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runIntervals(specs, sources, "campaign", nil, m, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), digest) != 7 || strings.Count(out.String(), "paired_latency") != 3 || !strings.Contains(out.String(), "campaign_complete") {
		t.Fatal("campaign receipts incomplete")
	}
	sources[2], sources[3] = sources[3], sources[2]
	out.Reset()
	if err := runIntervals(specs, sources, "campaign", nil, m, &out); err == nil || !strings.Contains(err.Error(), "pair2_with") {
		t.Fatal("swapped pair accepted", err)
	}
	if strings.Count(out.String(), "interval_complete") != 2 || strings.Count(out.String(), "paired_latency") != 1 || strings.Contains(out.String(), "campaign_complete") {
		t.Fatal("invalidated role produced completion")
	}
	for _, invalid := range []string{
		strings.Join(lines[:6], "\n"), body + lines[0], strings.Replace(body, "pair1_with\n", "pair1_without\n", 1),
		strings.Replace(body, "soak", "arm", 1), strings.Replace(body, "  ", " ", 1),
		"g" + body[1:], strings.ToUpper(body), strings.Repeat(" ", 1025),
	} {
		path, digest := writeTestManifest(t, invalid)
		if _, err := loadCaptureManifest(path, digest, specs); err == nil {
			t.Fatal("accepted malformed capture manifest")
		}
	}
}

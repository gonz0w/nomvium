// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWireNameBoundsAndCanonicalization(t *testing.T) {
	wire, err := nameWire("OK.Secure.TEST.")
	if err != nil || !bytes.Equal(wire, []byte("\x02ok\x06secure\x04test\x00")) {
		t.Fatalf("canonical wire name: %x, %v", wire, err)
	}
	for _, name := range []string{"relative", "a..test.", strings.Repeat("x", 64) + ".", "é.test.",
		strings.Repeat(strings.Repeat("a", 63)+".", 4)} {
		if _, err := nameWire(name); err == nil {
			t.Fatalf("accepted invalid fixture name %q", name)
		}
	}
}

func TestCorruptDataCannotVerifySignature(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	rr := a("ok."+apex, 30)
	now := time.Unix(1791489600, 0)
	text := signature(rr, private, keyTag(keyData(public)), now)
	fields := strings.Fields(text)
	sig, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
	if err != nil {
		t.Fatal(err)
	}
	_, payload := signedPayload(rr, ttl, keyTag(keyData(public)), now.Add(-48*time.Hour), now.Add(24*time.Hour))
	if !ed25519.Verify(public, payload, sig) {
		t.Fatal("fixture signature invalid")
	}
	payload[len(payload)-1] ^= 1
	if ed25519.Verify(public, payload, sig) {
		t.Fatal("altered data still verifies")
	}
}

func TestFixtureWriterDoesNotOverwriteDirectoryOrPersistPrivateKeys(t *testing.T) {
	output := filepath.Join(t.TempDir(), "fixture")
	if err := generate(output, time.Unix(1791489600, 0)); err != nil {
		t.Fatal(err)
	}
	if err := generate(output, time.Unix(1791489601, 0)); err == nil {
		t.Fatal("existing fixture overwritten")
	}
	files, err := os.ReadDir(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 6 {
		t.Fatalf("unexpected files: %v", files)
	}
	zone, err := os.ReadFile(filepath.Join(output, "secure.zone"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(zone, []byte("bogus.secure.test. 120 IN A 192.0.2.99")) ||
		!bytes.Contains(zone, []byte("unsigned.secure.test. 120 IN NSEC")) {
		t.Fatal("corrupted answer or unsigned delegation missing")
	}
}

func FuzzNameWire(f *testing.F) {
	f.Add("ok.secure.test.")
	f.Add(".")
	f.Add("a..test.")
	f.Fuzz(func(t *testing.T, name string) {
		wire, err := nameWire(name)
		if err == nil && (len(wire) > 255 || len(wire) == 0 || wire[len(wire)-1] != 0) {
			t.Fatalf("invalid successful encoding: %x", wire)
		}
	})
}

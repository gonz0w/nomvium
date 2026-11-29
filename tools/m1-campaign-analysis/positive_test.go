// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const startText = "2026-11-29T12:00:00Z"
const endText = "2026-12-01T12:00:00Z"

func signingFixture(t *testing.T) (*positiveTrust, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("secure.test. 3600 IN DNSKEY 257 3 15 " + base64.StdEncoding.EncodeToString(pub) + "\n")
	path := filepath.Join(t.TempDir(), "anchor")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := loadPositiveTrust(path, fmt.Sprintf("%x", sha256.Sum256(body)), startText, endText)
	if err != nil {
		t.Fatal(err)
	}
	return p, priv, path
}

// Build a one-record RRset in canonical form before signing. The received
// packet below may carry compressed owners and aged TTLs in any RR order.
func fixtureSig(p *positiveTrust, priv ed25519.PrivateKey, name string, kind uint16, data []byte) []byte {
	be := binary.BigEndian
	h := be.AppendUint16(nil, kind)
	h = append(h, 15, 3)
	h = be.AppendUint32(h, 3600)
	h = be.AppendUint32(h, uint32(p.end.Unix()))
	h = be.AppendUint32(h, uint32(p.start.Unix()))
	h = be.AppendUint16(h, p.tag)
	h = append(h, []byte("\x06secure\x04test\x00")...)
	rr := answerRR([]byte(wireName(name)), kind, data)
	be.PutUint32(rr[len(wireName(name))+4:], 3600)
	return append(h, ed25519.Sign(priv, append(bytes.Clone(h), rr...))...)
}

func TestPositiveSignatureCoverage(t *testing.T) {
	p, priv, _ := signingFixture(t)
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	s.positive = p
	q := exampleQuery("aliasload01.secure.test", 1, false)
	owner := []byte{0xc0, 12}
	canonical := []byte(wireName("load01.secure.test."))
	addr := []byte{192, 0, 2, 1}
	a, c := answerRR(canonical, 1, addr), answerRR(owner, 5, canonical)
	aSig := answerRR(canonical, 46, fixtureSig(p, priv, "load01.secure.test.", 1, addr))
	cSig := answerRR(owner, 46, fixtureSig(p, priv, "aliasload01.secure.test.", 5, canonical))
	test := func(rrs ...[]byte) error { return s.checkReply(16, q, answerPacket(q, false, 0x81a0, rrs, nil)) }
	if err := test(aSig, c, a, cSig); err != nil {
		t.Fatal(err)
	}
	if err := test(c, a, cSig); err == nil {
		t.Fatal("missing target signature accepted")
	}
	if err := test(aSig, c, a); err == nil {
		t.Fatal("missing alias signature accepted")
	}
	if err := test(aSig, c, a, cSig, cSig); err == nil {
		t.Fatal("duplicate signature accepted")
	}
	changed := bytes.Clone(aSig)
	changed[len(changed)-1] ^= 1
	if err := test(changed, c, a, cSig); err == nil {
		t.Fatal("altered signature accepted")
	}
	ttl := bytes.Clone(c)
	binary.BigEndian.PutUint32(ttl[len(owner)+4:], 3601)
	if err := test(aSig, ttl, a, cSig); err == nil {
		t.Fatal("excessive data TTL accepted")
	}
	p.end = p.end.Add(time.Second)
	if err := test(aSig, c, a, cSig); err == nil {
		t.Fatal("expiration before end accepted")
	}
	p.end = p.end.Add(-time.Second)
	p.start = p.start.Add(-time.Second)
	if err := test(aSig, c, a, cSig); err == nil {
		t.Fatal("inception after start accepted")
	}
	p.start = p.start.Add(time.Second)
	p.key = make([]byte, ed25519.PublicKeySize)
	if err := test(aSig, c, a, cSig); err == nil {
		t.Fatal("wrong public key accepted")
	}
}

func TestAnchorAndWindowBindings(t *testing.T) {
	p, _, path := signingFixture(t)
	if _, err := loadPositiveTrust(path, "wrong", startText, endText); err == nil {
		t.Fatal("unbound anchor")
	}
	if _, err := loadPositiveTrust(path, p.digest, endText, startText); err == nil {
		t.Fatal("reversed time range")
	}
	if _, err := loadPositiveTrust(path, p.digest, "2026-11-29T12:00:00.5Z", endText); err == nil {
		t.Fatal("fractional time accepted")
	}
	if err := p.checkWindow(campaign); err != nil {
		t.Fatal(err)
	}
	p.end = p.start.Add(24 * time.Hour)
	if err := p.checkWindow(campaign); err == nil {
		t.Fatal("short campaign window")
	}
	if err := p.checkWindow([]intervalSpec{{"soak", soakSlots}}); err == nil {
		t.Fatal("omitted final deadline drain")
	}
}

func TestSignedPilotReceipt(t *testing.T) {
	p, priv, path := signingFixture(t)
	q := exampleQuery("load01.secure.test", 1, false)
	owner := []byte{0xc0, 12}
	data := []byte{192, 0, 2, 1}
	sig := fixtureSig(p, priv, "load01.secure.test.", 1, data)
	reply := answerPacket(q, false, 0x81a0, [][]byte{answerRR(owner, 1, data), answerRR(owner, 46, sig)}, nil)
	var chunk []byte
	for i := range 2048 {
		h := make([]byte, headerBytes)
		binary.BigEndian.PutUint32(h, uint32(i))
		if i == 0 {
			binary.BigEndian.PutUint16(h[13:], uint16(len(q)))
			binary.BigEndian.PutUint16(h[15:], uint16(len(reply)))
			h = append(h, q...)
			h = append(h, reply...)
		} else {
			h[12] = unsent
			binary.BigEndian.PutUint32(h[4:], math.MaxUint32)
		}
		chunk = append(chunk, h...)
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "0000.bin")
	if err := os.WriteFile(f, chunk, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--verify-positive-rrsigs", referenceFile, path, p.digest, startText, endText, "pilot", dir}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var report intervalReport
	rows := json.NewDecoder(&out)
	for rows.More() {
		if err := rows.Decode(&report); err != nil {
			t.Fatal(err)
		}
	}
	r := report.PositiveSignatures
	if report.Kind != "interval_complete" || r == nil || r.Replies != 1 || r.RRsets != 1 || r.Anchor != p.digest || !r.Start.Equal(p.start) || !r.End.Equal(p.end) {
		t.Fatal("incomplete signed receipt", r)
	}
	chunk[headerBytes+len(q)+len(reply)-1] ^= 1
	if err := os.WriteFile(f, chunk, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(args, &out); err == nil || !strings.Contains(err.Error(), "Ed25519") || strings.Contains(out.String(), "interval_complete") {
		t.Fatal("tampered signature produced completion", err)
	}
}

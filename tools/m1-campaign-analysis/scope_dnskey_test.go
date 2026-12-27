// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"
)

func TestScopeDNSKEY(t *testing.T) {
	trust, key, path := signingFixture(t)
	other, _, second := signingFixture(t)
	data := append([]byte{1, 1, 3, 15}, trust.key...)
	sig := fixtureSig(trust, key, "secure.test.", 48, data)
	q := append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, []byte(referenceApex)...)
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	q = append(append(q, 0, 48, 0, 1), opt...)
	owner := []byte{0xc0, 12}
	answers := [][]byte{answerRR(owner, 48, data), answerRR(owner, 46, sig)}
	for _, rr := range answers {
		binary.BigEndian.PutUint32(rr[6:], 3600)
	}
	for mode, flags := range map[string]uint16{"forward": 0x8500, "recursive": 0x8400} {
		args := []string{mode, path, trust.digest, startText, endText}
		w := answerPacket(q, false, flags, answers, nil)
		w[11] = 1
		w = append(w, opt...)
		var out bytes.Buffer
		if err := scopeDNSKEY(args, bytes.NewReader(w), &out); err != nil || out.String() != fmt.Sprintf("%x\n", sha256.Sum256(w)) {
			t.Fatal(mode, err, out.String())
		}
		reject := func(a []string, b []byte) {
			t.Helper()
			out.Reset()
			if scopeDNSKEY(a, bytes.NewReader(b), &out) == nil || out.Len() != 0 {
				t.Fatal("accepted changed DNSKEY evidence")
			}
		}
		for i := range w {
			bad := bytes.Clone(w)
			bad[i] ^= 1
			reject(args, bad)
		}
		reject(args, w[:len(w)-1])
		reject(args, append(w, 0))
		reject([]string{mode, second, other.digest, startText, endText}, w)
		reject([]string{mode, path, trust.digest, startText, "2026-12-01T12:00:01Z"}, w)
	}
}

// Exercise the wire parser with a structurally complete unsigned test
// vector. The generated-key test above covers successful verification.
func FuzzScopeDNSKEY(f *testing.F) {
	trust := &referenceTrust{key: make([]byte, 32)}
	w := append([]byte{0, 0, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 1}, referenceApex...)
	w = append(w, 0, 48, 0, 1)
	sig := make([]byte, 95)
	sig[1], sig[2] = 48, 15
	copy(sig[18:], referenceApex)
	for _, rr := range [][]byte{
		answerRR([]byte{0xc0, 12}, 48, append([]byte{1, 1, 3, 15}, trust.key...)),
		answerRR([]byte{0xc0, 12}, 46, sig),
	} {
		binary.BigEndian.PutUint32(rr[6:], 3600)
		w = append(w, rr...)
	}
	f.Add(append(w, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= 195 {
			_ = checkScopeDNSKEY(b, trust, false)
		}
	})
}

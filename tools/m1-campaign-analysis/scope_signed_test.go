// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"
)

func TestScopeSigned(t *testing.T) {
	trust, key, path := signingFixture(t)
	other, _, second := signingFixture(t)
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	verify := func(mode string, w []byte) {
		t.Helper()
		args := []string{mode, path, trust.digest, startText, endText}
		var out bytes.Buffer
		if err := scopeSigned(args, bytes.NewReader(w), &out); err != nil || out.String() != fmt.Sprintf("%x\n", sha256.Sum256(w)) {
			t.Fatal(mode, err, out.String())
		}
		reject := func(a []string, b []byte) {
			t.Helper()
			out.Reset()
			if scopeSigned(a, bytes.NewReader(b), &out) == nil || out.Len() != 0 {
				t.Fatal("accepted changed signed response")
			}
		}
		reject([]string{mode, second, other.digest, startText, endText}, w)
		reject([]string{mode, path, trust.digest, startText, "2026-12-01T12:00:01Z"}, w)
		reject(args, w[:len(w)-1])
		reject(args, append(bytes.Clone(w), make([]byte, 513)...))
		for i := range w {
			bad := bytes.Clone(w)
			bad[i] ^= 1
			if checkScopeSigned(bad, trust, mode) == nil {
				t.Fatalf("%s accepted changed byte %d", mode, i)
			}
		}
	}
	name := "load01.secure.test."
	q := append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, wireName(name)...)
	q = append(append(q, 0, 1, 0, 1), opt...)
	owner := []byte{0xc0, 12}
	data := []byte{192, 0, 2, 1}
	answers := [][]byte{answerRR(owner, 1, data), answerRR(owner, 46, fixtureSig(trust, key, name, 1, data))}
	verify("patched", authorityPacket(q, 0x8500, answers, trust, key))
	verify("privacy", authorityPacket(q, 0x8400, answers, trust, key))

	// Sign the canonical SOA, then compress both names on the wire.
	signed := func(offset byte, name string, kind uint16, wire, canonical []byte) [][]byte {
		owner := []byte{0xc0, offset}
		pair := [][]byte{answerRR(owner, kind, wire), answerRR(owner, 46, fixtureSig(trust, key, name, kind, canonical))}
		for _, rr := range pair {
			binary.BigEndian.PutUint32(rr[6:], 3600)
		}
		return pair
	}
	local := "local.secure.test."
	q = append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, wireName(local)...)
	q = append(append(q, 0, 43, 0, 1), opt...)
	soa := append([]byte("\x02ns\xc0\x12\x0ahostmaster\xc0\x12"), referenceSOA[len(referenceSOA)-20:]...)
	proof := signed(18, "secure.test.", 6, soa, []byte(referenceSOA))
	denial := func(bitmap byte) []byte {
		nsec := append([]byte(wireName("ns.secure.test.")), 0, 6, 64, 0, 0, 0, 0, bitmap)
		records := append(proof, signed(12, local, 47, nsec, nsec)...)
		w := answerPacket(q, false, 0x8500, nil, records)
		w[11] = 1
		return append(w, opt...)
	}
	verify("private", denial(3))
	if checkScopeSigned(denial(3), trust, "patched") == nil || checkScopeSigned(denial(19), trust, "private") == nil {
		t.Fatal("accepted unscheduled denial or signed bitmap containing DS")
	}
}

func FuzzScopeSigned(f *testing.F) {
	trust := &referenceTrust{key: make([]byte, 32)}
	header := []byte{0, 0, 0x85, 0, 0, 1, 0, 0, 0, 4, 0, 1}
	seed := append(header, wireName("local.secure.test.")...)
	seed = append(seed, 0, 43, 0, 1)
	soa := answerRR([]byte{0xc0, 18}, 6, []byte(referenceSOA))
	binary.BigEndian.PutUint32(soa[6:], 3600)
	f.Add(append(seed, soa...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= 512 {
			_ = checkScopeSigned(b, trust, "private")
		}
	})
}

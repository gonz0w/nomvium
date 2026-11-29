// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestReferenceDenial(t *testing.T) {
	trust, key, _ := signingFixture(t)
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	s.trust, s.verifyDenials = trust, true
	zone := "secure.test."
	owner := []byte(wireName(zone))
	// Compress both SOA domain names against the echoed question's zone suffix.
	pointer := []byte{0xc0, 25}
	soa := append([]byte("\x02NS"), pointer...)
	soa = append(soa, []byte("\x0ahostmaster")...)
	soa = append(soa, pointer...)
	for _, n := range []uint32{2026100801, 60, 60, 86400, 3600} {
		soa = binary.BigEndian.AppendUint32(soa, n)
	}
	nsec := append([]byte(wireName("aliasload01.secure.test.")), 0, 7, 0x22, 0, 0, 0, 0, 3, 0x80)
	sig := func(kind uint16, data string) []byte {
		return answerRR(owner, 46, fixtureSig(trust, key, zone, kind, []byte(data)))
	}
	records := [][]byte{sig(47, string(nsec)), answerRR(owner, 6, soa), sig(6, referenceSOA), answerRR(owner, 47, nsec)}
	for slot := uint32(0); slot < 512; slot++ {
		row := s.row(slot)
		if !row.authenticated || !row.negative {
			continue
		}
		tcp := slot%streams/2 >= 2
		// Read the question name from the frozen schedule, including TCP framing.
		q := exampleQuery("absentload01.secure.test", 1, tcp)
		offset := 12
		if tcp {
			offset += 2
		}
		copy(q[offset:], row.name)
		check := func(rrs [][]byte) error { return s.checkReply(slot, q, answerPacket(q, tcp, 0x81a3, nil, rrs)) }
		if err := check(records); err != nil {
			t.Fatalf("slot %d: %v", slot, err)
		}
		for i := range records {
			rest := append([][]byte{}, records[:i]...)
			if err := check(append(rest, records[i+1:]...)); err == nil {
				t.Fatal("missing record accepted", i)
			}
			if err := check(append(append([][]byte{}, records...), records[i])); err == nil {
				t.Fatal("duplicate accepted", i)
			}
		}
		changed := append([][]byte{}, records...)
		changed[0] = bytes.Clone(records[0])
		changed[0][len(changed[0])-1] ^= 1
		if err := check(changed); err == nil {
			t.Fatal("corrupt NSEC signature accepted")
		}
		// Even an authentic signature over another interval or bitmap does not
		// establish the expected fixture's denial.
		for _, wrong := range []string{strings.Replace(string(nsec), "aliasload01", "aaa00000000", 1), string(nsec[:len(nsec)-1]) + "\x81"} {
			changed[0], changed[3] = sig(47, wrong), answerRR(owner, 47, []byte(wrong))
			if err := check(changed); err == nil {
				t.Fatal("unrelated signed NSEC accepted")
			}
		}
		s.verifyDenials = false
		if err := check(records[1:2]); err != nil {
			t.Fatal("positive-only behavior changed", err)
		}
		s.verifyDenials = true
	}
	proof := referenceDenial{true, true, true, true}
	for _, n := range []string{"secure.test.", "aliasload01.secure.test.", "ns.secure.test.", "a.a.secure.test.", "absentload01.home.arpa."} {
		if proof.complete(wireName(n)) {
			t.Fatal("out-of-interval name", n)
		}
	}
}

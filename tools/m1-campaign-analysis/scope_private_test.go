// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/binary"
	"testing"
)

func TestScopePrivate(t *testing.T) {
	const path = "../fixtures/m1-scope/private.csv"
	cases, err := loadMatrix(path, privateMatrixDigest)
	if err != nil || len(cases) != 16 {
		t.Fatal(err)
	}
	if _, err = loadScopeCases(path); err == nil {
		t.Fatal("accepted alternate matrix in baseline")
	}
	if _, err = loadMatrix(scopeTable, privateMatrixDigest); err == nil {
		t.Fatal("accepted baseline in alternate replay")
	}
	trust, key, _ := signingFixture(t)
	count := 0
	for _, c := range cases {
		if !c.needsAuthority() {
			continue
		}
		count++
		t.Run(c.id, func(t *testing.T) {
			q := append([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, c.want.question...)
			opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
			q = append(q, opt...)
			flags := uint16(0x8180)
			var retained [][]byte
			owner := []byte{0xc0, 12}
			switch c.id {
			case "alias":
				owner = []byte(wireName("target.public.test."))
				retained = append(retained, answerRR([]byte{0xc0, 12}, 5, []byte("\x06target\xc0\x12")))
			case "signed":
				flags |= 2
				opt[10] = 6
				opt = append(opt, 0, 15, 0, 2, 0, 10)
			}
			upstream := append([][]byte{}, retained...)
			upstream = append(upstream, answerRR(owner, c.want.qtype, []byte(c.want.data)))
			if c.id == "signed" {
				sig := fixtureSig(trust, key, "local.secure.test.", 1, []byte(c.want.data))
				upstream = append(upstream, answerRR(owner, 46, sig))
			}
			raw := answerPacket(q, false, 0x8500, upstream, nil)
			if err := c.authority(raw, trust); err != nil {
				t.Fatal(err)
			}
			raw[len(raw)-1] ^= 1
			if c.authority(raw, trust) == nil || c.authority(answerPacket(q, false, 0x8500, nil, nil), trust) == nil {
				t.Fatal("accepted wrong or missing upstream data")
			}
			makeReply := func(rrs [][]byte) []byte {
				w := answerPacket(q, false, flags, rrs, nil)
				w[11] = 1
				return append(w, opt...)
			}
			w := makeReply(retained)
			if err := c.filtered(false, q, w); err != nil {
				t.Fatal(err)
			}
			tcp := func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
			if err := c.filtered(true, tcp(q), tcp(w)); err != nil {
				t.Fatal(err)
			}
			if c.filtered(false, q, makeReply(upstream)) == nil {
				t.Fatal("accepted unfiltered address")
			}
			for _, i := range []int{1, 3, 7, 9, 11, 13, len(w) - 1} {
				bad := append([]byte{}, w...)
				bad[i] ^= 1
				if c.filtered(false, q, bad) == nil {
					t.Fatalf("accepted mutation at %d", i)
				}
			}
			if c.id == "alias" {
				for _, data := range [][]byte{owner, []byte("\x06Target\xc0\x12"), []byte(wireName("wrong.public.test."))} {
					if c.filtered(false, q, makeReply([][]byte{answerRR([]byte{0xc0, 12}, 5, data)})) == nil {
						t.Fatal("accepted changed alias")
					}
				}
			}
		})
	}
	if count != 5 {
		t.Fatal("incomplete private address coverage")
	}
}

func TestTLSFailure(t *testing.T) {
	cases, err := loadMatrix("../fixtures/m1-scope/access.csv", transportMatrixDigest)
	if err != nil || len(cases) != 6 {
		t.Fatal(err)
	}
	c := cases[4]
	q := append([]byte{88, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, c.want.question...)
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	q = append(q, opt...)
	reply := answerPacket(q, false, 0x8182, nil, nil)
	reply[11] = 1
	reply = append(reply, opt...)
	if err := c.filtered(false, q, reply); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 2, 3, 5, 7, 9, 11, 13, len(reply) - 1} {
		bad := append([]byte{}, reply...)
		bad[i] ^= 2
		if c.filtered(false, q, bad) == nil {
			t.Fatal("accepted mutated SERVFAIL", i)
		}
	}
}

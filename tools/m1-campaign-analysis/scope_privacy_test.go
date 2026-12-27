// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestScopePrivacy(t *testing.T) {
	const path = "../fixtures/m1-scope/privacy.csv"
	cases, err := loadMatrix(path, privacyMatrixDigest)
	if err != nil || len(cases) != 10 {
		t.Fatal(err)
	}
	if _, err := loadScopeCases(path); err == nil {
		t.Fatal("accepted privacy cases as baseline")
	}
	old, oldKey, first := signingFixture(t)
	next, nextKey, second := signingFixture(t)
	dir := t.TempDir()
	save := func(name string, w []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), w, 0600); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string][]byte{}
	for _, lane := range scopeTransports {
		for i, c := range cases {
			stem := lane + "-" + c.id
			owner := []byte{0xc0, 12}
			q := append([]byte{88, byte(i + 1), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, c.want.question...)
			opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
			q = append(q, opt...)
			signer, key := next, nextKey
			if c.id == "open" || c.id == "overlap" {
				signer, key = old, oldKey
			}
			flags := uint16(0x81a0)
			var rrs [][]byte
			if c.want.refused {
				flags = 0x8105
				opt[7], opt[10] = 0, 6
				opt = append(opt, 0, 15, 0, 2, 0, 18)
			} else {
				sig := fixtureSig(signer, key, "load01.secure.test.", 1, []byte(c.want.data))
				rrs = [][]byte{answerRR(owner, 1, []byte(c.want.data)), answerRR(owner, 46, sig)}
				for _, rr := range rrs {
					binary.BigEndian.PutUint32(rr[6:], 3500)
				}
				if c.id == "expired" || c.id == "stale" {
					// A valid rotated answer cannot vouch for NS and glue
					// signed by the retired key.
					mixed := authorityPacket(q, 0x8400, rrs, old, oldKey)
					if c.authority(mixed, next) == nil {
						t.Fatal("accepted mixed signing generations")
					}
					files[stem+".authority"] = authorityPacket(q, 0x8400, rrs, next, nextKey)
					flags = 0x8182
					rrs = nil
					code := byte(6)
					if c.id == "expired" {
						code = 7
					}
					opt[10] = 6
					opt = append(opt, 0, 15, 0, 2, 0, code)
				}
			}
			reply := answerPacket(q, false, flags, rrs, nil)
			reply[11] = 1
			reply = append(reply, opt...)
			if c.id == "rotated" {
				q[len(q)-1] = 11
				q = append(q, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2)
			}
			if lane[:3] == "tcp" {
				q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
				reply = append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)
			}
			files[stem+".query"] = q
			files[stem+".reply"] = reply
		}
	}
	for name, w := range files {
		save(name, w)
	}
	args := []string{"scope-privacy", second, next.digest, path, first, old.digest, startText, endText, dir}
	if err := run(args, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"udp4-rotated.query", "udp6-stale.authority", "tcp6-expired.reply", "tcp4-stale.reply", "tcp4-restored.reply", "udp4-overlap.reply"} {
		w := files[name]
		bad := append([]byte{}, w...)
		at := len(bad) - 1
		if name == "udp6-stale.authority" {
			at -= 11 // glue signature
		}
		if name == "tcp4-restored.reply" || name == "udp4-overlap.reply" {
			at -= 11
		}
		bad[at] ^= 1
		save(name, bad)
		if run(args, io.Discard) == nil {
			t.Fatalf("accepted changed %s", name)
		}
		save(name, w)
	}
	args[1], args[2] = first, old.digest
	if run(args, io.Discard) == nil {
		t.Fatal("accepted identical anchors")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const scopeTable = "../fixtures/m1-scope/cases.csv"

func TestScopeClientReplay(t *testing.T) {
	testScopeReplay(t, "scope-clients", scopeTable, scopeMatrixDigest, 48)
}

func TestScopeAccessReplay(t *testing.T) {
	testScopeReplay(t, "scope-access", "../fixtures/m1-scope/access.csv", transportMatrixDigest, 24)
}

func testScopeReplay(t *testing.T, mode, table, pin string, count int) {
	dir := t.TempDir()
	trust, key, anchor := signingFixture(t)
	cases, err := loadMatrix(table, pin)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	store := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	expected := map[string]string{}
	for _, lane := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
		hash := sha256.New()
		tcp := lane[:3] == "tcp"
		for i, c := range cases {
			row := c.want
			q := append([]byte{0, byte(i), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, row.question...)
			q = append(q, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
			if tcp {
				q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
			}
			flags := uint16(0x8180)
			var answers, authority [][]byte
			owner := []byte{0xc0, 12}
			switch {
			case c.outcome == "TLSFAIL":
				flags = 0x8182
			case row.refused:
				flags = 0x8105
			case row.negative:
				flags |= 3
				zone := "home.arpa."
				if c.id == "reverse-miss" {
					zone = "100.51.198.in-addr.arpa."
				}
				soa := []byte(wireName("ns."+zone) + wireName("hostmaster."+zone))
				authority = append(authority, answerRR([]byte(wireName(zone)), 6, append(soa, make([]byte, 20)...)))
			default:
				a := answerRR(owner, row.qtype, []byte(row.data))
				answers = append(answers, a)
				if row.authenticated {
					flags |= 0x20
					name := map[string]string{
						"open": "load01.secure.test.", "allow-cold": "load02.secure.test.", "close": "load03.secure.test.",
						"vpn": "load01.secure.test.", "before": "load03.secure.test.", "after": "load05.secure.test.",
					}[c.id]
					sig := answerRR(owner, 46, fixtureSig(trust, key, name, 1, []byte(row.data)))
					answers = append(answers, sig)
					for _, rr := range answers {
						binary.BigEndian.PutUint32(rr[6:], 250)
					}
				}
			}
			r := answerPacket(q, tcp, flags, answers, authority)
			if c.outcome == "TLSFAIL" {
				// Echo the OPT on the pinned SERVFAIL response.
				r = bytes.Clone(q)
				header := r
				if tcp {
					header = r[2:]
				}
				binary.BigEndian.PutUint16(header[2:], flags)
			}
			stem := lane + "-" + c.id
			for _, f := range []struct {
				suffix string
				data   []byte
			}{{".query", q}, {".reply", r}} {
				files[stem+f.suffix] = f.data
				store(stem+f.suffix, f.data)
				hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f.data))))
				hash.Write(f.data)
			}
		}
		expected[lane] = fmt.Sprintf("%x", hash.Sum(nil))
	}
	args := []string{mode, table, anchor, trust.digest, startText, endText, dir}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Count  int               `json:"exchanges_checked"`
		Hashes map[string]string `json:"wire_sha256"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Count != count || len(result.Hashes) != 4 {
		t.Fatal("invalid completion", out.String(), err)
	}
	for lane, h := range expected {
		if result.Hashes[lane] != h {
			t.Fatal("wrong wire digest", lane)
		}
	}
	t.Run("timed observations", func(t *testing.T) { testScopeObservations(t, args, cases, files, trust) })
	t.Run("bounded host span", func(t *testing.T) {
		for span, pass := range map[string]bool{"248999999": true, "249000000": false, "0": false, "-1": false, "1700000001": false} {
			var buf bytes.Buffer
			err := run(append(args, "--host-span-us", span), &buf)
			if (err == nil) != pass || (pass && (!bytes.Contains(buf.Bytes(), []byte(`"minimum_opening_ttl_s":250`)) || bytes.Contains(buf.Bytes(), []byte(`"timing"`)))) {
				t.Fatalf("span %s: %v, %s", span, err, buf.String())
			}
		}
	})
	reject := func() {
		t.Helper()
		out.Reset()
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("unexpected completion", out.String(), err)
		}
	}
	test := func(file string, mutate func([]byte) []byte) {
		t.Helper()
		store(file, mutate(bytes.Clone(files[file])))
		reject()
		store(file, files[file])
	}
	if mode == "scope-access" {
		for _, offset := range []int{0, 16} {
			test("udp4-vpn.reply", func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[12+len(cases[0].want.question)+6+offset:], 0)
				return b
			})
		}
		return
	}
	test("udp4-open.reply", func(b []byte) []byte { b[len(b)-1] ^= 1; return b })
	test("udp4-open.reply", func(b []byte) []byte { binary.BigEndian.PutUint32(b[12+len(cases[0].want.question)+6:], 0); return b })
	test("tcp4-deny-warm.reply", func(b []byte) []byte { b[5] |= 0x20; return b })
	test("tcp6-deny-private-a.reply", func(b []byte) []byte { return b[2:] })
	test("udp6-deny-private-ptr.reply", func(b []byte) []byte {
		b[11] = 1
		return append(b, answerRR([]byte{0xc0, 12}, 1, []byte{192, 0, 2, 1})...)
	})
	test("udp4-reverse-miss.reply", func(b []byte) []byte {
		zone := []byte(wireName("100.51.198.in-addr.arpa."))
		afterQuestion := 12 + len(cases[8].want.question)
		return append(b[:afterQuestion:afterQuestion], bytes.Replace(b[afterQuestion:], zone, []byte(wireName("101.51.198.in-addr.arpa.")), 1)...)
	})
	test("udp4-private-a.query", func(b []byte) []byte { b[3] |= 0x10; return b })
	test("tcp4-private-aaaa.reply", func(b []byte) []byte { b[2] ^= 1; return b })
	test("udp4-open.query", func([]byte) []byte { return make([]byte, 65536) })
	store("extra", []byte{1})
	reject()
	if err := os.Remove(filepath.Join(dir, "extra")); err != nil {
		t.Fatal(err)
	}
	last := filepath.Join(dir, "tcp6-close.reply")
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Symlink("tcp4-close.reply", last); err != nil {
		t.Fatal(err)
	}
	reject()
}

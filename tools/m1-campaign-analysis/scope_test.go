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

func TestScopeClientEnvelope(t *testing.T) {
	cases, err := loadScopeCases(scopeTable)
	if err != nil {
		t.Fatal(err)
	}
	c := cases[4] // private-a
	query := append([]byte{0x58, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, c.want.question...)
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	query = append(query, opt...)
	rr := answerRR([]byte{0xc0, 12}, 1, []byte(c.want.data))
	reply := answerPacket(query, false, 0x8180, [][]byte{rr}, nil)
	reply[11] = 1
	reply = append(reply, opt...)
	ecs := []byte{0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2}
	for _, tcp := range []bool{false, true} {
		frame := func(w []byte) []byte {
			if tcp {
				return append(binary.BigEndian.AppendUint16(nil, uint16(len(w))), w...)
			}
			return w
		}
		if c.checkClientQuery(tcp, frame(query), 5) != nil || c.checkClientSections(tcp, frame(reply)) != nil {
			t.Fatal("rejected scope control")
		}
		for i := range query {
			bad := bytes.Clone(query)
			bad[i] ^= 1
			if c.checkClientQuery(tcp, frame(bad), 5) == nil {
				t.Fatalf("accepted changed scope query byte %d", i)
			}
		}
		for i := len(reply) - len(opt); i < len(reply); i++ {
			bad := bytes.Clone(reply)
			bad[i] ^= 1
			if c.checkClientSections(tcp, frame(bad)) == nil {
				t.Fatalf("accepted changed reply OPT byte %d", i)
			}
		}
		withECS := func(data []byte) []byte {
			bad := bytes.Clone(data)
			bad[len(bad)-1] = byte(len(ecs))
			return frame(append(bad, ecs...))
		}
		if c.checkClientQuery(tcp, withECS(query), 5) == nil || c.checkClientSections(tcp, withECS(reply)) == nil {
			t.Fatal("accepted unscheduled subnet")
		}
	}
}

func TestScopeRefusalOptions(t *testing.T) {
	cases, err := loadScopeCases(scopeTable)
	if err != nil {
		t.Fatal(err)
	}
	c := cases[1]
	w := append([]byte{0x58, 2, 0x81, 5, 0, 1, 0, 0, 0, 0, 0, 0}, c.want.question...)
	if err := c.checkClientSections(false, w); err != nil {
		t.Fatal(err)
	}
	w[11] = 1
	w = append(w, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 15, 0, 2, 0, 18)
	if err := c.checkClientSections(false, w); err != nil {
		t.Fatal(err)
	}
	for i := len(w) - 17; i < len(w); i++ {
		bad := bytes.Clone(w)
		bad[i] ^= 1
		if c.checkClientSections(false, bad) == nil {
			t.Fatalf("accepted changed refusal OPT byte %d", i)
		}
	}
}

func FuzzScopeClientEnvelope(f *testing.F) {
	cases, err := loadScopeCases(scopeTable)
	if err != nil {
		f.Fatal(err)
	}
	c := cases[4]
	q := append([]byte{0x58, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, c.want.question...)
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	q = append(q, opt...)
	r := answerPacket(q, false, 0x8180, [][]byte{answerRR([]byte{0xc0, 12}, 1, []byte(c.want.data))}, nil)
	r[11] = 1
	f.Add(append(r, opt...), false)
	miss := cases[7]
	denial := append([]byte{0x58, 8, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 1}, miss.want.question...)
	soa := []byte("\x02ns\xc0\x19\x0ahostmaster\xc0\x19\x78\xc3\xd8\x41\x00\x00\x00\x3c\x00\x00\x00\x3c\x00\x01\x51\x80\x00\x00\x00\x00")
	denial = append(denial, answerRR([]byte{0xc0, 25}, 6, soa)...)
	f.Add(append(denial, opt...), false)
	f.Add(q, false)
	f.Add([]byte{}, true)
	f.Fuzz(func(t *testing.T, w []byte, tcp bool) {
		if len(w) <= 65537 {
			_ = c.checkClientQuery(tcp, w, 5)
			_ = c.checkClientSections(tcp, w)
			_ = miss.checkClientSections(tcp, w)
		}
	})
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
			q := append([]byte{0x58, byte(i + 1), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, row.question...)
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
				suffix := []byte{0xc0, 25}
				if c.id == "reverse-miss" {
					suffix[1] = 16
				}
				soa := append([]byte("\x02ns"), suffix...)
				soa = append(soa, "\x0ahostmaster"...)
				soa = append(soa, suffix...)
				for _, field := range []uint32{2026100801, 60, 60, 86400, 0} {
					soa = binary.BigEndian.AppendUint32(soa, field)
				}
				authority = append(authority, answerRR(suffix, 6, soa))
			default:
				data := []byte(row.data)
				if c.id == "private-ptr" {
					data = []byte("\x06load01\x04home\xc0\x21")
				}
				a := answerRR(owner, row.qtype, data)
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
			if !row.refused {
				header := r
				if tcp {
					header = r[2:]
					binary.BigEndian.PutUint16(r, uint16(len(header)+11))
				}
				header[11] = 1
				r = append(r, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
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
	// A valid signed answer must not hide an unrelated address in
	// authority or additional data, even with correct section lengths.
	for _, count := range []int{9, 11} {
		test("udp4-"+cases[0].id+".reply", func(b []byte) []byte {
			b[count]++
			rr := answerRR([]byte{0xc0, 12}, 1, []byte{10, 58, 4, 9})
			end := len(b) - 11
			return append(append(b[:end:end], rr...), b[end:]...)
		})
	}
	test("udp4-"+cases[0].id+".reply", func(b []byte) []byte {
		b[11] = 1
		return append(b[:len(b)-11], answerRR([]byte{0xc0, 12}, 1, []byte{10, 58, 4, 9})...)
	})
	test("udp4-"+cases[0].id+".query", func(b []byte) []byte {
		b[len(b)-1] = 11
		return append(b, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2)
	})
	if mode == "scope-access" {
		for _, offset := range []int{0, 16} {
			test("udp4-vpn.reply", func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[12+len(cases[0].want.question)+6+offset:], 0)
				return b
			})
		}
		return
	}
	test("udp4-open.reply", func(b []byte) []byte { b[len(b)-12] ^= 1; return b })
	test("udp4-open.reply", func(b []byte) []byte { binary.BigEndian.PutUint32(b[12+len(cases[0].want.question)+6:], 0); return b })
	test("tcp4-deny-warm.reply", func(b []byte) []byte { b[5] |= 0x20; return b })
	test("tcp6-deny-private-a.reply", func(b []byte) []byte { return b[2:] })
	test("udp6-deny-private-ptr.reply", func(b []byte) []byte {
		b[11] = 1
		return append(b, answerRR([]byte{0xc0, 12}, 1, []byte{192, 0, 2, 1})...)
	})
	// Change the owner, both names and each SOA integer independently.
	for _, file := range []string{"udp4-forward-miss.reply", "tcp6-reverse-miss.reply"} {
		for _, pos := range []int{1, 13, 18, 33, 37, 41, 45, 49} {
			test(file, func(b []byte) []byte {
				start := len(b) - 11 - 50 // OPT and compressed SOA
				b[start+pos] ^= 1
				return b
			})
		}
	}
	test("udp6-private-ptr.reply", func(b []byte) []byte {
		b[len(b)-11-14+1] = 'L' // same name under case folding
		return b
	})
	test("tcp4-private-aaaa.reply", func(b []byte) []byte {
		b[2+12+len(cases[5].want.question)+9] = 1 // nonzero TTL
		return b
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

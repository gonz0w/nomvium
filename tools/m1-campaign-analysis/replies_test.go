// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func answerRR(owner []byte, kind uint16, data []byte) []byte {
	w := append([]byte{}, owner...)
	w = binary.BigEndian.AppendUint16(w, kind)
	w = binary.BigEndian.AppendUint16(w, 1)
	w = binary.BigEndian.AppendUint32(w, 0)
	w = binary.BigEndian.AppendUint16(w, uint16(len(data)))
	return append(w, data...)
}

func answerPacket(query []byte, tcp bool, flags uint16, answers, authority [][]byte) []byte {
	if tcp {
		query = query[2:]
	}
	w := append([]byte{}, query[:len(query)-11]...) // omit the query OPT
	binary.BigEndian.PutUint16(w[2:], flags)
	binary.BigEndian.PutUint16(w[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(w[8:], uint16(len(authority)))
	w[11] = 0
	for _, rr := range answers {
		w = append(w, rr...)
	}
	for _, rr := range authority {
		w = append(w, rr...)
	}
	if tcp {
		w = append(binary.BigEndian.AppendUint16(nil, uint16(len(w))), w...)
	}
	return w
}

func TestCorrelateCorpusReplies(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	ptr := []byte{0xc0, 12}
	a := answerRR(ptr, 1, []byte{192, 0, 2, 1})
	q := exampleQuery("load01.secure.test", 1, false)
	good := answerPacket(q, false, 0x81a0, [][]byte{a}, nil)
	if err := s.checkReply(0, q, good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"id", 0, 0}, {"AD", 3, 0x80}, {"rcode", 3, 0xa2}, {"truncated", 2, 0x83},
		{"echoed name", 13, 'x'}, {"echoed type", len(good) - 19, 28}, {"bad pointer", len(good) - 15, 0xff},
		{"address", len(good) - 1, 2},
	} {
		bad := bytes.Clone(good)
		bad[tc.offset] = tc.value
		if err := s.checkReply(0, q, bad); err == nil {
			t.Errorf("accepted %s", tc.name)
		}
	}
	for _, bad := range [][]byte{good[:len(good)-1], append(bytes.Clone(good), 0), answerPacket(q, false, 0x81a0, [][]byte{a, a}, nil)} {
		if err := s.checkReply(0, q, bad); err == nil {
			t.Fatal("accepted malformed or duplicate answer")
		}
	}
	// The two answer RRs may be returned in either order.
	q = exampleQuery("aliasload01.secure.test", 1, false)
	target := []byte(wireName("load01.secure.test."))
	alias := answerRR(ptr, 5, target)
	a = answerRR(target, 1, []byte{192, 0, 2, 1})
	if err := s.checkReply(16, q, answerPacket(q, false, 0x81a0, [][]byte{a, alias}, nil)); err != nil {
		t.Fatal(err)
	}
	if err := s.checkReply(16, q, answerPacket(q, false, 0x81a0, [][]byte{a}, nil)); err == nil {
		t.Fatal("accepted missing alias")
	}

	q = exampleQuery("1.100.51.198.in-addr.arpa", 12, false)
	p := answerRR(ptr, 12, []byte(wireName("load01.home.arpa.")))
	if err := s.checkReply(17, q, answerPacket(q, false, 0x8180, [][]byte{p}, nil)); err != nil {
		t.Fatal(err)
	}
	q = exampleQuery("load09.home.arpa", 1, true)
	tcp := answerPacket(q, true, 0x8180, [][]byte{answerRR(ptr, 1, []byte{198, 51, 100, 9})}, nil)
	if err := s.checkReply(5, q, tcp); err != nil {
		t.Fatal(err)
	}
	if err := s.checkReply(5, q, tcp[2:]); err == nil {
		t.Fatal("accepted missing TCP prefix")
	}
}

func TestNegativeAnswerAndOptions(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	q := exampleQuery("absentload01.secure.test", 1, false)
	soa := func(zone string) []byte {
		body := []byte(wireName("ns."+zone) + wireName("hostmaster."+zone))
		rr := answerRR([]byte(wireName(zone)), 6, append(body, make([]byte, 20)...))
		if zone == "secure.test." {
			binary.BigEndian.PutUint32(rr[len(rr)-4:], 3600)
		}
		return rr
	}
	d := soa("secure.test.")
	good := answerPacket(q, false, 0x81a3, nil, [][]byte{d})
	if err := s.checkReply(24, q, good); err != nil {
		t.Fatal(err)
	}
	for _, records := range [][][]byte{nil, {soa("home.arpa.")}, {d, d}, {d[:len(d)-1]}} {
		if err := s.checkReply(24, q, answerPacket(q, false, 0x81a3, nil, records)); err == nil {
			t.Fatal("accepted missing or malformed SOA")
		}
	}
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	w := append(good, opt...)
	w[11] = 1
	if err := s.checkReply(24, q, w); err != nil {
		t.Fatal(err)
	}
	w[len(w)-6] = 1
	if err := s.checkReply(24, q, w); err == nil {
		t.Fatal("accepted extended error code")
	}
}

func TestReplyNameBoundaries(t *testing.T) {
	for _, n := range [][]byte{{0xc0, 12}, {0xc0, 14, 0}, {0xc0, 0}, {64, 0}, append(bytes.Repeat(append([]byte{63}, []byte(strings.Repeat("x", 63))...), 4), 0)} {
		if _, _, err := replyName(append(make([]byte, 12), n...), 12); err == nil {
			t.Fatal("accepted invalid name")
		}
	}
}

func FuzzCapturedReply(f *testing.F) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		f.Fatal(err)
	}
	q := exampleQuery("load01.secure.test", 1, false)
	f.Add(answerPacket(q, false, 0x81a0, [][]byte{answerRR([]byte{0xc0, 12}, 1, []byte{192, 0, 2, 1})}, nil))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, w []byte) {
		if len(w) <= maxReply {
			_ = s.checkReply(0, q, w)
		}
	})
}

func TestReplyCheckGatesCompletion(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	s.checkReplies = true
	q := exampleQuery("load01.secure.test", 1, false)
	r := answerPacket(q, false, 0x81a0, [][]byte{answerRR([]byte{0xc0, 12}, 1, []byte{192, 0, 2, 1})}, nil)
	data := make([]byte, headerBytes)
	binary.BigEndian.PutUint16(data[13:], uint16(len(q)))
	binary.BigEndian.PutUint16(data[15:], uint16(len(r)))
	data = append(data, q...)
	data = append(data, r...)
	source := func(visit func([]byte) error) error { return visit(data) }
	var final intervalReport
	emit := func(v any) error { final = v.(intervalReport); return nil }
	m := newMetrics()
	if _, err := analyze(m, intervalSpec{"test", 1}, source, s, nil, emit); err != nil || final.SuccessfulRepliesChecked == nil || *final.SuccessfulRepliesChecked != 1 {
		t.Fatal(err, final)
	}
	data[len(data)-1]++
	final = intervalReport{}
	if _, err := analyze(m, intervalSpec{"test", 1}, source, s, nil, emit); err == nil || final.Kind == "interval_complete" {
		t.Fatal("incorrect success produced completion")
	}
	s.checkReplies = false
	if _, err := analyze(m, intervalSpec{"test", 1}, source, s, nil, emit); err != nil || final.SuccessfulRepliesChecked != nil {
		t.Fatal("request-only behavior changed")
	}
}

func TestAnswerSignatureEnvelope(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	q := exampleQuery("load01.secure.test", 1, false)
	owner := []byte{0xc0, 12}
	a := answerRR(owner, 1, []byte{192, 0, 2, 1})
	sig := make([]byte, 18)
	sig[1], sig[2] = 1, 15
	sig = append(sig, []byte(wireName("secure.test."))...)
	sig = append(sig, make([]byte, 64)...)
	check := func(data []byte) error {
		return s.checkReply(0, q, answerPacket(q, false, 0x81a0, [][]byte{a, answerRR(owner, 46, data)}, nil))
	}
	if err := check(sig); err != nil {
		t.Fatal(err)
	}
	if err := check(sig[:len(sig)-1]); err == nil {
		t.Fatal("accepted wrong signature length")
	}
	sig[1] = 28
	if err := check(sig); err == nil {
		t.Fatal("accepted wrong covered type")
	}
}

func TestReferenceReplyTTLs(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		slot   uint32
		qname  string
		qtype  byte
		data   []byte
		maxTTL uint32
		flags  uint16
	}{
		{"private A", 1, "load01.home.arpa", 1, []byte{198, 51, 100, 1}, 0, 0x8180},
		{"private AAAA", 9, "load01.home.arpa", 28, []byte{0x20, 1, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 0, 0x8180},
		{"private PTR", 17, "1.100.51.198.in-addr.arpa", 12, []byte(wireName("load01.home.arpa.")), 0, 0x8180},
		{"signed A", 0, "load01.secure.test", 1, []byte{192, 0, 2, 1}, 3600, 0x81a0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := exampleQuery(tc.qname, tc.qtype, false)
			owner := []byte{0xc0, 12}
			rr := answerRR(owner, uint16(tc.qtype), tc.data)
			check := func(ttl uint32) error {
				binary.BigEndian.PutUint32(rr[len(owner)+4:], ttl)
				return s.checkReply(tc.slot, q, answerPacket(q, false, tc.flags, [][]byte{rr}, nil))
			}
			for _, ttl := range []uint32{0, tc.maxTTL / 2, tc.maxTTL} {
				if err := check(ttl); err != nil {
					t.Fatal(ttl, err)
				}
			}
			if err := check(tc.maxTTL + 1); err == nil {
				t.Fatal("accepted excessive answer TTL")
			}
		})
	}
}

func TestReferenceNegativeTTLs(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		zone     string
		slot     uint32
		flags    uint16
		original uint32
	}{
		{"secure.test.", 24, 0x81a3, 3600}, {"home.arpa.", 25, 0x8183, 0},
	} {
		t.Run(tc.zone, func(t *testing.T) {
			q := exampleQuery("absentload01."+strings.TrimSuffix(tc.zone, "."), 1, false)
			owner := []byte(wireName(tc.zone))
			// Both domain names use the echoed zone suffix in the question.
			data := []byte("\x02ns\xc0\x19\x0ahostmaster\xc0\x19")
			rr := answerRR(owner, 6, append(data, make([]byte, 20)...))
			check := func(ttl, minimum uint32) error {
				binary.BigEndian.PutUint32(rr[len(owner)+4:], ttl)
				binary.BigEndian.PutUint32(rr[len(rr)-4:], minimum)
				return s.checkReply(tc.slot, q, answerPacket(q, false, tc.flags, nil, [][]byte{rr}))
			}
			for _, ttl := range []uint32{0, tc.original / 2, tc.original} {
				if err := check(ttl, tc.original); err != nil {
					t.Fatal(ttl, err)
				}
			}
			if err := check(tc.original+1, tc.original); err == nil {
				t.Fatal("accepted excessive SOA TTL")
			}
			if err := check(0, tc.original+1); err == nil {
				t.Fatal("accepted changed SOA MINIMUM")
			}
			if tc.original > 0 && check(0, 0) == nil {
				t.Fatal("accepted aged SOA MINIMUM")
			}
		})
	}
}

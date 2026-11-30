// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const referenceFile = "../fixtures/m1-reference/corpus.csv"

func exampleQuery(name string, qtype byte, tcp bool) []byte {
	q := []byte{0x12, 0x34, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 1}
	for _, s := range strings.Split(name, ".") {
		q = append(q, byte(len(s)))
		q = append(q, s...)
	}
	q = append(q, 0, 0, qtype, 0, 1)
	q = append(q, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
	if tcp {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	return q
}

func TestQueryRotationAndFraming(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		slot  uint32
		name  string
		qtype byte
		tcp   bool
	}{
		{0, "LOAD01.secure.test", 1, false}, {1, "load01.home.arpa", 1, false},
		{2, "load05.secure.test", 1, false}, {3, "load05.home.arpa", 1, false},
		{4, "load09.secure.test", 1, true}, {5, "load09.home.arpa", 1, true},
		{6, "load13.secure.test", 1, true}, {7, "load13.home.arpa", 1, true},
		{8, "load01.secure.test", 28, false}, {16, "aliasload01.secure.test", 1, false},
		{17, "1.100.51.198.in-addr.arpa", 12, false}, {511, "absentload12.home.arpa", 1, true},
		{512, "load01.secure.test", 1, false},
	} {
		q := exampleQuery(tc.name, tc.qtype, tc.tcp)
		if err := s.check(tc.slot, q); err != nil {
			t.Errorf("slot %d: %v", tc.slot, err)
		}
		if err := s.check(tc.slot+1, q); err == nil {
			t.Errorf("question accepted for adjacent slot %d", tc.slot+1)
		}
	}
}

func TestQuestionEDNSAndEnvelope(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	base := exampleQuery("load01.secure.test", 1, false)
	for _, tc := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"CD set", 3, 0x10}, {"recursion disabled", 2, 0}, {"response", 2, 0x81},
		{"extra question", 5, 2}, {"authority present", 9, 1}, {"no OPT", 11, 0},
		{"wrong label size", 12, 5}, {"wrong qtype", len(base) - 14, 28},
		{"wrong qclass", len(base) - 12, 3}, {"not OPT", len(base) - 9, 40},
		{"wrong EDNS version", len(base) - 5, 1}, {"DO clear", len(base) - 4, 0},
		{"bad option length", len(base) - 1, 4},
	} {
		q := bytes.Clone(base)
		q[tc.offset] = tc.value
		if err := s.check(0, q); err == nil {
			t.Errorf("%s accepted", tc.name)
		}
	}
	option := append(bytes.Clone(base), 0, 12, 0, 1, 0)
	option[len(base)-1] = 5
	if err := s.check(0, option); err != nil {
		t.Fatal(err)
	}
	option[len(base)+3] = 2
	if err := s.check(0, option); err == nil {
		t.Fatal("partial option accepted")
	}
	q := exampleQuery("load09.secure.test", 1, true)
	for _, bad := range [][]byte{nil, q[2:], q[:len(q)-1], append(bytes.Clone(q), 0)} {
		if err := s.check(4, bad); err == nil {
			t.Fatal("bad TCP framing accepted")
		}
	}
}

func TestQueryCheckBeforeCompletion(t *testing.T) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	for slot, status := range []byte{okReply, wrong, timedOut, unsent} {
		names := []string{"load01.secure.test", "load01.home.arpa", "load05.secure.test"}
		var q, reply []byte
		sent, ended := uint32(0), uint32(10)
		if status != unsent {
			q = exampleQuery(names[slot], 1, false)
		}
		switch status {
		case unsent:
			sent, ended = math.MaxUint32, 0
		case timedOut:
			ended = deadlineUS
		default:
			reply = []byte{1}
		}
		raw = binary.BigEndian.AppendUint32(raw, uint32(slot))
		raw = binary.BigEndian.AppendUint32(raw, sent)
		raw = binary.BigEndian.AppendUint32(raw, ended)
		raw = append(raw, status)
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(q)))
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(reply)))
		raw = append(raw, q...)
		raw = append(raw, reply...)
	}
	read := func(v func([]byte) error) error { return v(raw) }
	m := newMetrics()
	var last intervalReport
	emit := func(row any) error { last = row.(intervalReport); return nil }
	if _, err := analyze(m, intervalSpec{"test", 4}, read, s, nil, emit); err != nil {
		t.Fatal(err)
	}
	if last.Kind != "interval_complete" || last.QueryCheck == nil || *last.QueryCheck != (questionReceipt{corpusDigest, 3}) {
		t.Fatal(last.QueryCheck)
	}
	// Corrupt the timed-out attempt, whose request must still be checked.
	at := bytes.LastIndex(raw, []byte("load05"))
	raw[at] = 'X'
	last = intervalReport{}
	if _, err := analyze(m, intervalSpec{"test", 4}, read, s, nil, emit); err == nil || last.Kind == "interval_complete" {
		t.Fatal("bad attempted question accepted")
	}
	if _, err := analyze(m, intervalSpec{"test", 4}, read, nil, nil, emit); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(last)
	if err != nil || bytes.Contains(b, []byte("query_check")) {
		t.Fatal("unchecked receipt changed")
	}
}

func TestRefuseDifferentCorpus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corpus.csv")
	if err := os.WriteFile(path, []byte("unrelated corpus"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--check-queries", path, "pilot", "absent"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("wrong corpus: %v", err)
	}
}

func FuzzCapturedQuestion(f *testing.F) {
	s, err := loadQuestions(referenceFile)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint32(0), exampleQuery("load01.secure.test", 1, false))
	f.Add(uint32(4), exampleQuery("load09.secure.test", 1, true))
	f.Fuzz(func(t *testing.T, slot uint32, q []byte) {
		if len(q) > maxQuery {
			return
		}
		err := s.check(slot, q)
		if err == nil && s.check(slot+512, q) != nil {
			t.Fatal("corpus rotation changed after one cycle")
		}
	})
}

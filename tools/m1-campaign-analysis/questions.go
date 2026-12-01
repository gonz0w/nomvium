// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

const corpusDigest = "fa2d409e6660406efc2283236a79595d09cb5915704bdcb34ad9c945946a8347"

type corpusRow struct {
	question                []byte
	name, alias, data       string // canonical wire bytes
	qtype                   uint16
	originalTTL             uint32
	authenticated, negative bool
	refused                 bool
	minimumTTL              int64
	denialZone              string
}

type questionSchedule struct {
	rows          [2][64]corpusRow
	checkReplies  bool
	verifyDenials bool
	trust         *referenceTrust
}

func wireName(name string) string {
	var b strings.Builder
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	return b.String()
}

func (s *questionSchedule) row(slot uint32) *corpusRow {
	stream := slot % streams
	return &s.rows[stream%2][(slot/streams+16*(stream/2))%64]
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular pinned input file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("input exceeds byte limit")
	}
	return data, nil
}

func readPinnedFile(path, digest string, limit int64) ([]byte, error) {
	data, err := readBoundedFile(path, limit)
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return nil, errors.New("pinned input SHA-256 mismatch")
	}
	return data, nil
}

// Both input tables are digest-pinned before their fields reach this decoder.
func questionRow(name, kind, data string) (corpusRow, error) {
	types := map[string]byte{"A": 1, "AAAA": 28, "PTR": 12}
	qtype := types[kind]
	want := corpusRow{name: wireName(name), qtype: uint16(qtype)}
	want.question = append([]byte(want.name), 0, qtype, 0, 1)
	if data != "" {
		if kind == "PTR" {
			want.data = wireName(data)
		} else {
			ip, err := netip.ParseAddr(data)
			if err != nil {
				return want, err
			}
			want.data = string(ip.AsSlice())
		}
	}
	return want, nil
}

func loadQuestions(path string) (*questionSchedule, error) {
	data, err := readPinnedFile(path, corpusDigest, 8192)
	if err != nil {
		return nil, err
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return nil, err
	}
	var result questionSchedule
	var counts [2]int
	for _, row := range rows[1:] {
		class := 0
		if row[0] == "private" {
			class = 1
		}
		want, err := questionRow(row[1], row[2], row[6])
		if err != nil {
			return nil, err
		}
		want.authenticated = row[4] == "1"
		want.negative = row[3] == "NXDOMAIN"
		want.denialZone = wireName("home.arpa.")
		if row[0] == "cached" {
			want.originalTTL = referenceOriginalTTL
			want.denialZone = referenceApex
		}
		if row[5] != "" {
			want.alias = wireName(row[5])
		}
		result.rows[class][counts[class]] = want
		counts[class]++
	}
	return &result, nil
}

func (s *questionSchedule) check(slot uint32, wire []byte) error {
	return s.row(slot).checkQuestion(slot%streams/2 >= 2, wire)
}

func (r *corpusRow) checkQuestion(tcp bool, wire []byte) error {
	want := r.question
	be := binary.BigEndian
	wire, err := dnsMessage(tcp, wire)
	if err != nil {
		return err
	}
	const header = 12
	end := header + len(want)
	if len(wire) < end+11 {
		return errors.New("incomplete DNS question or OPT")
	}
	// A recursive QUERY may also signal AD awareness. CD must be clear.
	if flags := be.Uint16(wire[2:]); flags != 0x0100 && flags != 0x0120 {
		return errors.New("unexpected DNS query flags")
	}
	if be.Uint16(wire[4:]) != 1 || be.Uint32(wire[6:]) != 0 || be.Uint16(wire[10:]) != 1 {
		return errors.New("expected one question and one OPT")
	}
	// Fold only ASCII label case. Length octets are below 'A'; type/class
	// values used by this corpus also fall below 'A'.
	if !equalWireFold(wire[header:end], want) {
		return errors.New("scheduled question name, type or class mismatch")
	}
	opt := wire[end:]
	// Root owner, OPT type, version zero and DO set. The advertised UDP
	// size varies by client. Each option has its own bounded length.
	if opt[0] != 0 || be.Uint16(opt[1:]) != 41 || be.Uint32(opt[5:]) != 0x8000 || int(be.Uint16(opt[9:])) != len(opt)-11 {
		return errors.New("invalid EDNS(0) OPT or DNSSEC flags")
	}
	return checkOptions(opt[11:])
}

func equalWireFold(got, want []byte) bool {
	if len(got) != len(want) {
		return false
	}
	for i, b := range got {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != want[i] {
			return false
		}
	}
	return true
}

func checkOptions(opts []byte) error {
	for len(opts) > 0 {
		if len(opts) < 4 {
			return errors.New("partial EDNS option header")
		}
		n := int(binary.BigEndian.Uint16(opts[2:]))
		if n > len(opts)-4 {
			return errors.New("partial EDNS option data")
		}
		opts = opts[4+n:]
	}
	return nil
}

type questionReceipt struct {
	Corpus  string `json:"corpus_sha256"`
	Checked uint32 `json:"attempts_checked"`
}

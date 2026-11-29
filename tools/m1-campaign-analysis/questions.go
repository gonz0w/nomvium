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
	"os"
	"strings"
	"syscall"
)

const corpusDigest = "fa2d409e6660406efc2283236a79595d09cb5915704bdcb34ad9c945946a8347"

type questionSchedule struct {
	// Uncompressed QNAME, QTYPE and QCLASS for each row in its class.
	questions [2][64][]byte
}

func loadQuestions(path string) (*questionSchedule, error) {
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
		return nil, errors.New("expected a regular M1 corpus file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil {
		return nil, err
	}
	if len(data) > 8192 || fmt.Sprintf("%x", sha256.Sum256(data)) != corpusDigest {
		return nil, errors.New("M1 reference corpus SHA-256 mismatch")
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return nil, err
	}
	var result questionSchedule
	var counts [2]int
	types := map[string]byte{"A": 1, "AAAA": 28, "PTR": 12}
	for _, row := range rows[1:] {
		class := 0
		if row[0] == "private" {
			class = 1
		}
		var question []byte
		for _, label := range strings.Split(strings.TrimSuffix(row[1], "."), ".") {
			question = append(question, byte(len(label)))
			question = append(question, label...)
		}
		question = append(question, 0, 0, types[row[2]], 0, 1)
		result.questions[class][counts[class]] = question
		counts[class]++
	}
	return &result, nil
}

func (s *questionSchedule) check(slot uint32, wire []byte) error {
	stream := slot % streams
	transport := stream / 2
	want := s.questions[stream%2][(slot/streams+16*transport)%64]
	be := binary.BigEndian
	if transport >= 2 {
		if len(wire) < 2 || int(be.Uint16(wire)) != len(wire)-2 {
			return errors.New("TCP query length mismatch")
		}
		wire = wire[2:]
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
	for i, expected := range want {
		got := wire[header+i]
		if got >= 'A' && got <= 'Z' {
			got += 'a' - 'A'
		}
		if got != expected {
			return errors.New("scheduled question name, type or class mismatch")
		}
	}
	opt := wire[end:]
	// Root owner, OPT type, version zero and DO set. The advertised UDP
	// size varies by client. Each option has its own bounded length.
	if opt[0] != 0 || be.Uint16(opt[1:]) != 41 || be.Uint32(opt[5:]) != 0x8000 || int(be.Uint16(opt[9:])) != len(opt)-11 {
		return errors.New("invalid EDNS(0) OPT or DNSSEC flags")
	}
	for opts := opt[11:]; len(opts) > 0; {
		if len(opts) < 4 {
			return errors.New("partial EDNS option header")
		}
		n := int(be.Uint16(opts[2:]))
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

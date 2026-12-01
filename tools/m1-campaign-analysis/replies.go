// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/binary"
	"errors"
)

func dnsMessage(tcp bool, data []byte) ([]byte, error) {
	if !tcp {
		return data, nil
	}
	if len(data) < 2 || int(binary.BigEndian.Uint16(data)) != len(data)-2 {
		return nil, errors.New("TCP message length mismatch")
	}
	return data[2:], nil
}

// Expand to length-prefixed labels so a literal dot in a label cannot change
// its meaning. Each compression jump must refer to an earlier label sequence.
func replyName(w []byte, at int) (string, int, error) {
	var buf [255]byte
	n, end, limit := 0, -1, at
	for steps := 0; at < len(w) && steps < 256; steps++ {
		size := int(w[at])
		at++
		if size&0xc0 == 0xc0 {
			if at >= len(w) {
				break
			}
			ptr := (size&63)<<8 | int(w[at])
			if ptr < 12 || ptr >= limit {
				break
			}
			if end < 0 {
				end = at + 1
			}
			at, limit = ptr, ptr
			continue
		}
		if size > 63 || at+size > len(w) || n+size+1 > len(buf) {
			break
		}
		buf[n] = byte(size)
		n++
		if size == 0 {
			if end < 0 {
				end = at
			}
			return string(buf[:n]), end, nil
		}
		for _, ch := range w[at : at+size] {
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			buf[n] = ch
			n++
		}
		at += size
	}
	return "", 0, errors.New("invalid compressed reply name")
}

type replyRR struct {
	name        string
	kind, class uint16
	ttl         uint32
	start, end  int
}

func readRR(w []byte, at int) (replyRR, error) {
	name, h, err := replyName(w, at)
	if err != nil {
		return replyRR{}, err
	}
	if h+10 > len(w) {
		return replyRR{}, errors.New("partial RR header")
	}
	be := binary.BigEndian
	rr := replyRR{name, be.Uint16(w[h:]), be.Uint16(w[h+2:]), be.Uint32(w[h+4:]), h + 10, h + 10 + int(be.Uint16(w[h+8:]))}
	if rr.end > len(w) {
		return replyRR{}, errors.New("partial RR data")
	}
	return rr, nil
}

type answerSeen struct{ alias, data, soa, opt, aliasSigned, dataSigned bool }

func (s *answerSeen) answer(w []byte, rr replyRR, want *corpusRow, trust *referenceTrust) error {
	if want.negative || want.refused || rr.class != 1 {
		return errors.New("unexpected answer")
	}
	if int64(rr.ttl) < want.minimumTTL {
		return errors.New("opening control has insufficient remaining TTL")
	}
	if rr.ttl > want.originalTTL {
		return errors.New("answer TTL exceeds the reference TTL")
	}
	if rr.kind == 46 && want.authenticated {
		// The reference island uses Ed25519. Check the envelope of any
		// answer signature; validating its value requires the run's key.
		if !referenceSignatureEnvelope(w[rr.start:rr.end]) {
			return errors.New("invalid answer RRSIG header")
		}
		owner, covered := want.name, want.qtype
		if want.alias != "" && rr.name == want.name {
			covered = 5
		} else if want.alias != "" {
			owner = want.alias
		}
		if rr.name != owner || binary.BigEndian.Uint16(w[rr.start:]) != covered {
			return errors.New("unexpected answer RRSIG owner, covered type, signer or size")
		}
		if trust != nil {
			data, seen := want.data, &s.dataSigned
			if covered == 5 {
				data, seen = want.alias, &s.aliasSigned
			}
			if *seen {
				return errors.New("duplicate reference answer signature")
			}
			if err := trust.verify(w[rr.start:rr.end], owner, covered, data); err != nil {
				return err
			}
			*seen = true
		}
		return nil
	}
	if rr.kind == 5 && want.alias != "" && rr.name == want.name && !s.alias {
		name, end, err := replyName(w, rr.start)
		if err != nil || end != rr.end || name != want.alias {
			return errors.New("wrong CNAME target")
		}
		s.alias = true
		return nil
	}
	owner := want.name
	if want.alias != "" {
		owner = want.alias
	}
	if rr.kind != want.qtype || rr.name != owner || s.data {
		return errors.New("unexpected or duplicate answer RR")
	}
	if rr.kind == 12 {
		name, end, err := replyName(w, rr.start)
		if err != nil || end != rr.end || name != want.data {
			return errors.New("wrong PTR target")
		}
	} else if string(w[rr.start:rr.end]) != want.data {
		return errors.New("wrong address")
	}
	s.data = true
	return nil
}

func (s *answerSeen) denial(w []byte, rr replyRR, want *corpusRow) error {
	if s.soa || rr.name != want.denialZone || rr.class != 1 {
		return errors.New("wrong denial SOA")
	}
	_, end, err := replyName(w, rr.start)
	if err != nil || end >= rr.end {
		return errors.New("invalid SOA primary name")
	}
	_, end, err = replyName(w, end)
	if err != nil || end+20 != rr.end {
		return errors.New("invalid SOA data")
	}
	// The RR TTL can age. The final SOA integer is the fixture's configured
	// negative-cache minimum and remains part of the original RDATA.
	if rr.ttl > want.originalTTL {
		return errors.New("SOA TTL exceeds the reference TTL")
	}
	if binary.BigEndian.Uint32(w[end+16:rr.end]) != want.originalTTL {
		return errors.New("unexpected reference SOA MINIMUM")
	}
	s.soa = true
	return nil
}

func (s *questionSchedule) checkReply(slot uint32, query, reply []byte) error {
	return s.row(slot).checkExchangeReply(slot%streams/2 >= 2, query, reply, s.trust, s.verifyDenials)
}

func (want *corpusRow) checkExchangeReply(tcp bool, query, reply []byte, trust *referenceTrust, verifyDenials bool) error {
	q, err := dnsMessage(tcp, query)
	if err != nil {
		return err
	}
	w, err := dnsMessage(tcp, reply)
	if err != nil {
		return err
	}
	be := binary.BigEndian
	if len(q) < 12 || len(w) < 12 || be.Uint16(q) != be.Uint16(w) {
		return errors.New("invalid reply size or transaction ID")
	}
	flags := be.Uint16(w[2:])
	// Require a complete, recursive standard response with CD and the reserved bit clear; AA may vary.
	expected := uint16(0x8180)
	if want.authenticated {
		expected |= 0x20
	}
	if want.negative {
		expected |= 3
	}
	ignoredFlags := uint16(0x0400) // AA may vary.
	if want.refused {
		expected = 0x8105 // Recursion availability is optional on refusal.
		ignoredFlags |= 0x0080
	}
	if flags&^ignoredFlags != expected || be.Uint16(w[4:]) != 1 {
		return errors.New("unexpected reply flags, RCODE or question count")
	}
	name, at, err := replyName(w, 12)
	if err != nil || name != want.name || at+4 > len(w) || be.Uint16(w[at:]) != want.qtype || be.Uint16(w[at+2:]) != 1 {
		return errors.New("wrong echoed question")
	}
	at += 4
	var seen answerSeen
	var proof referenceDenial
	checkDenial := verifyDenials && want.authenticated && want.negative
	for section := 0; section < 3; section++ {
		count := be.Uint16(w[6+2*section:])
		for range count {
			rr, err := readRR(w, at)
			if err != nil {
				return err
			}
			at = rr.end
			if want.refused && rr.kind != 41 {
				return errors.New("unexpected data in refusal")
			}
			switch {
			case rr.kind == 41:
				if section != 2 || seen.opt || rr.name != "\x00" || rr.ttl>>16 != 0 {
					return errors.New("unexpected OPT, extended RCODE or EDNS version")
				}
				if err := checkOptions(w[rr.start:rr.end]); err != nil {
					return err
				}
				seen.opt = true
			case section == 0:
				if err := seen.answer(w, rr, want, trust); err != nil {
					return err
				}
			case section == 1 && checkDenial:
				if err := proof.record(w, rr, trust); err != nil {
					return err
				}
				seen.soa = proof.soa
			case section == 1 && want.negative && rr.kind == 6:
				if err := seen.denial(w, rr, want); err != nil {
					return err
				}
			}
		}
	}
	if checkDenial && !proof.complete(want.name) {
		return errors.New("incomplete reference NXDOMAIN proof")
	}
	if at != len(w) || (want.negative && !seen.soa) || (!want.negative && !want.refused && (!seen.data || seen.alias != (want.alias != ""))) {
		return errors.New("incomplete answer, denial or trailing bytes")
	}
	if trust != nil && want.authenticated && !want.negative && (!seen.dataSigned || (want.alias != "" && !seen.aliasSigned)) {
		return errors.New("missing verified reference answer signature")
	}
	return nil
}

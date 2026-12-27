// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
)

func (c scopeCase) needsAuthority() bool {
	return c.outcome == "NODATA" || c.outcome == "CNAME" || c.outcome == "SERVFAIL" || c.outcome == "STALE" || c.outcome == "EXPIRED"
}

// The retained NSD response has one address, optionally preceded by
// its alias, then one NS and its glue. Signed fixtures put an RRSIG
// immediately after each RRset. Verify at run time outside the fault.
func (c scopeCase) authority(w []byte, trust *referenceTrust) error {
	flags := uint16(0x8500)
	if c.outcome == "STALE" || c.outcome == "EXPIRED" {
		flags = 0x8400
	}
	if c.outcome != "SERVFAIL" && c.outcome != "STALE" && c.outcome != "EXPIRED" {
		trust = nil
	} else if trust == nil {
		return errors.New("missing authority trust anchor")
	}
	return addressAuthority(w, trust, c.want, flags, c.outcome == "CNAME")
}

func addressAuthority(w []byte, trust *referenceTrust, want corpusRow, flags uint16, alias bool) error {
	zone := "public.test."
	answers, nameservers, additional := uint16(1), uint16(1), uint16(2)
	if alias {
		answers++
	}
	if trust != nil {
		zone = "secure.test."
		answers, nameservers, additional = 2, 2, 3
	}
	be := binary.BigEndian
	at := 12 + len(want.question)
	if len(w) < at || be.Uint16(w[2:]) != flags || be.Uint16(w[4:]) != 1 ||
		be.Uint16(w[6:]) != answers || be.Uint16(w[8:]) != nameservers || be.Uint16(w[10:]) != additional ||
		!bytes.Equal(w[12:at], want.question) {
		return errors.New("wrong authority header or question")
	}
	owner := want.name
	if alias {
		target := wireName("target.public.test.")
		end, err := authoritySet(w, at, owner, 5, target, nil)
		if err != nil {
			return err
		}
		owner, at = target, end
	}
	at, err := authoritySet(w, at, owner, want.qtype, want.data, trust)
	if err != nil {
		return err
	}
	ns := wireName("ns." + zone)
	at, err = authoritySet(w, at, wireName(zone), 2, ns, trust)
	if err != nil {
		return err
	}
	at, err = authoritySet(w, at, ns, 1, "\xc0\x00\x02\x35", trust) // 192.0.2.53
	if err != nil {
		return err
	}
	if !bytes.Equal(w[at:], []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}) {
		return errors.New("unexpected authority OPT or trailing data")
	}
	return nil
}

// Compare canonical data before using it to verify a single-record RRset.
// Unlike cached client replies, the authority records have unaged TTLs.
func authoritySet(w []byte, at int, owner string, kind uint16, data string, trust *referenceTrust) (int, error) {
	ttl := uint32(0)
	if trust != nil {
		ttl = referenceOriginalTTL
	}
	rr, err := readRR(w, at)
	if err != nil || rr.name != owner || rr.kind != kind || rr.class != 1 || rr.ttl != ttl {
		return 0, errors.New("unexpected authority record")
	}
	if kind == 2 || kind == 5 {
		name, end, err := replyName(w, rr.start)
		if err != nil || end != rr.end || name != data {
			return 0, errors.New("wrong authority target")
		}
	} else if kind == 6 {
		primary, pos, err := replyName(w, rr.start)
		if err != nil || pos >= rr.end {
			return 0, errors.New("invalid authority SOA primary")
		}
		mailbox, pos, err := replyName(w, pos)
		if err != nil || pos+20 != rr.end || primary+mailbox+string(w[pos:rr.end]) != data {
			return 0, errors.New("unexpected authority SOA")
		}
	} else if string(w[rr.start:rr.end]) != data {
		return 0, errors.New("wrong authority record data")
	}
	if trust == nil {
		return rr.end, nil
	}
	sig, err := readRR(w, rr.end)
	if err != nil || sig.name != owner || sig.kind != 46 || sig.class != 1 || sig.ttl != ttl {
		return 0, errors.New("missing authority signature")
	}
	raw := w[sig.start:sig.end]
	if !referenceSignatureEnvelope(raw) || binary.BigEndian.Uint16(raw) != kind {
		return 0, errors.New("wrong authority signature envelope")
	}
	return sig.end, trust.verify(raw, owner, kind, data)
}

// An empty answer, a single expected alias, or validation failure. No
// address or other RR may remain in any section, including additional.
func (c scopeCase) filtered(tcp bool, query, reply []byte) error {
	q, err := dnsMessage(tcp, query)
	if err != nil {
		return err
	}
	w, err := dnsMessage(tcp, reply)
	if err != nil {
		return err
	}
	be := binary.BigEndian
	flags, answers := uint16(0x8180), uint16(0)
	if c.outcome == "TLSFAIL" || c.outcome == "SERVFAIL" || c.outcome == "STALE" || c.outcome == "EXPIRED" {
		flags |= 2
	}
	if c.outcome == "CNAME" {
		answers = 1
	}
	if len(q) < 12 || len(w) < 12 || be.Uint16(q) != be.Uint16(w) || be.Uint16(w[2:]) != flags ||
		be.Uint16(w[4:]) != 1 || be.Uint16(w[6:]) != answers || be.Uint16(w[8:]) != 0 || be.Uint16(w[10:]) != 1 {
		return errors.New("unexpected filtered response header")
	}
	at := 12 + len(c.want.question)
	if len(w) < at || !bytes.Equal(w[12:at], c.want.question) {
		return errors.New("wrong filtered question")
	}
	if answers == 1 {
		rr, err := readRR(w, at)
		if err != nil {
			return err
		}
		if err := c.checkUnsignedRecord(w, at, rr); err != nil {
			return err
		}
		at = rr.end
	}
	return c.checkClientOPT(w[at:])
}

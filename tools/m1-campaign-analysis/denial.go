// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/binary"
	"errors"
)

var referenceApex = wireName("secure.test.")

const firstReferenceLabel = "aliasload01"

// The first NSEC in the frozen fixture has window 0 and types NS, SOA,
// RRSIG, NSEC and DNSKEY. Its next name is uncompressed (RFC 4034 §4.1.1).
var referenceNext = wireName(firstReferenceLabel + ".secure.test.")
var referenceNSEC = referenceNext + "\x00\x07\x22\x00\x00\x00\x00\x03\x80"
var referenceSOA = func() string {
	data := []byte(wireName("ns.secure.test.") + wireName("hostmaster.secure.test."))
	for _, value := range []uint32{2026100801, 60, 60, 86400, referenceOriginalTTL} {
		data = binary.BigEndian.AppendUint32(data, value)
	}
	return string(data)
}()

type referenceDenial struct{ soa, nsec, soaSigned, nsecSigned bool }

func (p *referenceDenial) record(w []byte, rr replyRR, trust *referenceTrust) error {
	if rr.name != referenceApex || rr.class != 1 || rr.ttl > referenceOriginalTTL {
		return errors.New("unexpected reference denial owner, class or TTL")
	}
	data := w[rr.start:rr.end]
	switch rr.kind {
	case 6:
		primary, pos, err := replyName(w, rr.start)
		if err != nil || pos >= rr.end {
			return errors.New("invalid reference SOA primary")
		}
		mailbox, pos, err := replyName(w, pos)
		if err != nil || pos+20 != rr.end || primary+mailbox+string(w[pos:rr.end]) != referenceSOA || p.soa {
			return errors.New("unexpected or duplicate reference SOA")
		}
		p.soa = true
	case 47:
		nextSize := len(referenceNext)
		if p.nsec || len(data) != len(referenceNSEC) || !equalWireFold(data[:nextSize], []byte(referenceNSEC[:nextSize])) || string(data[nextSize:]) != referenceNSEC[nextSize:] {
			return errors.New("unexpected or duplicate reference NSEC")
		}
		p.nsec = true
	case 46:
		if !referenceSignatureEnvelope(data) {
			return errors.New("invalid reference denial RRSIG envelope")
		}
		covered := binary.BigEndian.Uint16(data)
		var canonical string
		var signed *bool
		switch covered {
		case 6:
			canonical, signed = referenceSOA, &p.soaSigned
		case 47:
			canonical, signed = referenceNSEC, &p.nsecSigned
		default:
			return errors.New("unexpected reference denial signature type")
		}
		if *signed {
			return errors.New("duplicate reference denial signature")
		}
		if err := trust.verify(data, referenceApex, covered, canonical); err != nil {
			return err
		}
		*signed = true
	default:
		return errors.New("unexpected reference denial authority record")
	}
	return nil
}

func (p *referenceDenial) complete(name string) bool {
	if !p.soa || !p.nsec || !p.soaSigned || !p.nsecSigned || len(name) <= len(referenceApex)+1 {
		return false
	}
	// Only direct children in the open interval (apex, aliasload01) qualify.
	// The apex is their closest encloser and '*' sorts inside this same gap.
	end := 1 + int(name[0])
	return end < len(name) && name[end:] == referenceApex && name[1:end] < firstReferenceLabel
}

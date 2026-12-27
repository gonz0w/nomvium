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

// Verify that the authority supplied the expected address. For trust
// faults, verify the new signature at actual run time, outside the fault.
func (c scopeCase) authority(w []byte, trust *referenceTrust) error {
	want := c.want
	if c.outcome == "CNAME" {
		want.alias = wireName("target.public.test.")
	}
	flags := uint16(0x8500)
	if c.outcome == "STALE" || c.outcome == "EXPIRED" {
		flags = 0x8400
	}
	if c.outcome == "SERVFAIL" || c.outcome == "STALE" || c.outcome == "EXPIRED" {
		want.authenticated = true
		want.originalTTL = referenceOriginalTTL
	}
	be := binary.BigEndian
	at := 12 + len(want.question)
	if len(w) < at || be.Uint16(w[2:]) != flags || be.Uint16(w[4:]) != 1 ||
		string(w[12:at]) != string(want.question) {
		return errors.New("wrong authority question or flags")
	}
	var seen answerSeen
	for section := 0; section < 3; section++ {
		for range be.Uint16(w[6+section*2:]) {
			rr, err := readRR(w, at)
			if err != nil {
				return err
			}
			at = rr.end
			if section == 0 {
				if err := seen.answer(w, rr, &want, trust); err != nil {
					return err
				}
			}
		}
	}
	if at != len(w) || !seen.data || seen.alias != (want.alias != "") || seen.dataSigned != want.authenticated {
		return errors.New("incomplete authority answer")
	}
	return nil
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
		if err != nil || rr.name != c.want.name || rr.kind != 5 || rr.class != 1 || rr.ttl != 0 {
			return errors.New("wrong filtered alias")
		}
		target, end, err := replyName(w, rr.start)
		if err != nil || end != rr.end || target != wireName("target.public.test.") {
			return errors.New("unexpected alias target")
		}
		at = rr.end
	}
	return c.checkClientOPT(w[at:])
}

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

type publisherDNSExpectation struct {
	id, kind    uint16
	name        string
	direct, tcp bool
	ttl         uint32
	addresses   []netip.Addr
	policy      *publisherPolicy
	serial      uint32
}

// decodePublisherName bounds hops, expanded size and pointer direction. It
// rejects forward/self pointers and malformed labels, including inside RDATA.
func decodePublisherName(data []byte, start int) (string, int, error) {
	offset, end, hops, total := start, -1, 0, 0
	labels := make([]string, 0, 8)
	for {
		if offset < 12 || offset >= len(data) || hops > 128 {
			return "", 0, ErrInput
		}
		hops++
		n := int(data[offset])
		offset++
		if n&0xc0 == 0xc0 {
			if offset >= len(data) {
				return "", 0, ErrInput
			}
			ptr := (n&63)<<8 | int(data[offset])
			offset++
			if ptr < 12 || ptr >= offset-2 {
				return "", 0, ErrInput
			}
			if end < 0 {
				end = offset
			}
			offset = ptr
			continue
		}
		if n > 63 || offset+n > len(data) {
			return "", 0, ErrInput
		}
		if n == 0 {
			if end < 0 {
				end = offset
			}
			name := strings.Join(labels, ".") + "."
			if !publisherDNSName(name) {
				return "", 0, ErrInput
			}
			return name, end, nil
		}
		total += n + 1
		if total > 254 {
			return "", 0, ErrInput
		}
		label := string(data[offset : offset+n])
		for _, b := range []byte(label) {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return "", 0, ErrInput
			}
		}
		labels = append(labels, label)
		offset += n
	}
}
func verifyPublisherDNS(wire []byte, e publisherDNSExpectation) error {
	if e.tcp {
		if len(wire) < 2 || int(binary.BigEndian.Uint16(wire)) != len(wire)-2 {
			return ErrInput
		}
		wire = wire[2:]
	}
	if len(wire) < 12 || len(wire) > 4096 || binary.BigEndian.Uint16(wire) != e.id {
		return ErrInput
	}
	flags := binary.BigEndian.Uint16(wire[2:])
	if flags&0x8000 == 0 || flags&0x7a7f != 0 || e.direct && flags&0x0400 == 0 || !e.direct && flags&0x0400 != 0 {
		return ErrInput
	}
	// A direct profile has only QR/AA; resolver permits RD and RA. No extra RRs.
	if e.direct && flags != 0x8400 || !e.direct && flags != 0x8180 {
		return ErrInput
	}
	count := int(binary.BigEndian.Uint16(wire[6:]))
	expected := len(e.addresses)
	if e.kind == 6 {
		expected = 1
	}
	if binary.BigEndian.Uint16(wire[4:]) != 1 || count != expected || count < 1 || binary.BigEndian.Uint16(wire[8:]) != 0 || binary.BigEndian.Uint16(wire[10:]) != 0 {
		return ErrInput
	}
	name, pos, err := decodePublisherName(wire, 12)
	if err != nil || name != e.name || pos+4 > len(wire) || binary.BigEndian.Uint16(wire[pos:]) != e.kind || binary.BigEndian.Uint16(wire[pos+2:]) != 1 {
		return ErrInput
	}
	pos += 4
	seen := make(map[netip.Addr]bool, expected)
	for range count {
		name, next, err := decodePublisherName(wire, pos)
		if err != nil || name != e.name || next+10 > len(wire) {
			return ErrInput
		}
		pos = next
		kind, class, ttl, size := binary.BigEndian.Uint16(wire[pos:]), binary.BigEndian.Uint16(wire[pos+2:]), binary.BigEndian.Uint32(wire[pos+4:]), int(binary.BigEndian.Uint16(wire[pos+8:]))
		pos += 10
		if kind != e.kind || class != 1 || ttl == 0 || ttl > e.ttl || e.direct && ttl != e.ttl || size < 1 || pos+size > len(wire) {
			return ErrInput
		}
		end := pos + size
		if kind == 6 {
			if e.policy == nil {
				return ErrInput
			}
			ns, n, err := decodePublisherName(wire, pos)
			if err != nil {
				return ErrInput
			}
			rname, n, err := decodePublisherName(wire, n)
			if err != nil || ns != e.policy.NS || rname != e.policy.RName || n+20 != end {
				return ErrInput
			}
			for i, value := range []uint32{e.serial, e.policy.Refresh, e.policy.Retry, e.policy.Expire, e.policy.Minimum} {
				if binary.BigEndian.Uint32(wire[n+4*i:]) != value {
					return ErrInput
				}
			}
		} else if kind == 1 && size == 4 {
			addr := netip.AddrFrom4([4]byte(wire[pos:end]))
			if seen[addr] {
				return ErrInput
			}
			seen[addr] = true
		} else {
			return ErrInput
		}
		pos = end
	}
	if pos != len(wire) {
		return ErrInput
	}
	for _, addr := range e.addresses {
		if !seen[addr] {
			return ErrInput
		}
	}
	return nil
}

// Expected RRsets come from the independently validated target, never command
// status. This first apply profile verifies the changed name's entire A RRset.
func publisherExpectedAddresses(p *publisherPolicy, draftBytes []byte, name string) ([]netip.Addr, uint32, error) {
	d, err := parsePublisherCatalog(draftBytes)
	if err != nil {
		return nil, 0, err
	}
	c, err := publisherRows(p, d)
	if err != nil {
		return nil, 0, err
	}
	var addrs []netip.Addr
	var ttl uint32
	for _, r := range c.Records {
		if r.Name == name && r.Type == "A" {
			addr, err := netip.ParseAddr(r.Value)
			if err != nil {
				return nil, 0, ErrInput
			}
			addrs = append(addrs, addr)
			ttl = uint32(r.TTL)
		}
	}
	if len(addrs) == 0 {
		return nil, 0, ErrInput
	}
	return addrs, ttl, nil
}
func publisherObservationDigest(zone []byte, settlement [32]byte, responses [][]byte) string {
	var b bytes.Buffer
	b.WriteString("nomvium-publisher-observation-v1\n")
	b.WriteString(publisherDigest(zone))
	b.Write(settlement[:])
	for _, r := range responses {
		b.Write(binary.BigEndian.AppendUint32(nil, uint32(len(r))))
		b.Write(r)
	}
	return publisherDigest(b.Bytes())
}

// SPDX-License-Identifier: BSD-3-Clause
// Package records models private draft intent. It performs no serving,
// publication, authentication, lease expiry or namespace-authority operation.
package records

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrInput     = errors.New("invalid record draft")
	ErrOwnership = errors.New("record draft ownership constraint")
)

type record struct {
	zone, name, kind, value, owner, source string
	ttl                                    uint64
}

// Draft is immutable and unbound. Its zero value is unavailable.
type Draft struct {
	data    []byte
	zones   string
	records map[string]record
}

func (d *Draft) Export() []byte {
	if d == nil {
		return nil
	}
	return slices.Clone(d.data)
}
func (d *Draft) Revision() string {
	if d == nil || len(d.data) == 0 {
		return ""
	}
	h := sha256.Sum256(append([]byte("nomvium-record-draft-v1\n"), d.data...))
	return "sha256:" + hex.EncodeToString(h[:])
}

func ParseDraft(in []byte) (*Draft, error) {
	v, e := decode(in, 64*1024)
	if e != nil {
		return nil, e
	}
	m, ok := object(v, "version", "zones", "records")
	if !ok {
		return nil, ErrInput
	}
	if _, ok = integer(m["version"], 1, 1); !ok {
		return nil, ErrInput
	}
	zones, ok := array(m["zones"], 1, 8)
	if !ok {
		return nil, ErrInput
	}
	rows, ok := array(m["records"], 0, 256)
	if !ok {
		return nil, ErrInput
	}
	type zone struct{ name, kind string }
	zmap := map[string]zone{}
	for _, raw := range zones {
		z, ok := object(raw, "id", "name", "kind")
		if !ok {
			return nil, ErrInput
		}
		id, name, kind := text(z["id"]), text(z["name"]), text(z["kind"])
		if !identifier(id) || !dns(name) {
			return nil, ErrInput
		}
		if _, yes := zmap[id]; yes {
			return nil, ErrInput
		}
		switch kind {
		case "forward":
			if inside(name, "in-addr.arpa.") || inside(name, "ip6.arpa.") {
				return nil, ErrInput
			}
		case "reverse-ipv4":
			if !reverse(name, false, false) {
				return nil, ErrInput
			}
		case "reverse-ipv6":
			if !reverse(name, true, false) {
				return nil, ErrInput
			}
		default:
			return nil, ErrInput
		}
		for _, old := range zmap {
			if inside(name, old.name) || inside(old.name, name) {
				return nil, ErrInput
			}
		}
		zmap[id] = zone{name, kind}
	}
	records := map[string]record{}
	owners := map[string]string{}
	ttls := map[string]uint64{}
	data := map[string]bool{}
	for _, raw := range rows {
		r, ok := object(raw, "id", "zone_id", "name", "type", "value", "ttl", "owner")
		if !ok {
			return nil, ErrInput
		}
		o, ok := object(r["owner"], "kind", "source")
		if !ok {
			return nil, ErrInput
		}
		id, zid, name, kind, val := text(r["id"]), text(r["zone_id"]), text(r["name"]), text(r["type"]), text(r["value"])
		ttl, ok := integer(r["ttl"], 1, 86400)
		if !ok || !identifier(id) || !dns(name) {
			return nil, ErrInput
		}
		if _, yes := records[id]; yes {
			return nil, ErrInput
		}
		z, yes := zmap[zid]
		if !yes || !inside(name, z.name) {
			return nil, ErrInput
		}
		owner := text(o["kind"])
		source, ok := o["source"].(string)
		if !ok || !(owner == "manual" && source == "" || owner == "external" && identifier(source)) {
			return nil, ErrInput
		}
		switch kind {
		case "A", "AAAA":
			if z.kind != "forward" || !address(val, kind == "AAAA") {
				return nil, ErrInput
			}
		case "PTR":
			if z.kind == "forward" || !reverse(name, z.kind == "reverse-ipv6", true) || !dns(val) {
				return nil, ErrInput
			}
		default:
			return nil, ErrInput
		}
		key := zid + "\x00" + name
		ownership := owner + "\x00" + source
		if old, exists := owners[key]; exists && old != ownership {
			return nil, ErrInput
		}
		owners[key] = ownership
		rrset := key + "\x00" + kind
		if old, exists := ttls[rrset]; exists && old != ttl {
			return nil, ErrInput
		}
		ttls[rrset] = ttl
		datum := rrset + "\x00" + val
		if data[datum] {
			return nil, ErrInput
		}
		data[datum] = true
		records[id] = record{zid, name, kind, val, owner, source, ttl}
	}
	sortObjects(zones)
	sortObjects(rows)
	return &Draft{canonical(m), string(canonical(zones)), records}, nil
}

// CheckManualChange compares supplied drafts only. It proves neither caller
// authority nor that old is current observed state. A future adapter must bind it.
func CheckManualChange(old, next *Draft) error {
	if old == nil || next == nil || len(old.data) == 0 || len(next.data) == 0 {
		return ErrInput
	}
	if old.zones != next.zones {
		return ErrOwnership
	}
	for id, r := range old.records {
		n, exists := next.records[id]
		if r.owner == "external" && (!exists || n != r) {
			return ErrOwnership
		}
		if exists && (r.owner != n.owner || r.source != n.source) {
			return ErrOwnership
		}
	}
	for id, r := range next.records {
		if r.owner == "external" {
			if previous, ok := old.records[id]; !ok || previous != r {
				return ErrOwnership
			}
		}
	}
	return nil
}
func inside(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }
func dns(s string) bool {
	if len(s) < 2 || len(s) > 253 || !strings.HasSuffix(s, ".") {
		return false
	}
	for _, label := range strings.Split(s[:len(s)-1], ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func reverse(s string, v6, complete bool) bool {
	suffix := "in-addr.arpa."
	maximum := 4
	if v6 {
		suffix = "ip6.arpa."
		maximum = 32
	}
	if !strings.HasSuffix(s, "."+suffix) {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(s, "."+suffix), ".")
	if len(labels) < 1 || len(labels) > maximum || complete && len(labels) != maximum {
		return false
	}
	for _, l := range labels {
		if v6 {
			if len(l) != 1 || !strings.Contains("0123456789abcdef", l) {
				return false
			}
		} else {
			n, e := strconv.Atoi(l)
			if e != nil || n < 0 || n > 255 || strconv.Itoa(n) != l {
				return false
			}
		}
	}
	return true
}
func address(s string, v6 bool) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.String() == s && a.Zone() == "" && !a.Is4In6() && a.Is6() == v6 && !a.IsUnspecified() && !a.IsMulticast() && s != "255.255.255.255"
}

// SPDX-License-Identifier: BSD-3-Clause

// Package labdns contains only the offline three-question experiment.
package labdns

import "bytes"

// Accept only the three literal, single-question, non-EDNS lab datagrams.
func Question(q []byte) bool {
	if len(q) < 12 || string(q[2:12]) != "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" {
		return false
	}
	const suffix = "\x03lab\x07example\x00\x00\x01\x00\x01"
	switch string(q[12:]) {
	case "\x03ads" + suffix, "\x06except" + suffix, "\x07private" + suffix:
		return true
	}
	return false
}

func Forward(q []byte, routes string, ask func(int, []byte) []byte) ([]byte, byte) {
	if !Question(q) {
		return nil, 0
	}
	switch routes {
	case "P", "S", "PS", "SP":
	default:
		return nil, 0
	}
	for i := 0; i < len(routes); i++ {
		port := 15353
		if routes[i] == 'S' {
			port = 15354
		}
		r := ask(port, q)
		if r == nil {
			continue
		}
		if len(r) < len(q) || len(r) > 512 || !bytes.Equal(r[:2], q[:2]) ||
			r[2]&0xfa != 0x80 || !bytes.Equal(r[4:6], q[4:6]) || !bytes.Equal(r[12:len(q)], q[12:]) {
			return nil, 0
		}
		if r[3]&15 == 5 && i+1 < len(routes) {
			continue
		}
		return r, routes[i]
	}
	return nil, 0
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && nomvium_failover_lab

package main

import (
	"bytes"
	"net"
	"time"
)

func loopback(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
}

// Accept only the three literal, single-question, non-EDNS lab datagrams.
func fixtureQuestion(q []byte) bool {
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

func askResolver(port int, q []byte) []byte {
	c, err := net.DialUDP("udp4", nil, loopback(port))
	if err != nil {
		return nil
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(400*time.Millisecond)) != nil {
		return nil
	}
	if n, err := c.Write(q); err != nil || n != len(q) {
		return nil
	}
	var data [513]byte
	n, err := c.Read(data[:])
	if err != nil {
		return nil
	}
	return data[:n]
}

func forwardFixture(q []byte, routes string, ask func(int, []byte) []byte) ([]byte, byte) {
	if !fixtureQuestion(q) {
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

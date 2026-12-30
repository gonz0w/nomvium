// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && (nomvium_failover_lab || nomvium_crosshost_lab)

package main

import (
	"net"
	"time"

	"github.com/gonz0w/nomvium/internal/labdns"
)

func loopback(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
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

var fixtureQuestion = labdns.Question
var forwardFixture = labdns.Forward

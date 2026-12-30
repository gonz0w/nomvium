// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && nomvium_failover_lab

package main

import (
	"bytes"
	"slices"
	"testing"
)

const adsQuery = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x03lab\x07example\x00\x00\x01\x00\x01"

func TestForwardFixture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		routes string
		status int
		route  byte
		calls  []int
	}{
		{"standby serving", "SP", 3, 'S', []int{15354}},
		{"only primary", "P", 3, 'P', []int{15353}},
		{"withdrawn standby", "P", -1, 0, []int{15353}},
		{"empty", "", 3, 0, nil},
		{"invalid", "PP", 3, 0, nil},
		{"reverse loss", "SP", -1, 'P', []int{15354, 15353}},
		{"reverse guard", "SP", 5, 'P', []int{15354, 15353}},
		{"primary", "PS", 3, 'P', []int{15353}},
		{"withdrawn", "S", 3, 'S', []int{15354}},
		{"port loss", "PS", -1, 'S', []int{15353, 15354}},
		{"guard", "PS", 5, 'S', []int{15353, 15354}},
		{"both down", "PS", -2, 0, []int{15353, 15354}},
		{"wrong ID", "PS", -3, 0, []int{15353}},
		{"wrong question", "PS", -4, 0, []int{15353}},
		{"wrong answer visible", "PS", 2, 'P', []int{15353}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []int
			reply, route := forwardFixture([]byte(adsQuery), tc.routes, func(port int, q []byte) []byte {
				calls = append(calls, port)
				if string(q) != adsQuery {
					t.Fatal("query changed")
				}
				r := bytes.Clone(q)
				r[2] = 0x81
				r[3] = 3
				if tc.status == -2 {
					return nil
				}
				if len(calls) == 1 {
					switch tc.status {
					case -1:
						return nil
					case -3:
						r[0]++
					case -4:
						r[13]++
					default:
						r[3] = byte(tc.status)
					}
				}
				return r
			})
			if route != tc.route || (reply == nil) != (route == 0) || !slices.Equal(tc.calls, calls) {
				t.Fatalf("route %c calls %v", route, calls)
			}
		})
	}
}

func FuzzFixtureQuestion(f *testing.F) {
	f.Add([]byte(adsQuery))
	f.Add([]byte(adsQuery + "x"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, q []byte) {
		asked := false
		forwardFixture(q, "PS", func(port int, wire []byte) []byte {
			asked = true
			if port != 15353 && port != 15354 {
				t.Fatal(port)
			}
			if len(wire) < 12 || !bytes.Equal(wire[2:12], []byte(adsQuery)[2:12]) {
				t.Fatal("header")
			}
			switch string(wire[12:]) {
			case adsQuery[12:], "\x06except" + adsQuery[16:], "\x07private" + adsQuery[16:]:
			default:
				t.Fatal("non-fixture question")
			}
			return wire
		})
		if asked != fixtureQuestion(q) {
			t.Fatal("routing mismatch")
		}
	})
}

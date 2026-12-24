// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"net"
	"os"
	"strings"
	"testing"
)

func TestMatrix(t *testing.T) {
	checkMatrix(t, "access.csv", 6)
	checkMatrix(t, "cases.csv", 12)
	checkMatrix(t, "private.csv", 16)
	checkMatrix(t, "privacy.csv", 10)
}

func checkMatrix(t *testing.T, file string, count int) {
	data, err := os.ReadFile("../fixtures/m1-scope/" + file)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil || len(rows) != count+1 {
		t.Fatal("scope matrix")
	}
	for i, r := range rows[1:] {
		for _, lane := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
			q, src, dst, err := question(data, lane, r[1], i+1)
			if err != nil {
				t.Fatal(err)
			}
			if lane[:3] == "tcp" {
				if int(binary.BigEndian.Uint16(q)) != len(q)-2 {
					t.Fatal("bad TCP framing")
				}
				q = q[2:]
			}
			link := "1"
			if r[1] == "vpn" {
				link = "4"
			} else if r[1] == "wan" {
				link = "5"
			} else if r[1] == "guest" || r[1] == "denied" {
				link = "2"
			}
			want, listener := "10.58."+link+".2", "10.58.1.1"
			if lane[3] == '6' {
				want, listener = "fd58:"+link+"::2", "fd58:1::1"
			}
			if src != want || dst != net.JoinHostPort(listener, "15353") {
				t.Fatal(src, dst)
			}
			if !bytes.Equal(q[:12], []byte{88, byte(i + 1), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}) {
				t.Fatal("header")
			}
			q = q[12:]
			for _, label := range strings.Split(r[2], ".") {
				size := int(q[0])
				if string(q[1:1+size]) != label {
					t.Fatal("name")
				}
				q = q[1+size:]
			}
			kind := map[string]byte{"PTR": 12, "A": 1, "AAAA": 28}[r[3]]
			wantWire := []byte{0, kind, 0, 1, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
			if r[0] == "rotated" {
				wantWire[14] = 11
				wantWire = append(wantWire, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2)
			}
			if kind == 0 || !bytes.Equal(q, wantWire) {
				t.Fatal("type, class or OPT")
			}
		}
	}
	for _, bad := range []struct {
		lane, role string
		row        int
	}{{"udp", "allowed", 1}, {"udp4", "denied", 1}, {"udp4", "allowed", 0}, {"tcp6", "allowed", count + 1}} {
		if _, _, _, err := question(data, bad.lane, bad.role, bad.row); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, _, _, err := question(append(data, '\n'), "udp4", "allowed", 1); err == nil {
		t.Fatal("matrix drift")
	}
}

func TestPlainControls(t *testing.T) {
	data, err := os.ReadFile("../fixtures/m1-scope/access.csv")
	if err != nil {
		t.Fatal(err)
	}
	for i, lane := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
		for _, id := range []int{9 + i, 13 + i} {
			q, src, dst, err := question(data, lane, "plain", id)
			if err != nil {
				t.Fatal(err)
			}
			wantSrc, wantDst := "10.58.3.1", "10.58.3.2:53"
			if lane[3] == '6' {
				wantSrc, wantDst = "fd58:3::1", "[fd58:3::2]:53"
			}
			want := []byte{0x58, byte(id), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
			want = append(want, 6, 'l', 'o', 'a', 'd', '0'+byte(id/10), '0'+byte(id%10))
			want = append(want, "\x06secure\x04test\x00\x00\x01\x00\x01"...)
			if lane[:3] == "tcp" {
				want = append(binary.BigEndian.AppendUint16(nil, uint16(len(want))), want...)
			}
			if !bytes.Equal(q, want) || src != wantSrc || dst != wantDst {
				t.Fatal(lane, id, src, dst, q)
			}
		}
		for _, bad := range []int{0, 8, 10 + i, 17} {
			if _, _, _, err := question(data, lane, "plain", bad); err == nil {
				t.Fatal("unexpected control", lane, bad)
			}
		}
	}
	other, err := os.ReadFile("../fixtures/m1-scope/cases.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := question(other, "udp4", "plain", 9); err == nil {
		t.Fatal("accepted control outside access pilot")
	}
}

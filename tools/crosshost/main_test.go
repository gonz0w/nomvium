// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"slices"
	"testing"
)

const ads = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x03lab\x07example\x00\x00\x01\x00\x01"

func TestStickySurvivor(t *testing.T) {
	var p pair
	for _, tc := range []struct {
		down  int
		path  byte
		ports []int
	}{
		{0, 'P', []int{15353}}, {15353, 'S', []int{15353, 15354}}, {0, 'S', []int{15354}},
		{15354, 'P', []int{15354, 15353}}, {0, 'P', []int{15353}},
	} {
		var calls []int
		r, path := p.answer([]byte(ads), func(port int, b []byte) []byte {
			calls = append(calls, port)
			if port == tc.down {
				return nil
			}
			data := bytes.Clone(b)
			data[2] = 0x81
			data[3] = 3
			return data
		})
		if path != tc.path || len(r) == 0 || !slices.Equal(calls, tc.ports) {
			t.Fatal(path, calls)
		}
	}
}
func TestFrame(t *testing.T) {
	frame := packet([]byte(ads))[4:]
	if payload(frame) != nil {
		t.Fatal("reflected request")
	}
	copy(frame, clientMAC+guestMAC)
	ip := frame[14:]
	copy(ip[12:], guestIP+clientIP)
	big.PutUint16(ip[20:], 15355)
	big.PutUint16(ip[22:], 53001)
	if string(payload(frame)) != ads {
		t.Fatal("wrong response")
	}
	for _, i := range []int{0, 6, 12, 14, 16, 20, 24, 26, 34, 36, 38} {
		bad := bytes.Clone(frame)
		bad[i] ^= 1
		if payload(bad) != nil {
			t.Fatal(i)
		}
	}
	for i := range frame {
		if payload(frame[:i]) != nil {
			t.Fatal(i)
		}
	}
}
func FuzzPayload(f *testing.F) {
	f.Add(packet([]byte(ads))[4:])
	f.Fuzz(func(t *testing.T, b []byte) {
		if p := payload(b); p != nil && len(p) > len(b)-42 {
			t.Fatal("oversize")
		}
	})
}

func TestMissLeavesServiceAvailable(t *testing.T) {
	var p pair
	var log bytes.Buffer
	r, err := p.handle([]byte(ads), &log, func(int, []byte) []byte { return nil })
	if err != nil || r != nil || !bytes.HasPrefix(log.Bytes(), []byte("4660 MISS ")) || p.standby {
		t.Fatal(err, log.String())
	}
	log.Reset()
	r, err = p.handle([]byte(ads), &log, func(port int, q []byte) []byte {
		if port == 15353 {
			return nil
		}
		response := bytes.Clone(q)
		response[2] = 0x81
		response[3] = 3
		return response
	})
	if err != nil || r == nil || log.String() != "4660 S\n" || !p.standby {
		t.Fatal(err, log.String())
	}
}

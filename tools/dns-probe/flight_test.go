// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/binary"
	"testing"
)

func TestHeldPeerPreservesQuestionAndRejectsUnrelatedTraffic(t *testing.T) {
	qname := "q17.tcp4.flight.test."
	request := queryName(69, qname)
	wire, err := peerResponse(request, qname)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(wire) != 69 || wire[2]&4 == 0 {
		t.Fatal("peer lost ID or authority flag")
	}
	if value, err := answerName(wire, 69, qname); err != nil || value != "192.0.2.10" {
		t.Fatalf("peer response: %s %v", value, err)
	}
	if _, err := answer(wire, 69); err == nil {
		t.Fatal("flight name accepted as original recorder question")
	}
	for n := 0; n < len(request); n++ {
		if _, err := peerResponse(request[:n], qname); err == nil {
			t.Fatalf("accepted truncated request %d", n)
		}
	}
	for _, changed := range [][]byte{queryName(69, "other.flight.test."), append(request, make([]byte, 4096)...)} {
		if _, err := peerResponse(changed, qname); err == nil {
			t.Fatal("accepted unrelated/oversized request")
		}
	}
	compressed := append(append(append([]byte(nil), request[:12]...), 0xc0, 18, 0, 1, 0, 1), request[12:len(request)-4]...)
	if _, err := peerResponse(compressed, qname); err == nil {
		t.Fatal("accepted question pointer into discarded request tail")
	}
	for _, offset := range []int{2, 5, len(request) - 3} {
		changed := append([]byte(nil), request...)
		changed[offset] = 255
		if _, err := peerResponse(changed, qname); err == nil {
			t.Fatal("accepted wrong header/type")
		}
	}
}

func FuzzHeldPeer(f *testing.F) {
	qname := "q1.tcp4.flight.test."
	f.Add(queryName(5, qname))
	f.Add([]byte{0xc0, 0})
	f.Fuzz(func(t *testing.T, request []byte) {
		wire, err := peerResponse(request, qname)
		if err == nil {
			if len(request) > 4096 {
				t.Fatal("accepted oversized request")
			}
			if value, err := answerName(wire, binary.BigEndian.Uint16(request), qname); err != nil || value != "192.0.2.10" {
				t.Fatal("peer emitted invalid response")
			}
		}
	})
}

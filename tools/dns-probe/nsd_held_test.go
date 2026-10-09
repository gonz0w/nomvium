// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func nsdTestResponse(ident uint16, last byte) []byte {
	wire := response(ident, last)
	wire[2], wire[3] = 0x85, 0
	return wire
}

func TestNSDHeldSameConnectionStopsBeforeCompleteSecondRequest(t *testing.T) {
	for _, last := range []byte{10, 20, 0} {
		t.Run(string(rune('A'+last)), func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			peerDone := make(chan error, 1)
			pending := make(chan bool, 1)
			release := make(chan struct{})
			go func() {
				defer server.Close()
				warm, err := nsdRead(server)
				if err != nil {
					peerDone <- err
					return
				}
				if !bytes.Equal(warm, query(3)) {
					peerDone <- errors.New("wrong warm frame")
					return
				}
				if err = nsdWrite(server, nsdTCPFrame(nsdTestResponse(3, 10))); err != nil {
					peerDone <- err
					return
				}
				prefix := make([]byte, 18)
				if _, err = io.ReadFull(server, prefix); err != nil {
					peerDone <- err
					return
				}
				frame := nsdTCPFrame(query(4))
				if !bytes.Equal(prefix, frame[:18]) {
					peerDone <- errors.New("wrong held prefix")
					return
				}
				server.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
				var b [1]byte
				n, e := server.Read(b[:])
				pending <- n == 0 && e != nil
				server.SetReadDeadline(time.Time{})
				<-release
				if last == 0 {
					peerDone <- nil
					return
				}
				tail := make([]byte, len(frame)-18)
				if _, err = io.ReadFull(server, tail); err != nil {
					peerDone <- err
					return
				}
				if !bytes.Equal(tail, frame[18:]) {
					peerDone <- errors.New("wrong released frame")
					return
				}
				// Fragment even the length header; the recorder must read fully.
				for _, b := range nsdTCPFrame(nsdTestResponse(4, last)) {
					if _, err = server.Write([]byte{b}); err != nil {
						break
					}
				}
				peerDone <- err
			}()
			sample := nsdHeldSample{Sequence: 1, WarmRequest: query(3), Request: query(4)}
			err := nsdHeldExchange(client, &sample, func() error {
				if !<-pending {
					return errors.New("complete query escaped pending barrier")
				}
				close(release)
				return nil
			})
			if peerErr := <-peerDone; peerErr != nil {
				t.Fatal(peerErr)
			}
			if sample.WarmAnswer != "192.0.2.10" || sample.PartialSent == "" || sample.Released == "" {
				t.Fatal("missing accepted connection/barrier evidence")
			}
			if last == 0 {
				if err == nil || sample.Answer != "" {
					t.Fatal("closed connection became a success")
				}
			} else if err != nil || sample.Answer != "192.0.2."+string([]byte{'0' + last/10, '0' + last%10}) {
				t.Fatalf("old/new connection response lost: %s %v", sample.Answer, err)
			}
		})
	}
}

func TestNSDAnswerRequiresAuthorityAndNoResolverProvenance(t *testing.T) {
	good := nsdTestResponse(4, 20)
	for _, bit := range []uint16{0x0400, 0x0080, 0x0020} {
		changed := append([]byte(nil), good...)
		binary.BigEndian.PutUint16(changed[2:4], binary.BigEndian.Uint16(changed[2:4])^bit)
		if _, err := nsdAnswer(changed, 4); err == nil {
			t.Fatal("accepted wrong provenance")
		}
	}
}

func FuzzNSDAuthoritativeAnswer(f *testing.F) {
	f.Add(nsdTestResponse(4, 10))
	f.Add(response(4, 10))
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 4096 {
			return
		}
		value, err := nsdAnswer(wire, 4)
		if err == nil && (len(wire) < 12 || wire[2]&4 == 0 || wire[3]&0xa0 != 0 || (value != "192.0.2.10" && value != "192.0.2.20")) {
			t.Fatal("accepted malformed NSD answer")
		}
	})
}

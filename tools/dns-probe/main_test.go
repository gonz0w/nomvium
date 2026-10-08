// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func response(id uint16, last byte) []byte {
	wire := query(id)
	wire[2], wire[3], wire[7] = 0x81, 0x80, 1
	return append(wire, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last)
}

func TestResponseRequiresMatchingCompleteAnswer(t *testing.T) {
	for _, last := range []byte{10, 20} {
		if _, err := answer(response(42, last), 42); err != nil {
			t.Fatal(err)
		}
	}
	base := response(42, 10)
	for length := 0; length < len(base); length++ {
		if _, err := answer(base[:length], 42); err == nil {
			t.Fatalf("accepted truncation at %d", length)
		}
	}
	changes := []func([]byte){
		func(w []byte) { w[0] = 1 },
		func(w []byte) { w[2] = 1 },
		func(w []byte) { w[2] |= 2 },
		func(w []byte) { w[3] |= 2 },
		func(w []byte) { w[len(w)-1] = 99 },
		func(w []byte) { w[5] = 0 },
		func(w []byte) { w[7] = 129 },
		func(w []byte) { w[13] = 'x' },
		func(w []byte) { w[len(query(42))+1] = byte(len(query(42))) }, // pointer cycle
	}
	for i, change := range changes {
		wire := append([]byte(nil), base...)
		change(wire)
		if _, err := answer(wire, 42); err == nil {
			t.Fatalf("accepted mutation %d", i)
		}
	}
	if _, err := answer(append(base, 0), 42); err == nil {
		t.Fatal("accepted trailing data")
	}
}

func TestCompressionWalkIsBounded(t *testing.T) {
	for _, wire := range [][]byte{{0xc0, 0}, {0xc0, 2, 0xc0, 0}, {0xc0, 255}, {0x80, 0}, {64, 0}} {
		if _, _, err := name(wire, 0); err == nil {
			t.Fatal("accepted invalid compressed name")
		}
	}
}

func TestTCPExchangeReadsFragmentedFrameAndRejectsInvalidLengths(t *testing.T) {
	for _, size := range []int{50, 0, 4097} {
		client, conn := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer conn.Close()
			var header [2]byte
			_, err := io.ReadFull(conn, header[:])
			if err != nil {
				done <- err
				return
			}
			request := make([]byte, int(binary.BigEndian.Uint16(header[:])))
			if _, err = io.ReadFull(conn, request); err != nil {
				done <- err
				return
			}
			wire := response(42, 10)
			frame := []byte{byte(size >> 8), byte(size)}
			if size == len(wire) {
				frame = append(frame, wire...)
			}
			for _, b := range frame {
				if _, err = conn.Write([]byte{b}); err != nil {
					break
				}
			}
			done <- err
		}()
		wire, err := exchangeFrame(client, query(42), true)
		if size == 50 {
			if err != nil {
				t.Fatal(err)
			}
			if _, err = answer(wire, 42); err != nil {
				t.Fatal(err)
			}
		} else if err == nil {
			t.Fatalf("accepted invalid TCP length %d", size)
		}
		client.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func FuzzResponse(f *testing.F) {
	f.Add(response(42, 10))
	f.Add([]byte{0xc0, 0})
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 4096 {
			return
		}
		value, err := answer(wire, 42)
		if err == nil && (len(wire) < 12 || binary.BigEndian.Uint16(wire) != 42 || (value != "192.0.2.10" && value != "192.0.2.20")) {
			t.Fatal("accepted invalid response")
		}
	})
}

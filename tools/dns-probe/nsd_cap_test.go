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

func bulkTestWire(id uint16, generation byte) []byte {
	w := bulkQuery(id)
	w[2] = 0x85
	binary.BigEndian.PutUint16(w[6:], bulkCount)
	for i := bulkCount; i >= 1; i-- {
		w = append(w, 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16)
		w = append(w, 0x20, 1, 0x0d, 0xb8, 0, generation, 0, 0, 0, 0, 0, 0, 0, 0, byte(i>>8), byte(i))
	}
	return w
}

func TestBulkRRsetValidatesAllRecordsAndGenerations(t *testing.T) {
	for _, generation := range []byte{1, 2} {
		if got, err := bulkAnswer(bulkTestWire(1001, generation), 1001); err != nil || got != int(generation) {
			t.Fatalf("generation: %d %v", got, err)
		}
	}
	good := bulkTestWire(1001, 1)
	for _, offset := range []int{0, 2, 6, 32, 34, 38, 42, 47, 60, len(good) - 1} {
		bad := append([]byte(nil), good...)
		bad[offset] ^= 1
		if _, err := bulkAnswer(bad, 1001); err == nil {
			t.Fatalf("accepted mutation at %d", offset)
		}
	}
	duplicate := append([]byte(nil), good...)
	copy(duplicate[len(duplicate)-16:], duplicate[len(duplicate)-44:len(duplicate)-28])
	for _, bad := range [][]byte{duplicate, good[:len(good)-1], append(append([]byte(nil), good...), 0), bulkTestWire(1002, 1)} {
		if _, err := bulkAnswer(bad, 1001); err == nil {
			t.Fatal("accepted duplicate/truncated/extra/wrong ID")
		}
	}
}

func TestNSDCapFullQueryAndPausedReaderPreservePartialFailures(t *testing.T) {
	for _, cut := range []int{0, 1, 60, 128, 200, len(bulkTestWire(1001, 1)) + 2} {
		client, server := net.Pipe()
		frame := nsdTCPFrame(bulkTestWire(1001, 1))
		done := make(chan error, 1)
		barrierEntered := make(chan struct{})
		release := make(chan struct{})
		go func() {
			defer server.Close()
			q, err := nsdRead(server)
			if err != nil || !bytes.Equal(q, bulkQuery(1001)) {
				done <- errors.New("missing complete query")
				return
			}
			if cut >= 128 {
				if err = nsdWrite(server, frame[:128]); err != nil {
					done <- err
					return
				}
				<-barrierEntered
				server.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
				n, e := server.Write(frame[128:129])
				if n != 0 || e == nil {
					done <- errors.New("reader escaped barrier")
					return
				}
				server.SetWriteDeadline(time.Time{})
				close(release)
				// Fragment the rest independently of client ReadFull boundaries.
				for offset := 128; offset < cut; {
					end := offset + 701
					if end > cut {
						end = cut
					}
					if err = nsdWrite(server, frame[offset:end]); err != nil {
						done <- err
						return
					}
					offset = end
				}
			} else {
				err = nsdWrite(server, frame[:cut])
			}
			done <- err
		}()
		s := nsdCapSample{ID: 1001, Request: bulkQuery(1001)}
		err := nsdCapExchange(client, &s, func() error { close(barrierEntered); <-release; s.Barrier = stamp(); return nil })
		client.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(s.Frame, frame[:cut]) {
			t.Fatalf("partial raw bytes lost at %d: %d", cut, len(s.Frame))
		}
		if cut == len(frame) {
			if err != nil || s.Generation != 1 {
				t.Fatalf("full answer: %v", err)
			}
		} else if err == nil || s.Generation != 0 {
			t.Fatal("partial answer became success")
		}
		if cut >= 128 && (s.Pending == "" || s.Released == "" || len(s.Prefix) != 128) {
			t.Fatal("missing barrier evidence")
		}
	}
}

func TestNSDCapRejectsShortDeclaredFrameBeforeBarrier(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() { defer server.Close(); nsdRead(server); server.Write([]byte{0, 12}) }()
	s := nsdCapSample{ID: 1001, Request: bulkQuery(1001)}
	if err := nsdCapExchange(client, &s, func() error { t.Error("invalid frame reached barrier"); return io.EOF }); err == nil {
		t.Fatal("short frame accepted")
	}
}

func FuzzBulkAAAAAnswer(f *testing.F) {
	f.Add(bulkTestWire(1001, 1))
	f.Add([]byte{0xc0, 0x0c})
	f.Fuzz(func(t *testing.T, w []byte) {
		if len(w) > 65535 {
			return
		}
		generation, err := bulkAnswer(w, 1001)
		if err == nil && generation != 1 && generation != 2 {
			t.Fatal("invalid accepted generation")
		}
	})
}

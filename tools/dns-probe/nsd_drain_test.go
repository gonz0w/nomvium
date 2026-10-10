// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

func TestDrainFreshReadsCompleteQueryAndRetainsOnlyReceivedBody(t *testing.T) {
	full := nsdTCPFrame(nsdTestResponse(4001, 20))
	for _, cut := range []int{2, 14, 25, len(full)} {
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			q, err := nsdRead(server)
			if err != nil || !bytes.Equal(q, query(4001)) {
				done <- errors.New("fresh request missing")
				return
			}
			done <- nsdWrite(server, full[:cut])
		}()
		s := nsdDrainSample{Sequence: 1, FreshRequest: query(4001)}
		err := drainFresh(client, &s)
		client.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(s.FreshWire, full[2:cut]) {
			t.Fatal("partial fresh body padded or lost")
		}
		if cut == len(full) {
			if err != nil || s.FreshAnswer != "192.0.2.20" {
				t.Fatalf("fresh generation: %s %v", s.FreshAnswer, err)
			}
		} else if err == nil || s.FreshAnswer != "" {
			t.Fatal("partial fresh body became success")
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"net"
	"testing"
	"time"
)

func TestRetryPeerRetainsLateReplyAndControlledLoss(t *testing.T) {
	for _, scenario := range []string{"immediate", "delay-250", "drop-first", "blackhole"} {
		t.Run(scenario, func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			done := make(chan error, 1)
			go func() {
				resolver.SetReadDeadline(time.Now().Add(time.Second))
				request := make([]byte, 4097)
				n, client, err := resolver.ReadFromUDP(request)
				if err != nil {
					done <- err
					return
				}
				up, err := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
				if err != nil {
					done <- err
					return
				}
				defer up.Close()
				up.Write(request[:n])
				if scenario == "drop-first" {
					time.Sleep(20 * time.Millisecond)
					up.Write(request[:n])
				}
				up.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				response := make([]byte, 4097)
				m, err := up.Read(response)
				if err != nil {
					response = append([]byte(nil), request[:n]...)
					response[2], response[3] = 0x81, 0x82
					m = n
				} else {
					response[2], response[3] = 0x81, 0x80
				}
				_, err = resolver.WriteToUDP(response[:m], client)
				done <- err
			}()
			trial := retryTrial{1, "udp4", scenario, "t01.retry.test."}
			s, err := retryExchange(peer, endpoint{"udp4", "udp4", resolver.LocalAddr().String()}, trial)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "immediate":
				if s.Error != "" || len(s.Upstream) != 1 || s.Upstream[0].Sent == "" {
					t.Fatalf("immediate: %+v", s)
				}
			case "drop-first":
				if s.Error != "" || len(s.Upstream) != 2 || s.Upstream[0].Action != "drop" || s.Upstream[1].Sent == "" {
					t.Fatalf("controlled loss: %+v", s)
				}
			case "blackhole":
				if s.Error == "" || len(s.Upstream) != 1 || s.Upstream[0].Sent != "" {
					t.Fatalf("silent peer: %+v", s)
				}
			case "delay-250":
				if s.Error == "" || len(s.Upstream) != 1 {
					t.Fatalf("late answer lost: %+v", s)
				}
				sent, err := time.Parse(time.RFC3339Nano, s.Upstream[0].Sent)
				if err != nil {
					t.Fatal(err)
				}
				completed, _ := time.Parse(time.RFC3339Nano, s.Completed)
				if !sent.After(completed) {
					t.Fatal("late peer write must follow resolver failure")
				}
			}
		})
	}
}

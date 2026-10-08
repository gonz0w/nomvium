// SPDX-License-Identifier: BSD-3-Clause
// Controlled unsigned loopback peer; deliberately held answers are not DNSSEC evidence.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

type heldRequest struct {
	Wire     []byte `json:"wire"`
	Received string `json:"received"`
	address  *net.UDPAddr
}

type flightSample struct {
	Mode       string        `json:"mode"`
	Stream     string        `json:"stream"`
	Sequence   int           `json:"sequence"`
	Name       string        `json:"name"`
	Started    string        `json:"started"`
	Completed  string        `json:"completed"`
	Released   string        `json:"released"`
	DurationUS int64         `json:"duration_us"`
	Request    []byte        `json:"request"`
	Upstream   []heldRequest `json:"upstream"`
	Wire       []byte        `json:"wire"`
	Answer     string        `json:"answer"`
	Error      string        `json:"error"`
}

func stamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func marker(dir, key, value string) error {
	return os.WriteFile(filepath.Join(dir, key), []byte(value+"\n"), 0600)
}

func waitMarker(dir, key, value string, deadline time.Time) error {
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return errors.New("fixture stopped")
		}
		contents, err := os.ReadFile(filepath.Join(dir, key))
		if err == nil && string(contents) == value+"\n" {
			return nil
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("fixture barrier deadline: %s", key)
}

// Preserve the exact outbound question and ID; never answer unrelated names/types.
func peerResponse(request []byte, expected string) ([]byte, error) {
	if len(request) < 12 || len(request) > 4096 || request[2]&0xf8 != 0 ||
		binary.BigEndian.Uint16(request[4:]) != 1 {
		return nil, errors.New("invalid peer request")
	}
	qname, end, err := name(request, 12)
	if err != nil || qname != expected || end+4 > len(request) ||
		!bytes.Equal(request[end:end+4], []byte{0, 1, 0, 1}) ||
		!bytes.EqualFold(request[12:end+4], queryName(0, expected)[12:]) {
		return nil, errors.New("unexpected peer question")
	}
	wire := append([]byte(nil), request[:end+4]...)
	wire[2], wire[3] = 0x84|(request[2]&1), 0 // QR, AA, original RD
	for i := 6; i < 12; i++ {
		wire[i] = 0
	}
	wire[7] = 1
	// Zero TTL and a unique name per trial prevent an unnoticed cache hit.
	return append(wire, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 10), nil
}

func flightClient(dir, token string, s flightSample, result chan<- flightSample) {
	started := time.Now()
	s.Started = started.UTC().Format(time.RFC3339Nano)
	address := "127.0.0.1:15353"
	if s.Stream == "tcp6" {
		address = "[::1]:15353"
	}
	conn, err := net.DialTimeout(s.Stream, address, 2*time.Second)
	if err == nil {
		defer conn.Close()
		err = conn.SetDeadline(started.Add(4 * time.Second))
		if err == nil {
			frame := append([]byte{byte(len(s.Request) >> 8), byte(len(s.Request))}, s.Request...)
			_, err = io.Copy(conn, bytes.NewReader(frame))
			if err == nil {
				var length [2]byte
				if _, err = io.ReadFull(conn, length[:]); err != nil {
					err = fmt.Errorf("read-length: %w", err)
				} else if n := int(binary.BigEndian.Uint16(length[:])); n < 12 || n > 4096 {
					err = errors.New("invalid TCP frame size")
				} else {
					s.Wire = make([]byte, n)
					if _, err = io.ReadFull(conn, s.Wire); err != nil {
						err = fmt.Errorf("read-body: %w", err)
					}
				}
			}
		}
	}
	if err == nil {
		s.Answer, err = answerName(s.Wire, binary.BigEndian.Uint16(s.Request), s.Name)
	}
	if err != nil {
		s.Error = err.Error()
	}
	s.Completed = stamp()
	s.DurationUS = time.Since(started).Microseconds()
	if err := marker(dir, "flight-completed", token); err != nil {
		s.Error += "; completion marker: " + err.Error()
	}
	result <- s
}

func holdFlight(dir, token string, peer *net.UDPConn, s flightSample, runDeadline time.Time) (flightSample, error) {
	result := make(chan flightSample, 1)
	go flightClient(dir, token, s, result)
	deadline := time.Now().Add(8 * time.Second)
	if runDeadline.Before(deadline) {
		deadline = runDeadline
	}
	var requests []heldRequest
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return s, errors.New("fixture stopped")
		}
		release, err := os.ReadFile(filepath.Join(dir, "flight-release"))
		if err == nil && string(release) == token+"\n" {
			if len(requests) == 0 {
				return s, errors.New("release without upstream receipt")
			}
			released := stamp()
			for _, r := range requests {
				wire, err := peerResponse(r.Wire, s.Name)
				if err != nil {
					return s, err
				}
				if _, err = peer.WriteToUDP(wire, r.address); err != nil {
					return s, err
				}
			}
			select {
			case received := <-result:
				received.Upstream, received.Released = requests, released
				return received, nil
			case <-time.After(time.Until(deadline)):
				return s, errors.New("client completion deadline")
			}
		}
		if err != nil && !os.IsNotExist(err) {
			return s, err
		}
		if err := peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
			return s, err
		}
		wire := make([]byte, 4097)
		n, address, err := peer.ReadFromUDP(wire)
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			return s, err
		}
		wire = wire[:n]
		if _, err = peerResponse(wire, s.Name); err != nil {
			// Late requests for an earlier unique trial are not its pending barrier.
			continue
		}
		if len(requests) >= 64 {
			return s, errors.New("upstream request bound")
		}
		requests = append(requests, heldRequest{Wire: wire, Received: stamp(), address: address})
		if len(requests) == 1 {
			if err := marker(dir, "flight-pending", token); err != nil {
				return s, err
			}
		}
	}
	return s, errors.New("held peer deadline")
}

func recordFlights(dir string) error {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 15554})
	if err != nil {
		return err
	}
	defer peer.Close()
	file, err := os.OpenFile(filepath.Join(dir, "flights.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := marker(dir, "flight-peer-ready", "ready"); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Minute)
	encoder := json.NewEncoder(file)
	sequence := 0
	for _, mode := range []string{"baseline", "reload", "keep-cache", "record-only"} {
		for round := 1; round <= 8; round++ {
			for _, stream := range []string{"tcp4", "tcp6"} {
				sequence++
				token := fmt.Sprintf("%s-%s-%d", mode, stream, round)
				if err := waitMarker(dir, "flight-arm", token, deadline); err != nil {
					return err
				}
				qname := fmt.Sprintf("q%d.%s.flight.test.", sequence, stream)
				index := 1
				if stream == "tcp6" {
					index = 3
				}
				s, err := holdFlight(dir, token, peer, flightSample{Mode: mode, Stream: stream,
					Sequence: sequence, Name: qname, Request: queryName(uint16(sequence*4+index), qname)}, deadline)
				if err != nil {
					return err
				}
				if err := encoder.Encode(s); err != nil {
					return err
				}
				if err := marker(dir, "flight-done", token); err != nil {
					return err
				}
			}
		}
	}
	return file.Sync()
}

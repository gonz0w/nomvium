// SPDX-License-Identifier: BSD-3-Clause
package main

import (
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

var nsdHeldModes = []string{"baseline", "reload", "prepare-kill", "published-kill", "acklost-kill", "rejected"}

type nsdHeldSample struct {
	Mode          string `json:"mode"`
	Stream        string `json:"stream"`
	Sequence      int    `json:"sequence"`
	Started       string `json:"started"`
	WarmCompleted string `json:"warm_completed"`
	PartialSent   string `json:"partial_sent"`
	Released      string `json:"released"`
	Completed     string `json:"completed"`
	Local         string `json:"local"`
	Remote        string `json:"remote"`
	Prefix        []byte `json:"prefix"`
	WarmRequest   []byte `json:"warm_request"`
	WarmWire      []byte `json:"warm_wire"`
	WarmAnswer    string `json:"warm_answer"`
	Request       []byte `json:"request"`
	Wire          []byte `json:"wire"`
	Answer        string `json:"answer"`
	Error         string `json:"error"`
	FreshRequest  []byte `json:"fresh_request"`
	FreshWire     []byte `json:"fresh_wire"`
	FreshAnswer   string `json:"fresh_answer"`
	FreshError    string `json:"fresh_error"`
}

func nsdTCPFrame(request []byte) []byte {
	frame := make([]byte, 2+len(request))
	binary.BigEndian.PutUint16(frame, uint16(len(request)))
	copy(frame[2:], request)
	return frame
}

func nsdWrite(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func nsdRead(conn net.Conn) ([]byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("read-length: %w", err)
	}
	size := int(binary.BigEndian.Uint16(header))
	if size < 12 || size > 4096 {
		return nil, errors.New("invalid NSD TCP response size")
	}
	wire := make([]byte, size)
	if _, err := io.ReadFull(conn, wire); err != nil {
		return wire, fmt.Errorf("read-body: %w", err)
	}
	return wire, nil
}

func nsdAnswer(wire []byte, ident uint16) (string, error) {
	value, err := answerName(wire, ident, "router.home.arpa.")
	if err == nil && (wire[2]&4 == 0 || wire[3]&0xa0 != 0) {
		return "", errors.New("wrong NSD provenance")
	}
	return value, err
}

// A successful warm exchange proves this same connection was accepted. Only a
// prefix of the next frame is written before the barrier, not an admitted query.
func nsdHeldExchange(conn net.Conn, s *nsdHeldSample, barrier func() error) error {
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	if err := nsdWrite(conn, nsdTCPFrame(s.WarmRequest)); err != nil {
		return err
	}
	var err error
	s.WarmWire, err = nsdRead(conn)
	if err != nil {
		return err
	}
	s.WarmAnswer, err = nsdAnswer(s.WarmWire, uint16(s.Sequence*3))
	if err != nil {
		return err
	}
	s.WarmCompleted = stamp()
	frame := nsdTCPFrame(s.Request)
	s.Prefix = append([]byte(nil), frame[:18]...)
	if err = nsdWrite(conn, s.Prefix); err != nil {
		return err
	}
	s.PartialSent = stamp()
	if err = barrier(); err != nil {
		return err
	}
	s.Released = stamp()
	// Discover a closure only after release. A read error does not date the FIN.
	if err = nsdWrite(conn, frame[len(s.Prefix):]); err != nil {
		return err
	}
	s.Wire, err = nsdRead(conn)
	if err != nil {
		return err
	}
	s.Answer, err = nsdAnswer(s.Wire, uint16(s.Sequence*3+1))
	return err
}

func recordNSDHeld(dir string) error {
	file, err := os.OpenFile(filepath.Join(dir, "nsd-held.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	deadline := time.Now().Add(8 * time.Minute)
	sequence := 0
	for _, mode := range nsdHeldModes {
		for round := 1; round <= 8; round++ {
			for _, stream := range []string{"tcp4", "tcp6"} {
				sequence++
				token := fmt.Sprintf("%s-%s-%d", mode, stream, round)
				if time.Now().After(deadline) {
					return errors.New("NSD held fixture deadline")
				}
				if err = waitMarker(dir, "nsd-held-arm", token, time.Now().Add(15*time.Second)); err != nil {
					return err
				}
				address := "127.0.0.1:15454"
				if stream == "tcp6" {
					address = "[::1]:15454"
				}
				s := nsdHeldSample{Mode: mode, Stream: stream, Sequence: sequence, Started: stamp(),
					WarmRequest: query(uint16(sequence * 3)), Request: query(uint16(sequence*3 + 1)), FreshRequest: query(uint16(sequence*3 + 2))}
				conn, e := net.DialTimeout(stream, address, 2*time.Second)
				if e != nil {
					return e
				}
				s.Local, s.Remote = conn.LocalAddr().String(), conn.RemoteAddr().String()
				e = nsdHeldExchange(conn, &s, func() error {
					if e := marker(dir, "nsd-held-pending", token); e != nil {
						return e
					}
					return waitMarker(dir, "nsd-held-release", token, time.Now().Add(10*time.Second))
				})
				conn.Close()
				s.Completed = stamp()
				if s.PartialSent == "" || s.Released == "" {
					return fmt.Errorf("NSD held barrier failure: %w", e)
				}
				if e != nil {
					s.Error = e.Error()
					s.Answer = ""
				}
				s.FreshWire, e = exchange(stream, address, s.FreshRequest)
				if e == nil {
					s.FreshAnswer, e = nsdAnswer(s.FreshWire, uint16(sequence*3+2))
				}
				if e != nil {
					s.FreshError = e.Error()
					s.FreshAnswer = ""
				}
				if err = encoder.Encode(s); err != nil {
					return err
				}
				if err = marker(dir, "nsd-held-done", token); err != nil {
					return err
				}
			}
		}
	}
	return file.Sync()
}

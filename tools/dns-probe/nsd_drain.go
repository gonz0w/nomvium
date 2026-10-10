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
	"syscall"
	"time"
)

type nsdDrainSample struct {
	nsdCapSample
	Mode         string `json:"mode"`
	Profile      string `json:"profile"`
	Round        int    `json:"round"`
	Sequence     int    `json:"sequence"`
	FreshStarted string `json:"fresh_started"`
	FreshEnded   string `json:"fresh_ended"`
	FreshRequest []byte `json:"fresh_request"`
	FreshWire    []byte `json:"fresh_wire"`
	FreshAnswer  string `json:"fresh_answer"`
	FreshError   string `json:"fresh_error"`
}

func drainDial(stream, address string) (net.Conn, int, error) {
	d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024) }); e != nil {
			return e
		}
		return err
	}}
	c, err := d.Dial(stream, address)
	if err != nil {
		return nil, 0, err
	}
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	var buffer int
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		buffer, optionErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	})
	if err != nil || optionErr != nil {
		c.Close()
		return nil, 0, errors.Join(err, optionErr)
	}
	return c, buffer, nil
}

func drainFresh(c net.Conn, s *nsdDrainSample) error {
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	if err := nsdWrite(c, nsdTCPFrame(s.FreshRequest)); err != nil {
		return err
	}
	header := make([]byte, 2)
	if _, err := io.ReadFull(c, header); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(header))
	if size < 12 || size > 4096 {
		return errors.New("invalid fresh frame size")
	}
	wire := make([]byte, size)
	n, err := io.ReadFull(c, wire)
	s.FreshWire = wire[:n]
	if err != nil {
		return err
	}
	s.FreshAnswer, err = nsdAnswer(s.FreshWire, uint16(4000+s.Sequence))
	return err
}

func recordNSDDrain(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "nsd-drain.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	deadline := time.Now().Add(8 * time.Minute)
	sequence := 0
	for _, mode := range []string{"status", "publish", "reject"} {
		for _, profile := range []string{"prompt", "delayed"} {
			for round := 1; round <= 4; round++ {
				for _, stream := range []string{"tcp4", "tcp6"} {
					sequence++
					if time.Now().After(deadline) {
						return errors.New("NSD drain sequence deadline")
					}
					token := fmt.Sprintf("%s-%s-%s-%d", mode, profile, stream, round)
					if err = waitMarker(dir, "nsd-drain-arm", token, time.Now().Add(15*time.Second)); err != nil {
						return err
					}
					address := "127.0.0.1:15454"
					if stream == "tcp6" {
						address = "[::1]:15454"
					}
					s := nsdDrainSample{Mode: mode, Profile: profile, Round: round, Sequence: sequence,
						nsdCapSample: nsdCapSample{Stream: stream, ID: uint16(3000 + sequence), Started: stamp(), Request: bulkQuery(uint16(3000 + sequence))},
						FreshRequest: query(uint16(4000 + sequence))}
					c, buffer, e := drainDial(stream, address)
					if e != nil {
						s.Error, s.Completed = e.Error(), stamp()
						if err = enc.Encode(s); err != nil {
							return errors.Join(e, err)
						}
						return e
					}
					s.ReceiveBuffer = buffer
					s.Local, s.Remote = c.LocalAddr().String(), c.RemoteAddr().String()
					e = nsdCapExchange(c, &s.nsdCapSample, func() error {
						if e := marker(dir, "nsd-drain-pending", token); e != nil {
							return e
						}
						if e := waitMarker(dir, "nsd-drain-ready", token, time.Now().Add(10*time.Second)); e != nil {
							return e
						}
						s.Barrier = stamp()
						if e := marker(dir, "nsd-drain-barrier", token); e != nil {
							return e
						}
						return waitMarker(dir, "nsd-drain-release", token, time.Now().Add(12*time.Second))
					})
					c.Close()
					s.Completed = stamp()
					if e != nil {
						s.Error, s.Generation = e.Error(), 0
					}
					if s.Barrier == "" || s.Released == "" {
						if err = enc.Encode(s); err != nil {
							return errors.Join(e, err)
						}
						return fmt.Errorf("drain barrier incomplete: %w", e)
					}
					// The native peer stops tracing before the independent fresh TCP query.
					if err = marker(dir, "nsd-drain-response-done", token); err != nil {
						if save := enc.Encode(s); save != nil {
							return errors.Join(err, save)
						}
						return err
					}
					if err = waitMarker(dir, "nsd-drain-fresh-arm", token, time.Now().Add(15*time.Second)); err != nil {
						if save := enc.Encode(s); save != nil {
							return errors.Join(err, save)
						}
						return err
					}
					s.FreshStarted = stamp()
					fresh, e := net.DialTimeout(stream, address, 2*time.Second)
					if e == nil {
						e = drainFresh(fresh, &s)
						fresh.Close()
					}
					if e != nil {
						s.FreshError = e.Error()
					}
					s.FreshEnded = stamp()
					if err = enc.Encode(s); err != nil {
						return err
					}
					if err = marker(dir, "nsd-drain-done", token); err != nil {
						return err
					}
				}
			}
		}
	}
	return f.Sync()
}

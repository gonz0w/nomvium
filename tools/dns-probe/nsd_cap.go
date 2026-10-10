// SPDX-License-Identifier: BSD-3-Clause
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
	"syscall"
	"time"
)

const bulkName = "bulk.home.arpa."
const bulkCount = 2000

type nsdCapSample struct {
	Stream        string `json:"stream"`
	ID            uint16 `json:"id"`
	Started       string `json:"started"`
	Sent          string `json:"sent"`
	Pending       string `json:"pending"`
	Barrier       string `json:"barrier"`
	Released      string `json:"released"`
	Completed     string `json:"completed"`
	Local         string `json:"local"`
	Remote        string `json:"remote"`
	ReceiveBuffer int    `json:"receive_buffer"`
	Request       []byte `json:"request"`
	Prefix        []byte `json:"prefix"`
	Frame         []byte `json:"frame"`
	Generation    int    `json:"generation"`
	Error         string `json:"error"`
}

func bulkQuery(id uint16) []byte {
	q := queryName(id, bulkName)
	binary.BigEndian.PutUint16(q[len(q)-4:], 28)
	return q
}

// Fixed synthetic RRset only. Never accepts truncation, duplicates or extras.
func bulkAnswer(w []byte, id uint16) (int, error) {
	bad := errors.New("invalid bulk AAAA response")
	if len(w) < 12 || len(w) > 65535 || binary.BigEndian.Uint16(w) != id ||
		binary.BigEndian.Uint16(w[2:]) != 0x8500 || binary.BigEndian.Uint16(w[4:]) != 1 ||
		binary.BigEndian.Uint16(w[6:]) != bulkCount || binary.BigEndian.Uint32(w[8:]) != 0 {
		return 0, bad
	}
	q := bulkQuery(id)[12:]
	if len(w) < 12+len(q) || !bytes.Equal(w[12:12+len(q)], q) {
		return 0, bad
	}
	off, generation := 12+len(q), 0
	seen := make(map[uint16]bool, bulkCount)
	for i := 0; i < bulkCount; i++ {
		end := off
		owner := q[:len(q)-4]
		if end+2 <= len(w) && bytes.Equal(w[end:end+2], []byte{0xc0, 0x0c}) {
			end += 2
		} else if end+len(owner) <= len(w) && bytes.Equal(w[end:end+len(owner)], owner) {
			end += len(owner)
		} else {
			return 0, bad
		}
		if end+26 > len(w) ||
			!bytes.Equal(w[end:end+10], []byte{0, 28, 0, 1, 0, 0, 0, 0, 0, 16}) {
			return 0, bad
		}
		ip := w[end+10 : end+26]
		if !bytes.Equal(ip[:5], []byte{0x20, 1, 0x0d, 0xb8, 0}) || (ip[5] != 1 && ip[5] != 2) ||
			!bytes.Equal(ip[6:14], make([]byte, 8)) {
			return 0, bad
		}
		n := binary.BigEndian.Uint16(ip[14:])
		if n < 1 || n > bulkCount || seen[n] || (generation != 0 && generation != int(ip[5])) {
			return 0, bad
		}
		seen[n] = true
		generation = int(ip[5])
		off = end + 26
	}
	if off != len(w) {
		return 0, bad
	}
	return generation, nil
}

// Preserve only bytes actually read, including partial length/body on failure.
func nsdCapExchange(conn net.Conn, s *nsdCapSample, barrier func() error) error {
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	if err := nsdWrite(conn, nsdTCPFrame(s.Request)); err != nil {
		return err
	}
	s.Sent = stamp()
	header := make([]byte, 2)
	n, err := io.ReadFull(conn, header)
	s.Frame = append(s.Frame, header[:n]...)
	if err != nil {
		return fmt.Errorf("read-length: %w", err)
	}
	size := int(binary.BigEndian.Uint16(header))
	if size < 126 {
		return errors.New("invalid bulk frame size")
	}
	prefix := make([]byte, 126)
	n, err = io.ReadFull(conn, prefix)
	s.Frame = append(s.Frame, prefix[:n]...)
	if err != nil {
		return fmt.Errorf("read-prefix: %w", err)
	}
	s.Prefix = append([]byte(nil), s.Frame...)
	s.Pending = stamp()
	if err = barrier(); err != nil {
		return err
	}
	s.Released = stamp()
	rest := make([]byte, size-126)
	n, err = io.ReadFull(conn, rest)
	s.Frame = append(s.Frame, rest[:n]...)
	if err != nil {
		return fmt.Errorf("read-body: %w", err)
	}
	s.Generation, err = bulkAnswer(s.Frame[2:], s.ID)
	return err
}

func recordNSDCap(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "nsd-cap.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for index, stream := range []string{"tcp4", "tcp6"} {
		if err = waitMarker(dir, "nsd-cap-arm", stream, time.Now().Add(15*time.Second)); err != nil {
			return err
		}
		address := "127.0.0.1:15454"
		if stream == "tcp6" {
			address = "[::1]:15454"
		}
		s := nsdCapSample{Stream: stream, ID: uint16(1001 + index), Started: stamp(), Request: bulkQuery(uint16(1001 + index))}
		d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
			var optionErr error
			if e := raw.Control(func(fd uintptr) {
				optionErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024)
			}); e != nil {
				return e
			}
			return optionErr
		}}
		conn, e := d.Dial(stream, address)
		if e != nil {
			return e
		}
		s.Local, s.Remote = conn.LocalAddr().String(), conn.RemoteAddr().String()
		raw, e := conn.(*net.TCPConn).SyscallConn()
		if e != nil {
			conn.Close()
			return e
		}
		var optionErr error
		e = raw.Control(func(fd uintptr) {
			s.ReceiveBuffer, optionErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		})
		if e != nil || optionErr != nil {
			conn.Close()
			return errors.Join(e, optionErr)
		}
		e = nsdCapExchange(conn, &s, func() error {
			if e := marker(dir, "nsd-cap-pending", stream); e != nil {
				return e
			}
			if e := waitMarker(dir, "nsd-cap-ready", stream, time.Now().Add(10*time.Second)); e != nil {
				return e
			}
			s.Barrier = stamp()
			if e := marker(dir, "nsd-cap-barrier", stream); e != nil {
				return e
			}
			return waitMarker(dir, "nsd-cap-release", stream, time.Now().Add(10*time.Second))
		})
		conn.Close()
		s.Completed = stamp()
		if e != nil {
			s.Error = e.Error()
			s.Generation = 0
		}
		if err = enc.Encode(s); err != nil {
			return err
		}
		if s.Barrier == "" || s.Released == "" {
			return fmt.Errorf("NSD capability barrier failed: %w", e)
		}
		if err = marker(dir, "nsd-cap-done", stream); err != nil {
			return err
		}
	}
	return f.Sync()
}

// SPDX-License-Identifier: BSD-3-Clause

// Command crosshost is the disposable lab's stable UDP endpoint. Each
// Unix stream carries a single isolated QEMU Ethernet segment. There is
// no TAP, host forwarding, external DNS server or guest-to-guest path.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gonz0w/nomvium/internal/labdns"
)

var big = binary.BigEndian

// Fixed laboratory Ethernet peers with static neighbors on both sides.
const (
	guestMAC  = "\x52\x54\x00\x39\x60\x53"
	clientMAC = "\x52\x54\x00\x39\x60\x01"
	guestIP   = "\xc0\x00\x02\x35"
	clientIP  = "\xc0\x00\x02\x01"
)

func checksum(header []byte) uint16 {
	var sum uint32
	for len(header) >= 2 {
		sum += uint32(big.Uint16(header))
		header = header[2:]
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func packet(q []byte) []byte {
	// QEMU stream length, Ethernet, IPv4, UDP (IPv4 checksum omission allowed for UDP).
	wire := make([]byte, 4+42+len(q))
	big.PutUint32(wire, uint32(len(wire)-4))
	copy(wire[4:], guestMAC+clientMAC+"\x08\x00")
	ip := wire[18:]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	big.PutUint16(ip[2:], uint16(len(ip)))
	copy(ip[12:], clientIP+guestIP)
	big.PutUint16(ip[10:], checksum(ip[:20]))
	big.PutUint16(ip[20:], 53001)
	big.PutUint16(ip[22:], 15355)
	big.PutUint16(ip[24:], uint16(len(q)+8))
	copy(ip[28:], q)
	return wire
}

func payload(frame []byte) []byte {
	if len(frame) < 42 || string(frame[:14]) != clientMAC+guestMAC+"\x08\x00" {
		return nil
	}
	ip := frame[14:]
	n := int(big.Uint16(ip[2:]))
	if ip[0] != 0x45 || n < 30 || n > len(ip) || big.Uint16(ip[6:])&0xbfff != 0 || ip[9] != 17 ||
		checksum(ip[:20]) != 0 || string(ip[12:20]) != guestIP+clientIP ||
		big.Uint16(ip[20:]) != 15355 || big.Uint16(ip[22:]) != 53001 || int(big.Uint16(ip[24:])) != n-20 {
		return nil
	}
	return ip[28:n]
}

type link struct {
	mu      sync.Mutex
	current atomic.Pointer[net.UnixConn]
}

// One controller-owned QEMU per path, with a new connection at each cold boot.
func (l *link) accept(s *net.UnixListener) {
	for {
		c, err := s.AcceptUnix()
		if err != nil {
			return
		}
		if old := l.current.Swap(c); old != nil {
			_ = old.Close()
		}
	}
}

func (l *link) ask(q []byte) []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.current.Load()
	if c == nil || c.SetDeadline(time.Now().Add(600*time.Millisecond)) != nil {
		return nil
	}
	wire := packet(q)
	if n, err := c.Write(wire); err != nil || n != len(wire) {
		return nil
	}
	var data [2048]byte
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(c, data[:4]); err != nil {
			return nil
		}
		n := big.Uint32(data[:4])
		if n < 14 || n > uint32(len(data)) {
			return nil
		}
		if _, err := io.ReadFull(c, data[:n]); err != nil {
			return nil
		}
		if r := payload(data[:n]); len(r) >= 2 && bytes.Equal(r[:2], q[:2]) {
			return r
		}
	}
	return nil
}

type pair struct{ standby bool }

func (p *pair) answer(q []byte, ask func(int, []byte) []byte) ([]byte, byte) {
	order := "PS"
	if p.standby {
		order = "SP"
	}
	r, path := labdns.Forward(q, order, ask)
	if path != 0 {
		p.standby = path == 'S'
	}
	return r, path
}

func run() error {
	dir, err := os.Lstat(".")
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return fmt.Errorf("require private working directory")
	}
	var links [2]link
	for i, name := range []string{"a", "b"} {
		s, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
		if err != nil {
			return err
		}
		defer s.Close()
		go links[i].accept(s)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Println(c.LocalAddr())
	// Out-of-band direct checks do not change the client's preferred path.
	go func() {
		defer c.Close()
		for count := 0; count < 100; count++ {
			var name [1]byte
			if _, err := io.ReadFull(os.Stdin, name[:]); err != nil {
				return
			}
			index := bytes.IndexByte([]byte("PS"), name[0])
			if index < 0 {
				return
			}
			for i, part := range []string{"\x03ads", "\x06except", "\x07private"} {
				q := []byte("\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + part + "\x03lab\x07example\x00\x00\x01\x00\x01")
				big.PutUint16(q, uint16(60001+3*count+i))
				fmt.Fprintf(os.Stderr, "%c %x\n", name[0], links[index].ask(q))
			}
		}
	}()
	var service pair
	var q [513]byte
	for {
		n, peer, err := c.ReadFromUDP(q[:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !peer.IP.Equal(net.IPv4(127, 0, 0, 1)) || !labdns.Question(q[:n]) {
			continue
		}
		r, err := service.handle(q[:n], os.Stdout, func(port int, b []byte) []byte { return links[port-15353].ask(b) })
		if err != nil {
			return err
		}
		if r == nil {
			continue
		}
		if _, err = c.WriteToUDP(r, peer); err != nil {
			return err
		}
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (service *pair) handle(q []byte, log io.Writer, ask func(int, []byte) []byte) ([]byte, error) {
	begin := time.Now()
	var attempts [2]time.Duration
	r, path := service.answer(q, func(port int, b []byte) []byte {
		i := port - 15353
		start := time.Now()
		answer := ask(port, b)
		attempts[i] = time.Since(start)
		return answer
	})
	if r == nil {
		// Keep serving. Never manufacture a policy answer or count
		// this miss as a response. Replay must reject the record.
		if _, err := fmt.Fprintf(log, "%d MISS %d %d %d\n", big.Uint16(q[:2]), attempts[0], attempts[1], time.Since(begin)); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if _, err := fmt.Fprintf(log, "%d %c\n", big.Uint16(q[:2]), path); err != nil {
		return nil, err
	}
	return r, nil
}

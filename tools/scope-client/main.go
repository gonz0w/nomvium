// SPDX-License-Identifier: BSD-3-Clause

// One development-only exchange inside the disconnected OpenBSD scope lab.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const transportMatrixDigest = "b58ab3ab08108ca839902893702657f08fe1437d509adb47de3e0ca54c55b61f"
const privateMatrix = "4c51af9986453d063f83c499ed106a12dd0f58cbea3069cf75c5b37a83931a4a"
const matrix = "992086dc374e33bda4bcdf0ba3f8d8bab88c5fab17d1e97b68640c76f1829352"
const privacyMatrix = "fd9e38c0a08f8273340dc5b8dfa672889e1775fd92a3631541463d2b1a80e110"

func question(data []byte, lane, role string, row int) ([]byte, string, string, error) {
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	if role == "plain" {
		// Direct observer controls bracket the pilot while Unbound is stopped.
		first, ok := map[string]int{"udp4": 9, "tcp4": 10, "udp6": 11, "tcp6": 12}[lane]
		if pin != transportMatrixDigest || !ok || (row != first && row != first+4) {
			return nil, "", "", errors.New("unexpected plaintext control")
		}
		src, dst := "10.58.3.1", "10.58.3.2:53"
		if lane[3] == '6' {
			src, dst = "fd58:3::1", "[fd58:3::2]:53"
		}
		q := []byte{0x58, byte(row), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
		q = fmt.Appendf(q, "\x06load%02d\x06secure\x04test\x00\x00\x01\x00\x01", row)
		if lane[:3] == "tcp" {
			q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
		}
		return q, src, dst, nil
	}
	switch pin {
	case transportMatrixDigest, matrix, privacyMatrix, privateMatrix:
	default:
		return nil, "", "", fmt.Errorf("wrong scope matrix")
	}
	rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if err != nil || row < 1 || row >= len(rows) || rows[row][1] != role {
		return nil, "", "", fmt.Errorf("unexpected scope case")
	}
	link := "1"
	if role == "vpn" {
		link = "4"
	} else if role == "wan" {
		link = "5"
	} else if role == "guest" || role == "denied" {
		link = "2"
	}
	var src, dst string
	switch lane {
	case "udp4", "tcp4":
		src, dst = "10.58."+link+".2", "10.58.1.1"
	case "udp6", "tcp6":
		src, dst = "fd58:"+link+"::2", "fd58:1::1"
	default:
		return nil, "", "", fmt.Errorf("unexpected transport")
	}
	q := []byte{0x58, byte(row), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}
	for _, label := range strings.Split(rows[row][2], ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	kind := map[string]byte{"A": 1, "AAAA": 28, "PTR": 12}[rows[row][3]]
	q = append(q, 0, kind, 0, 1, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
	if rows[row][0] == "rotated" {
		// Synthetic ECS option, 192.0.2.0/24. The resolver must not forward it.
		q[len(q)-1] = 11
		q = append(q, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2)
	}
	if lane[:3] == "tcp" {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	return q, src, net.JoinHostPort(dst, "15353"), nil
}

func exchange(lane, role string, row int) error {
	data, err := os.ReadFile("/mnt2/cases.csv")
	if err != nil {
		return err
	}
	q, src, dst, err := question(data, lane, role, row)
	if err != nil {
		return err
	}
	until := time.Now().Add(5 * time.Second)
	if role == "lan" {
		until = time.Now().Add(15 * time.Second)
	}
	local := net.ParseIP(src)
	d := net.Dialer{Deadline: until, LocalAddr: &net.UDPAddr{IP: local}}
	tcp := lane[:3] == "tcp"
	if tcp {
		d.LocalAddr = &net.TCPAddr{IP: local}
	}
	if role != "allowed" && role != "denied" && role != "plain" {
		host, _, err := net.SplitHostPort(dst)
		if err != nil {
			return err
		}
		probe := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: local}}
		c, err := probe.Dial("tcp"+lane[3:], net.JoinHostPort(host, "8953"))
		if err == nil {
			c.Close()
			return errors.New("network control reachable")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return fmt.Errorf("inconclusive control: %w", err)
		}
		fmt.Println("CONTROL REFUSED", src)
	}
	conn, err := d.Dial(lane, dst)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(until); err != nil {
		return err
	}
	fmt.Printf("ENDPOINT %s %s %s %d\n", conn.LocalAddr(), conn.RemoteAddr(), lane, row)
	fmt.Println("QUESTION", base64.StdEncoding.EncodeToString(q))
	if n, err := conn.Write(q); err != nil || n != len(q) {
		return fmt.Errorf("incomplete query: %d %v", n, err)
	}
	buf := make([]byte, 65537)
	if tcp {
		if _, err = io.ReadFull(conn, buf[:2]); err != nil {
			return err
		}
		buf = buf[:2+int(binary.BigEndian.Uint16(buf))]
		_, err = io.ReadFull(conn, buf[2:])
	} else {
		var n int
		n, err = conn.Read(buf)
		buf = buf[:n]
	}
	if err != nil {
		return err
	}
	fmt.Println("REPLY", base64.StdEncoding.EncodeToString(buf))
	return nil
}

func main() {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" {
		os.Exit(2)
	}
	if len(os.Args) == 3 && os.Args[1] == "peer" {
		if err := peer(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "barrier" {
		fmt.Println("BARRIER", time.Now().UnixMicro())
		return
	}
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	row, err := strconv.Atoi(os.Args[3])
	if err != nil {
		os.Exit(2)
	}
	if err = exchange(os.Args[1], os.Args[2], row); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

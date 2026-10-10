// SPDX-License-Identifier: BSD-3-Clause
// Development-only bounded continuous query recorder for the isolated guest.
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
	"runtime"
	"strings"
	"sync"
	"time"
)

const question = "router.home.arpa."

type sample struct {
	Stream     string `json:"stream"`
	Sequence   int    `json:"sequence"`
	Phase      string `json:"phase"`
	Started    string `json:"started"`
	DurationUS int64  `json:"duration_us"`
	Wire       []byte `json:"wire"`
	Answer     string `json:"answer"`
	Error      string `json:"error"`
}

func query(id uint16) []byte {
	return queryName(id, question)
}

func queryName(id uint16, qname string) []byte {
	wire := make([]byte, 12)
	binary.BigEndian.PutUint16(wire, id)
	wire[2] = 1 // RD
	wire[5] = 1
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	return append(wire, 0, 0, 1, 0, 1)
}

// Bound every pointer walk; record the consumed offset before compression jumps.
func name(wire []byte, offset int) (string, int, error) {
	var labels []string
	next, expanded := -1, 1
	for steps := 0; steps < len(wire); steps++ {
		if offset < 0 || offset >= len(wire) {
			break
		}
		n := int(wire[offset])
		offset++
		if n == 0 {
			if next < 0 {
				next = offset
			}
			return strings.ToLower(strings.Join(labels, ".")) + ".", next, nil
		}
		if n&0xc0 == 0xc0 {
			if offset >= len(wire) {
				break
			}
			if next < 0 {
				next = offset + 1
			}
			offset = (n&0x3f)<<8 | int(wire[offset])
			continue
		}
		if n > 63 || offset+n > len(wire) || expanded+n+1 > 255 {
			break
		}
		labels = append(labels, string(wire[offset:offset+n]))
		expanded += n + 1
		offset += n
	}
	return "", 0, errors.New("malformed DNS name")
}

func answer(wire []byte, id uint16) (string, error) {
	return answerName(wire, id, question)
}

func answerName(wire []byte, id uint16, expectedName string) (string, error) {
	if len(wire) < 12 || len(wire) > 4096 || binary.BigEndian.Uint16(wire) != id {
		return "", errors.New("invalid DNS size or transaction")
	}
	flags := binary.BigEndian.Uint16(wire[2:])
	if flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0x0200 != 0 || flags&15 != 0 {
		return "", fmt.Errorf("invalid DNS response flags: %04x", flags)
	}
	if binary.BigEndian.Uint16(wire[4:]) != 1 {
		return "", errors.New("question count")
	}
	qname, offset, err := name(wire, 12)
	if err != nil || qname != expectedName || offset+4 > len(wire) ||
		!bytes.Equal(wire[offset:offset+4], []byte{0, 1, 0, 1}) {
		return "", errors.New("question mismatch")
	}
	offset += 4
	counts := []int{int(binary.BigEndian.Uint16(wire[6:])), int(binary.BigEndian.Uint16(wire[8:])), int(binary.BigEndian.Uint16(wire[10:]))}
	var values []string
	for section, count := range counts {
		if count > 128 {
			return "", errors.New("record count")
		}
		for i := 0; i < count; i++ {
			rname, end, err := name(wire, offset)
			if err != nil || end+10 > len(wire) {
				return "", errors.New("record header")
			}
			typeID, class := binary.BigEndian.Uint16(wire[end:]), binary.BigEndian.Uint16(wire[end+2:])
			size := int(binary.BigEndian.Uint16(wire[end+8:]))
			offset = end + 10 + size
			if offset > len(wire) {
				return "", errors.New("record data")
			}
			if section == 0 {
				if rname != expectedName || typeID != 1 || class != 1 || size != 4 {
					return "", errors.New("unexpected answer")
				}
				values = append(values, net.IP(wire[end+10:offset]).String())
			}
		}
	}
	if offset != len(wire) || len(values) != 1 || (values[0] != "192.0.2.10" && values[0] != "192.0.2.20") {
		return "", errors.New("unexpected address or trailing data")
	}
	return values[0], nil
}

func exchange(network, address string, request []byte) ([]byte, error) {
	conn, err := net.DialTimeout(network, address, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}
	return exchangeFrame(conn, request, strings.HasPrefix(network, "tcp"))
}

func exchangeFrame(conn io.ReadWriter, request []byte, tcp bool) ([]byte, error) {
	if tcp {
		frame := append([]byte{byte(len(request) >> 8), byte(len(request))}, request...)
		if _, err := io.Copy(conn, bytes.NewReader(frame)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 || n > 4096 {
			return nil, errors.New("invalid TCP frame size")
		}
		wire := make([]byte, n)
		_, err := io.ReadFull(conn, wire)
		return wire, err
	}
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	wire := make([]byte, 4097)
	n, err := conn.Read(wire)
	return wire[:n], err
}

type endpoint struct {
	stream, network, address string
}

func endpoints(authority bool) []endpoint {
	var result []endpoint
	ports := []int{15353}
	if authority {
		ports = []int{15454, 15353}
	}
	for _, port := range ports {
		for _, network := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
			address := fmt.Sprintf("127.0.0.1:%d", port)
			if strings.HasSuffix(network, "6") {
				address = fmt.Sprintf("[::1]:%d", port)
			}
			stream := network
			if authority {
				prefix := "resolver-"
				if port == 15454 {
					prefix = "nsd-"
				}
				stream = prefix + network
			}
			result = append(result, endpoint{stream, network, address})
		}
	}
	return result
}

func record(dir string) error { return recordEndpoints(dir, endpoints(false)) }

func recordEndpoints(dir string, targets []endpoint) error {
	file, err := os.OpenFile(filepath.Join(dir, "queries.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	var mutex sync.Mutex
	var workers sync.WaitGroup
	var writeError error
	deadline := time.Now().Add(5 * time.Minute)
	for index, target := range targets {
		workers.Add(1)
		go func(index int, target endpoint) {
			defer workers.Done()
			for sequence := 1; sequence <= 3000 && time.Now().Before(deadline); sequence++ {
				if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
					return
				}
				phase, err := os.ReadFile(filepath.Join(dir, "phase"))
				s := sample{Stream: target.stream, Sequence: sequence, Phase: strings.TrimSpace(string(phase))}
				if err != nil {
					s.Error = err.Error()
				}
				id := uint16(sequence*len(targets) + index)
				started := time.Now()
				s.Started = started.UTC().Format(time.RFC3339Nano)
				wire, err := exchange(target.network, target.address, query(id))
				s.DurationUS = time.Since(started).Microseconds()
				s.Wire = wire
				if err == nil {
					s.Answer, err = answer(wire, id)
				}
				if err != nil {
					s.Error = err.Error()
				}
				mutex.Lock()
				if err := encoder.Encode(s); err != nil && writeError == nil {
					writeError = err
				}
				mutex.Unlock()
				time.Sleep(100 * time.Millisecond)
			}
		}(index, target)
	}
	workers.Wait()
	if writeError != nil {
		return writeError
	}
	if _, err := os.Stat(filepath.Join(dir, "stop")); err != nil {
		return errors.New("probe deadline without stop")
	}
	return file.Sync()
}

func main() {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || (len(os.Args) != 2 && len(os.Args) != 3) ||
		filepath.Dir(os.Args[1]) != "/var" || !strings.HasPrefix(filepath.Base(os.Args[1]), "dns-lab-continuity.") {
		fmt.Fprintln(os.Stderr, "isolated OpenBSD fixture directory required")
		os.Exit(1)
	}
	var err error
	if len(os.Args) == 3 {
		switch os.Args[2] {
		case "nsd-drain":
			err = recordNSDDrain(os.Args[1])
		case "nsd-cap":
			err = recordNSDCap(os.Args[1])
		case "nsd-cap-stamp":
			fmt.Println(stamp())
		case "nsd-held":
			err = recordNSDHeld(os.Args[1])
		case "flight":
			err = recordFlights(os.Args[1])
		case "authority":
			err = recordEndpoints(os.Args[1], endpoints(true))
		case "retry":
			err = recordRetries(os.Args[1])
		default:
			fmt.Fprintln(os.Stderr, "unknown fixture mode")
			os.Exit(1)
		}
	} else {
		err = record(os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

const scopePCAPBytes = 4 << 20
const scopePackets = 4096

type caseWindow struct {
	scopeCase
	start, end int64
}

func scopeWindows(cases []scopeCase, raw []byte) ([]caseWindow, error) {
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) != 1+len(cases) || !slices.Equal(rows[0], []string{"case", "start_us", "end_us"}) {
		return nil, errors.New("incomplete case windows")
	}
	var windows []caseWindow
	for i, r := range rows[1:] {
		start, a := strconv.ParseInt(r[1], 10, 64)
		end, b := strconv.ParseInt(r[2], 10, 64)
		if r[0] != cases[i].id || a != nil || b != nil || start < 0 || end <= start || (i > 0 && start != windows[i-1].end) {
			return nil, fmt.Errorf("invalid or discontinuous window for %s", cases[i].id)
		}
		windows = append(windows, caseWindow{cases[i], start, end})
	}
	return windows, nil
}

type observedQuery struct {
	window int
	port   uint16
	digest [32]byte
}

type upstreamObservations struct {
	queries  map[observedQuery][]int64
	controls map[string]int
	total    int
}

// Both captures contain the entire selected outbound IP path. Any transport
// or encapsulation outside this decoder's coverage makes replay inconclusive.
func scopeDatagram(frame []byte, resolver netip.Addr, upstream netip.AddrPort) ([]byte, uint16, error) {
	if len(frame) < 14 {
		return nil, 0, errors.New("short Ethernet frame")
	}
	ip := frame[14:]
	be := binary.BigEndian
	var src, dst netip.Addr
	var header, length int
	switch be.Uint16(frame[12:]) {
	case 0x0800:
		if len(ip) < 20 || ip[0] != 0x45 || ip[9] != 17 || be.Uint16(ip[6:])&^uint16(0x4000) != 0 {
			return nil, 0, errors.New("expected unfragmented IPv4 UDP without options")
		}
		src = netip.AddrFrom4([4]byte(ip[12:16]))
		dst = netip.AddrFrom4([4]byte(ip[16:20]))
		header, length = 20, int(be.Uint16(ip[2:]))
	case 0x86dd:
		if len(ip) < 40 || ip[0]>>4 != 6 || ip[6] != 17 {
			return nil, 0, errors.New("expected IPv6 UDP without extension headers")
		}
		src = netip.AddrFrom16([16]byte(ip[8:24]))
		dst = netip.AddrFrom16([16]byte(ip[24:40]))
		header, length = 40, 40+int(be.Uint16(ip[4:]))
	default:
		return nil, 0, errors.New("unexpected Ethernet type")
	}
	if src != resolver || dst != upstream.Addr() || length < header+8 || length > len(ip) || (length != len(ip) && len(ip) != 46) {
		return nil, 0, errors.New("unexpected path or IP frame length")
	}
	udp := ip[header:length]
	port := be.Uint16(udp)
	if port == 0 || be.Uint16(udp[2:]) != upstream.Port() || int(be.Uint16(udp[4:])) != len(udp) {
		return nil, 0, errors.New("unexpected UDP endpoint or datagram length")
	}
	return udp[8:], port, nil
}

func scopeQuestion(w []byte) (string, uint16, error) {
	be := binary.BigEndian
	if len(w) < 12 || be.Uint16(w[2:])&^uint16(0x0130) != 0 || be.Uint16(w[4:]) != 1 || be.Uint32(w[6:]) != 0 || be.Uint16(w[10:]) > 1 {
		return "", 0, errors.New("expected a standard upstream question")
	}
	name, at, err := replyName(w, 12)
	if err != nil || at+4 > len(w) || be.Uint16(w[at+2:]) != 1 {
		return "", 0, errors.New("invalid upstream IN question")
	}
	kind := be.Uint16(w[at:])
	at += 4
	if be.Uint16(w[10:]) == 1 {
		rr, err := readRR(w, at)
		if err != nil || rr.name != "\x00" || rr.kind != 41 || rr.ttl&^uint32(0x8000) != 0 {
			return "", 0, errors.New("invalid upstream EDNS")
		}
		if err := checkOptions(w[rr.start:rr.end]); err != nil {
			return "", 0, err
		}
		at = rr.end
	}
	if at != len(w) {
		return "", 0, errors.New("trailing upstream DNS bytes")
	}
	return name, kind, nil
}

func inspectUpstream(raw []byte, windows []caseWindow, uncertainty int64, resolver netip.Addr, upstream netip.AddrPort) (upstreamObservations, error) {
	obs := upstreamObservations{queries: make(map[observedQuery][]int64), controls: make(map[string]int)}
	if len(raw) < 24 {
		return obs, errors.New("short PCAP header")
	}
	var order binary.ByteOrder
	switch string(raw[:4]) {
	case "\xa1\xb2\xc3\xd4":
		order = binary.BigEndian
	case "\xd4\xc3\xb2\xa1":
		order = binary.LittleEndian
	default:
		return obs, errors.New("expected microsecond classic PCAP")
	}
	snap := order.Uint32(raw[16:])
	if order.Uint16(raw[4:]) != 2 || order.Uint16(raw[6:]) != 4 || snap == 0 || order.Uint32(raw[20:]) != 1 {
		return obs, errors.New("unsupported PCAP header or link type")
	}
	raw = raw[24:]
	idx := 0
	var previous int64
	for n := 0; len(raw) > 0; n++ {
		if n >= scopePackets || len(raw) < 16 {
			return obs, errors.New("packet limit or short PCAP record")
		}
		sec, us := order.Uint32(raw), order.Uint32(raw[4:])
		size := order.Uint32(raw[8:])
		if us >= 1000000 || size == 0 || size > snap || size != order.Uint32(raw[12:]) || uint64(size) > uint64(len(raw)-16) {
			return obs, errors.New("invalid or truncated PCAP record")
		}
		t := int64(sec)*1000000 + int64(us)
		if t < previous {
			return obs, errors.New("unordered packet timestamps")
		}
		previous = t
		for idx < len(windows) && t >= windows[idx].end {
			idx++
		}
		if idx == len(windows) || t-windows[idx].start < uncertainty || windows[idx].end-t <= uncertainty {
			return obs, errors.New("packet outside or ambiguous across case windows")
		}
		window := windows[idx]
		wire, port, err := scopeDatagram(raw[16:16+size], resolver, upstream)
		if err != nil {
			return obs, fmt.Errorf("%s: %w", window.id, err)
		}
		name, kind, err := scopeQuestion(wire)
		if err != nil {
			return obs, fmt.Errorf("%s: %w", window.id, err)
		}
		if !window.observe {
			return obs, fmt.Errorf("%s: upstream question in quiet window", window.id)
		}
		switch {
		case name == window.want.name && kind == window.want.qtype:
			obs.controls[window.id]++
		case name == referenceApex && (kind == 2 || kind == 43 || kind == 48), name == wireName("test.") && kind == 2, name == "\x00" && kind == 2:
			// Ancillary delegation/key lookups cannot satisfy the positive control.
		default:
			return obs, fmt.Errorf("%s: unexpected upstream question", window.id)
		}
		key := observedQuery{idx, port, sha256.Sum256(wire)}
		obs.queries[key] = append(obs.queries[key], t)
		obs.total++
		raw = raw[16+size:]
	}
	for _, window := range windows {
		if window.observe && obs.controls[window.id] == 0 {
			return obs, fmt.Errorf("%s: missing upstream positive control", window.id)
		}
	}
	return obs, nil
}

func scopeCaptureLog(path string) (string, error) {
	raw, err := readBoundedFile(path, 8192)
	if err != nil {
		return "", err
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "dropped by kernel") {
			if found || line != "0 packets dropped by kernel" {
				return "", errors.New("nonzero or ambiguous capture loss")
			}
			found = true
		}
	}
	if !found {
		return "", errors.New("missing capture drop counter")
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func scopeUpstreamUDP(args []string, out io.Writer) error {
	if len(args) != 11 {
		return errors.New("usage: scope-upstream-udp MATRIX CLIENT_TRANSPORT WINDOWS WINDOWS_SHA256 CLOCK_ERROR_US RESOLVER_IP UPSTREAM_IP:PORT EGRESS_PCAP EGRESS_LOG INGRESS_PCAP INGRESS_LOG")
	}
	cases, err := loadScopeCases(args[0])
	if err != nil {
		return err
	}
	if !slices.Contains([]string{"udp4", "tcp4", "udp6", "tcp6"}, args[1]) {
		return errors.New("unknown client transport")
	}
	raw, err := readPinnedFile(args[2], args[3], 4096)
	if err != nil {
		return err
	}
	windows, err := scopeWindows(cases, raw)
	if err != nil {
		return err
	}
	uncertainty, err := strconv.ParseInt(args[4], 10, 64)
	if err != nil || uncertainty < 0 {
		return errors.New("invalid clock error bound")
	}
	resolver, err := netip.ParseAddr(args[5])
	if err != nil {
		return err
	}
	upstream, err := netip.ParseAddrPort(args[6])
	if err != nil {
		return err
	}
	if resolver.Zone() != "" || upstream.Addr().Zone() != "" || resolver == upstream.Addr() || resolver.BitLen() != upstream.Addr().BitLen() || upstream.Port() == 0 {
		return errors.New("expected distinct same-family resolver and upstream endpoints")
	}
	var observations [2]upstreamObservations
	var hashes, logHashes [2]string
	var firstLog os.FileInfo
	for i := range observations {
		path, logPath := args[7+2*i], args[8+2*i]
		logInfo, err := os.Stat(logPath)
		if err != nil {
			return err
		}
		if i == 0 {
			firstLog = logInfo
		} else if os.SameFile(firstLog, logInfo) {
			return errors.New("each sensor needs its own capture log")
		}
		logHashes[i], err = scopeCaptureLog(logPath)
		if err != nil {
			return fmt.Errorf("%s: %w", logPath, err)
		}
		data, err := readBoundedFile(path, scopePCAPBytes)
		if err != nil {
			return err
		}
		hashes[i] = fmt.Sprintf("%x", sha256.Sum256(data))
		observations[i], err = inspectUpstream(data, windows, uncertainty, resolver, upstream)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	if hashes[0] == hashes[1] {
		return errors.New("identical capture files cannot distinguish observations")
	}
	if observations[0].total != observations[1].total {
		return errors.New("peer query counts differ")
	}
	for key, sent := range observations[0].queries {
		received := observations[1].queries[key]
		if len(sent) != len(received) {
			return errors.New("peer query contents, ports, windows or multiplicities differ")
		}
		// Times for identical datagrams are sorted on each sensor. Pairing
		// them in order tests whether a causal matching is possible.
		for i, t := range sent {
			delta := t - received[i]
			if delta > 0 && (delta+1)/2 > uncertainty {
				return errors.New("upstream ingress precedes resolver egress beyond clock uncertainty")
			}
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"kind": "scope_upstream_udp_replay", "client_transport": args[1], "matrix_sha256": scopeMatrixDigest, "windows_sha256": args[3],
		"clock_error_us": uncertainty, "resolver_ip": resolver.String(), "upstream": upstream.String(),
		"egress_log_sha256": logHashes[0], "ingress_log_sha256": logHashes[1],
		"egress_pcap_sha256": hashes[0], "ingress_pcap_sha256": hashes[1], "cases_checked": len(cases), "control_queries": observations[0].controls, "matched_datagrams": observations[0].total,
	})
}

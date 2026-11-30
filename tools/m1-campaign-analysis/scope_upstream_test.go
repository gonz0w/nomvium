// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type scopeSample struct {
	usec  uint32
	port  uint16
	query []byte
}

func scopeSamplePCAP(resolver, peer netip.Addr, samples []scopeSample, order binary.ByteOrder) []byte {
	p := make([]byte, 24)
	order.PutUint32(p, 0xa1b2c3d4)
	order.PutUint16(p[4:], 2)
	order.PutUint16(p[6:], 4)
	order.PutUint32(p[16:], 65535)
	order.PutUint32(p[20:], 1)
	be := binary.BigEndian
	for _, s := range samples {
		udp := make([]byte, 8)
		be.PutUint16(udp, s.port)
		be.PutUint16(udp[2:], 53)
		be.PutUint16(udp[4:], uint16(8+len(s.query)))
		frame := make([]byte, 14)
		var ip []byte
		if resolver.Is4() {
			be.PutUint16(frame[12:], 0x0800)
			ip = make([]byte, 20)
			ip[0], ip[8], ip[9] = 0x45, 64, 17
			be.PutUint16(ip[2:], uint16(28+len(s.query)))
			copy(ip[12:], resolver.AsSlice())
			copy(ip[16:], peer.AsSlice())
		} else {
			be.PutUint16(frame[12:], 0x86dd)
			ip = make([]byte, 40)
			ip[0], ip[6], ip[7] = 0x60, 17, 64
			be.PutUint16(ip[4:], uint16(8+len(s.query)))
			copy(ip[8:], resolver.AsSlice())
			copy(ip[24:], peer.AsSlice())
		}
		frame = append(frame, ip...)
		frame = append(frame, udp...)
		frame = append(frame, s.query...)
		for _, v := range []uint32{1, s.usec, uint32(len(frame)), uint32(len(frame))} {
			var field [4]byte
			order.PutUint32(field[:], v)
			p = append(p, field[:]...)
		}
		p = append(p, frame...)
	}
	return p
}

func TestScopeUpstreamReplay(t *testing.T) {
	cases, err := loadScopeCases(scopeTable)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var timeline strings.Builder
	timeline.WriteString("case,start_us,end_us\n")
	var samples []scopeSample
	for i, c := range cases {
		fmt.Fprintf(&timeline, "%s,%d,%d\n", c.id, 1000000+100*i, 1000100+100*i)
		if c.observe {
			name := map[string]string{"open": "load01.secure.test", "allow-cold": "load02.secure.test", "close": "load03.secure.test"}[c.id]
			samples = append(samples, scopeSample{uint32(100*i + 50), 1200, exampleQuery(name, 1, false)})
		}
	}
	w := []byte(timeline.String())
	windows := write("windows", w)
	stats := write("egress.log", []byte("0 packets dropped by kernel\n"))
	otherStats := write("ingress.log", []byte("tcpdump: listening on em1\n0 packets dropped by kernel\n"))
	for _, v6 := range []bool{false, true} {
		resolver, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		if v6 {
			resolver, peer = netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
		}
		eg := scopeSamplePCAP(resolver, peer, samples, binary.LittleEndian)
		in := scopeSamplePCAP(resolver, peer, samples, binary.BigEndian)
		args := []string{"scope-upstream-udp", scopeTable, "tcp6", windows, fmt.Sprintf("%x", sha256.Sum256(w)), "1", resolver.String(), netip.AddrPortFrom(peer, 53).String(), write("egress", eg), stats, write("ingress", in), otherStats}
		var out bytes.Buffer
		if err := run(args, &out); err != nil {
			t.Fatal(err)
		}
		var receipt struct {
			Cases    int            `json:"cases_checked"`
			Controls map[string]int `json:"control_queries"`
		}
		if json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.Cases != 12 || len(receipt.Controls) != 3 || receipt.Controls["allow-cold"] != 1 {
			t.Fatal(out.String())
		}
		reject := func(want string) {
			t.Helper()
			out.Reset()
			err := run(args, &out)
			if err == nil || !strings.Contains(err.Error(), want) || out.Len() != 0 {
				t.Fatalf("expected %s, got %v %s", want, err, out.String())
			}
		}
		mutate := func(want string, ss []scopeSample) {
			write("ingress", scopeSamplePCAP(resolver, peer, ss, binary.BigEndian))
			reject(want)
		}
		ss := append([]scopeSample(nil), samples...)
		ss[0].usec = 45
		mutate("precedes resolver egress", ss)
		ss[0].usec = 150
		mutate("quiet window", ss)
		ss[0].usec = 99
		mutate("ambiguous", ss)
		ss[0] = samples[0]
		ss[0].query = exampleQuery("100.51.198.in-addr.arpa", 2, false)
		mutate("unexpected upstream question", ss)
		ss[0] = samples[0]
		ss[0].port++
		mutate("multiplicities differ", ss)
		mutate("missing upstream positive", samples[:2])
		mutate("query counts differ", append([]scopeSample{samples[0]}, samples...))
		ancillary := scopeSample{30, 1201, exampleQuery("secure.test", 48, false)}
		extended := append([]scopeSample{ancillary, samples[0]}, samples...)
		write("ingress", scopeSamplePCAP(resolver, peer, extended, binary.BigEndian))
		write("egress", scopeSamplePCAP(resolver, peer, extended, binary.LittleEndian))
		out.Reset()
		if err := run(args, &out); err != nil {
			t.Fatal(err)
		}
		var counts struct {
			Matched  int            `json:"matched_datagrams"`
			Controls map[string]int `json:"control_queries"`
		}
		if json.Unmarshal(out.Bytes(), &counts) != nil || counts.Matched != 5 || counts.Controls["open"] != 2 {
			t.Fatal(out.String())
		}
		write("egress", eg)
		args[11] = stats
		reject("own capture log")
		args[11] = otherStats
		write("ingress", eg)
		reject("identical capture")
		write("ingress", in[:len(in)-1])
		reject("truncated")
		bad := bytes.Clone(in)
		if v6 {
			bad[24+16+14+6] = 6
		} else {
			bad[24+16+14+9] = 6
		}
		write("ingress", bad)
		reject("UDP")
		write("ingress", in)
		write("ingress.log", []byte("1 packets dropped by kernel\n"))
		reject("capture loss")
		write("ingress.log", nil)
		reject("missing capture drop counter")
		write("ingress.log", []byte("0 packets dropped by kernel\n"))
		swapped := strings.Replace(timeline.String(), "open,", "close,", 1)
		args[3] = write("bad-windows", []byte(swapped))
		reject("SHA-256")
		args[4] = fmt.Sprintf("%x", sha256.Sum256([]byte(swapped)))
		reject("window for open")
	}
}

func FuzzScopeUpstreamPCAP(f *testing.F) {
	resolver := netip.MustParseAddr("192.0.2.1")
	peer := netip.MustParseAddrPort("192.0.2.2:53")
	cases, err := loadScopeCases(scopeTable)
	if err != nil {
		f.Fatal(err)
	}
	windows := []caseWindow{{cases[0], 1000000, 1000100}}
	seed := []scopeSample{{50, 1200, exampleQuery("load01.secure.test", 1, false)}}
	f.Add(scopeSamplePCAP(resolver, peer.Addr(), seed, binary.LittleEndian))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65536 {
			t.Skip()
		}
		obs, err := inspectUpstream(raw, windows, 0, resolver, peer)
		if err == nil && (obs.controls["open"] < 1 || obs.total < obs.controls["open"]) {
			t.Fatal("inconsistent observation count")
		}
	})
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func cCompletionWireFixture(t *testing.T, image, mode string) []byte {
	t.Helper()
	cmd := exec.Command(image, mode)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	r := runTraceHelper(cmd, filepath.Join(t.TempDir(), "wire.log"), 3*time.Second)
	if r.Error != "" || r.Exit != 0 || !r.Reaped || !r.GroupAbsent || !metadataProducerAbsent(r.PID) || len(r.Stderr) != 0 {
		t.Fatalf("host wire fixture failed: %+v", r)
	}
	return r.Stdout
}

func TestCCompletionWireFieldInventoryAndBounds(t *testing.T) {
	numbers, digests := 0, 0
	for _, row := range cCompletionWireRows {
		for _, kind := range row.kinds {
			switch kind {
			case 'I', 'U', 'Q', 'S':
				numbers++
			case 'H':
				digests++
			}
		}
	}
	if numbers != 232 || digests != 13 || len(cCompletionWireRows) != 15 {
		t.Fatal("adopted field inventory changed", numbers, digests)
	}
	// Two metadata-sized parse/canonicalization buffers plus the fixed owned
	// representation fit the reservation. This is host accounting, not native.
	if 2*(64<<10)+unsafe.Sizeof(cCompletionPacket{}) > cCompletionDecodeReserve {
		t.Fatal("decoded representation exceeds pre-launch reservation")
	}
	if cCompletionHeaderMax+cCompletionBodyMax+cCompletionSummaryMax > 64<<10 {
		t.Fatal("wire maxima exceed outer metadata")
	}
}

func TestCCompletionWireIndependentCGoldenAndFaults(t *testing.T) {
	image := commandTerminalFixtureSource(t, "c-supervisor-completion-wire-test.c")
	for _, mode := range []string{"golden", "extremes"} {
		t.Run(mode, func(t *testing.T) {
			original := cCompletionWireFixture(t, image, mode)
			p, err := parseCCompletionPacket(original)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := p.marshal()
			if err != nil || !bytes.Equal(original, encoded) {
				t.Fatal("independent C/Go bytes disagree", err)
			}
			if mode == "extremes" {
				if int64(p.Numbers[0][0]) != math.MinInt32 || p.Numbers[1][4] != math.MaxUint32 || p.Numbers[1][6] != math.MaxUint64 ||
					int64(p.Numbers[4][9]) != math.MinInt32 || int64(p.Numbers[4][21]) != math.MinInt64 || int64(p.Numbers[4][27]) != math.MaxInt64 ||
					int64(p.Numbers[9][18]) != math.MinInt64 || p.Numbers[9][21] != math.MaxUint64 || p.OriginalLength != 4097 || p.LastLength != 4097 {
					t.Fatal("original extrema or fixed event slots changed")
				}
				for i := 0; i < 4097; i++ {
					if p.Original[i] != byte(i%256) || p.Last[i] != byte(255-i%256) {
						t.Fatal("arbitrary prefix changed")
					}
				}
			}
			before := p
			for i := range original {
				original[i] = 'x'
			}
			if p != before {
				t.Fatal("decoded values retain caller-backed bytes")
			}
		})
	}
	for _, mode := range []string{"short", "eintr", "zero", "overcount", "cap", "prefix"} {
		t.Run(mode, func(t *testing.T) {
			out := cCompletionWireFixture(t, image, mode)
			fields := strings.Fields(string(out))
			if len(fields) != 7 || fields[0] != "WIRE_FAULT" || fields[3] != "0" {
				t.Fatalf("bad original failure receipt: %q", out)
			}
			if mode == "cap" || mode == "prefix" {
				if fields[1] != "0" || fields[2] != "0" {
					t.Fatal("invalid encoding wrote data")
				}
			} else if fields[1] != "1" || fields[2] != "1" {
				t.Fatal("write was retried or unrecorded")
			}
		})
	}
}

func cCompletionTestBody(t *testing.T) []byte {
	t.Helper()
	data, err := new(cCompletionPacket).marshal()
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(data[bytes.IndexByte(data, '\n')+1:])
}
func cCompletionTestFrame(body []byte, summary []byte) []byte {
	header := []byte(fmt.Sprintf("NV_BOOT_COMPLETION\t1\t%d\t%d\n", len(body), len(summary)))
	return append(append(header, body...), summary...)
}
func TestCCompletionWireStrictParserAndFailedFacts(t *testing.T) {
	body := cCompletionTestBody(t)
	lines := bytes.Split(body[:len(body)-1], []byte{'\n'})
	mutations := map[string][]byte{
		"duplicate":           append(bytes.Clone(lines[0]), append([]byte{'\n'}, body...)...),
		"unknown":             bytes.Replace(body, []byte("owner\t"), []byte("unknown\t"), 1),
		"negative-zero":       bytes.Replace(body, []byte("record\t0\t"), []byte("record\t-0\t"), 1),
		"plus":                bytes.Replace(body, []byte("record\t0\t"), []byte("record\t+0\t"), 1),
		"leading-zero":        bytes.Replace(body, []byte("record\t0\t"), []byte("record\t00\t"), 1),
		"wide-signed":         bytes.Replace(body, []byte("record\t0\t"), []byte("record\t2147483648\t"), 1),
		"wide-unsigned":       bytes.Replace(body, []byte("record\t0\t0\t0\t"), []byte("record\t0\t0\t18446744073709551616\t"), 1),
		"bad-hex":             bytes.Replace(body, []byte("source-file\t0"), []byte("source-file\tA"), 1),
		"prefix-not-declared": bytes.Replace(body, []byte("original\t-\n"), []byte("original\t00\n"), 1),
		"empty-prefix":        bytes.Replace(body, []byte("original\t-\n"), []byte("original\t\n"), 1),
		"missing":             bytes.Join(lines[1:], []byte{'\n'}),
		"cr":                  bytes.Replace(body, []byte("owner\t"), []byte("owner\r\t"), 1),
		"nul":                 bytes.Replace(body, []byte("owner\t"), []byte("owner\x00\t"), 1),
	}
	reordered := append([][]byte(nil), lines...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	mutations["reordered"] = append(bytes.Join(reordered, []byte{'\n'}), '\n')
	for name, value := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCCompletionPacket(cCompletionTestFrame(value, nil)); err == nil {
				t.Fatal("malformed packet accepted")
			}
		})
	}
	valid := cCompletionTestFrame(body, nil)
	for _, value := range [][]byte{append(bytes.Clone(valid), '\n'), append(bytes.Clone(valid), valid...), valid[:len(valid)-1], bytes.Replace(valid, []byte("\t1\t"), []byte("\t2\t"), 1), append([]byte{0xef, 0xbb, 0xbf}, valid...)} {
		if _, err := parseCCompletionPacket(value); err == nil {
			t.Fatal("bad framing accepted")
		}
	}
	// Invalid semantic Booleans are retained structurally, not repaired. The
	// independent handoff checker, not this parser, must reject admission.
	failed := bytes.Replace(body, []byte("record\t0\t"), []byte("record\t-1\t"), 1)
	p, err := parseCCompletionPacket(cCompletionTestFrame(failed, nil))
	if err != nil || int64(p.Numbers[0][0]) != -1 {
		t.Fatal("failed original was not retained", err)
	}
	large := cCompletionTestFrame(bytes.Repeat([]byte{'x'}, cCompletionBodyMax+1), nil)
	if _, err := parseCCompletionPacket(large); err == nil {
		t.Fatal("body cap accepted")
	}
	if _, err := parseCCompletionPacket([]byte("NV_BOOT_COMPLETION\t1\t18446744073709551615\t0\n")); err == nil {
		t.Fatal("header length overflow accepted")
	}
}

func FuzzCCompletionPacket(f *testing.F) {
	seed, _ := new(cCompletionPacket).marshal()
	f.Add(seed)
	f.Add([]byte("NV_BOOT_COMPLETION\t1\t0\t0\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > (64<<10)+1 {
			return
		}
		packet, err := parseCCompletionPacket(data)
		if err != nil {
			return
		}
		canonical, err := packet.marshal()
		if err != nil || !bytes.Equal(canonical, data) {
			t.Fatal("accepted noncanonical packet", err, strconv.Itoa(len(data)))
		}
	})
}

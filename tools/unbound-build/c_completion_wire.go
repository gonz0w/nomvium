// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
)

const (
	cCompletionBodyMax    = 32768
	cCompletionHeaderMax  = 64
	cCompletionSummaryMax = 4095
	// Covers two bounded parsing/canonicalization buffers, the pointer-free
	// decoded packet and its fixed prefixes/summary. Reserve before launch.
	cCompletionDecodeReserve = 256 << 10
)

// Fixed owned values only. Signed fields retain their int64 two's-complement
// representation; syntax never authenticates a native fact or an operation.
type cCompletionPacket struct {
	Numbers                    [10][29]uint64
	Digests                    [13][65]byte
	Original, Last             [bootstrapCapsuleMax + 1]byte
	OriginalLength, LastLength int
	Summary                    [cCompletionSummaryMax]byte
	SummaryLength              int
}

type cCompletionWireRow struct {
	key, kinds      string
	numbers, digest int
}

// Independently enumerated from the adopted transport contract. I/U/Q/S are
// int32/uint32/uint64/int64; H always retains all 65 bytes, not strlen bytes.
var cCompletionWireRows = [...]cCompletionWireRow{
	{"record", "IIQQIQ", 0, 0},
	{"binding", "IIIIUIQQIIIIIIIIIIUUUUUUHHH", 1, 0},
	{"capsule", "IIIIIIIUQQHHHHHHH", 2, 3},
	{"source-file", "H", -1, 10},
	{"owner", "IIIIIIIUUUUUQQIIIII", 3, 0},
	{"observe", "IIIIIIIIIIUUIIIIUQIUUSIQIUUSI", 4, 0},
	{"kill", "IIIIIIIIIIUUIIIIUQIUUSIQIUUSI", 5, 0},
	{"reap", "IIIIIIIIIIUUIIIIUQIUUSIQIUUSI", 6, 0},
	{"pid-probe", "IIIIIIIIIIUUIIIIUQIUUSIQIUUSI", 7, 0},
	{"group-probe", "IIIIIIIIIIUUIIIIUQIUUSIQIUUSI", 8, 0},
	{"controls", "IIIIIIIIIIIIIIIIIISSSQQSQQQQ", 9, 0},
	{"original", "P", -1, 0},
	{"last", "P", -1, 1},
	{"observed-image", "H", -1, 11},
	{"observed-source", "H", -1, 12},
}

func cCompletionHex(token []byte, out []byte) error {
	if len(token) != hex.EncodedLen(len(out)) {
		return errors.New("completion hex width")
	}
	for _, c := range token {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return errors.New("completion noncanonical hex")
		}
	}
	_, err := hex.Decode(out, token)
	return err
}

// Exact framing and field widths only. Retained malformed flags/failed facts
// must still be rejected by the independent semantic comparison.
func parseCCompletionPacket(data []byte) (cCompletionPacket, error) {
	var p cCompletionPacket
	bad := func() (cCompletionPacket, error) {
		return cCompletionPacket{}, errors.New("invalid C completion packet")
	}
	if len(data) == 0 || len(data) > 64<<10 || data[len(data)-1] != '\n' {
		return bad()
	}
	end := bytes.IndexByte(data, '\n')
	if end < 0 || end+1 > cCompletionHeaderMax {
		return bad()
	}
	header := bytes.Split(data[:end], []byte{'\t'})
	if len(header) != 4 || !bytes.Equal(header[0], []byte("NV_BOOT_COMPLETION")) || !bytes.Equal(header[1], []byte("1")) {
		return bad()
	}
	body, e1 := coUint(string(header[2]), 64)
	summary, e2 := coUint(string(header[3]), 64)
	if e1 != nil || e2 != nil || body == 0 || body > cCompletionBodyMax || summary > cCompletionSummaryMax || uint64(len(data)-end-1) != body+summary {
		return bad()
	}
	content := data[end+1 : end+1+int(body)]
	if content[len(content)-1] != '\n' || bytes.Count(content, []byte{'\n'}) != len(cCompletionWireRows)+1 {
		return bad()
	}
	for _, c := range data {
		if c != '\t' && c != '\n' && (c < 32 || c > 126) {
			return bad()
		}
	}
	lines := bytes.Split(content[:len(content)-1], []byte{'\n'})
	if !bytes.Equal(lines[len(lines)-1], []byte("NV_BOOT_COMPLETION_END\t1")) {
		return bad()
	}
	for i, row := range cCompletionWireRows {
		fields := bytes.Split(lines[i], []byte{'\t'})
		if len(fields) != len(row.kinds)+1 || !bytes.Equal(fields[0], []byte(row.key)) {
			return bad()
		}
		number, digest := 0, row.digest
		for j, kind := range row.kinds {
			token := fields[j+1]
			switch kind {
			case 'H':
				if cCompletionHex(token, p.Digests[digest][:]) != nil {
					return bad()
				}
				digest++
			case 'P':
				if bytes.Equal(token, []byte{'-'}) {
					continue
				}
				if len(token) == 0 || len(token)%2 != 0 || len(token)/2 > bootstrapCapsuleMax+1 {
					return bad()
				}
				length := len(token) / 2
				if row.digest == 0 {
					if cCompletionHex(token, p.Original[:length]) != nil {
						return bad()
					}
					p.OriginalLength = length
				} else {
					if cCompletionHex(token, p.Last[:length]) != nil {
						return bad()
					}
					p.LastLength = length
				}
			default:
				var n uint64
				var err error
				if kind == 'I' || kind == 'S' {
					bits := 64
					if kind == 'I' {
						bits = 32
					}
					var signed int64
					signed, err = coInt(string(token), bits)
					n = uint64(signed)
				} else {
					bits := 64
					if kind == 'U' {
						bits = 32
					}
					n, err = coUint(string(token), bits)
				}
				if err != nil {
					return bad()
				}
				p.Numbers[row.numbers][number] = n
				number++
			}
		}
	}
	if !p.prefixBounds() || p.Numbers[0][5] != summary {
		return bad()
	}
	p.SummaryLength = int(summary)
	copy(p.Summary[:], data[end+1+int(body):])
	return p, nil
}

func (p *cCompletionPacket) prefixBounds() bool {
	if p.OriginalLength < 0 || p.OriginalLength > bootstrapCapsuleMax+1 || p.LastLength < 0 || p.LastLength > bootstrapCapsuleMax+1 {
		return false
	}
	c := p.Numbers[9]
	return uint64(p.OriginalLength) == p.Numbers[0][2] && uint64(p.LastLength) == p.Numbers[0][3] &&
		uint64(p.OriginalLength) <= min(c[24], c[26], uint64(bootstrapCapsuleMax+1)) &&
		uint64(p.LastLength) <= min(c[25], c[27], uint64(bootstrapCapsuleMax+1))
}

// Canonical encoding is also used to reject mutation after a packet was checked.
// It is transport only; callers cannot turn encoding success into admission.
func (p *cCompletionPacket) marshal() ([]byte, error) {
	if !p.prefixBounds() || p.SummaryLength < 0 || p.SummaryLength > cCompletionSummaryMax || p.Numbers[0][5] != uint64(p.SummaryLength) {
		return nil, errors.New("completion packet bounds")
	}
	body := make([]byte, 0, cCompletionBodyMax)
	for _, row := range cCompletionWireRows {
		body = append(body, row.key...)
		number, digest := 0, row.digest
		for _, kind := range row.kinds {
			body = append(body, '\t')
			switch kind {
			case 'H':
				body = hex.AppendEncode(body, p.Digests[digest][:])
				digest++
			case 'P':
				value := p.Original[:p.OriginalLength]
				if row.digest == 1 {
					value = p.Last[:p.LastLength]
				}
				if len(value) == 0 {
					body = append(body, '-')
				} else {
					body = hex.AppendEncode(body, value)
				}
			default:
				n := p.Numbers[row.numbers][number]
				number++
				if kind == 'I' || kind == 'S' {
					if kind == 'I' && (int64(n) < math.MinInt32 || int64(n) > math.MaxInt32) {
						return nil, errors.New("completion int32 width")
					}
					body = strconv.AppendInt(body, int64(n), 10)
				} else {
					if kind == 'U' && n > math.MaxUint32 {
						return nil, errors.New("completion uint32 width")
					}
					body = strconv.AppendUint(body, n, 10)
				}
			}
		}
		body = append(body, '\n')
		if len(body) > cCompletionBodyMax {
			return nil, errors.New("completion body cap")
		}
	}
	body = append(body, "NV_BOOT_COMPLETION_END\t1\n"...)
	if len(body) > cCompletionBodyMax {
		return nil, errors.New("completion body cap")
	}
	header := []byte("NV_BOOT_COMPLETION\t1\t")
	header = strconv.AppendInt(header, int64(len(body)), 10)
	header = append(header, '\t')
	header = strconv.AppendInt(header, int64(p.SummaryLength), 10)
	header = append(header, '\n')
	if len(header) > cCompletionHeaderMax {
		return nil, errors.New("completion header cap")
	}
	out := make([]byte, 0, len(header)+len(body)+p.SummaryLength)
	out = append(out, header...)
	out = append(out, body...)
	out = append(out, p.Summary[:p.SummaryLength]...)
	return out, nil
}

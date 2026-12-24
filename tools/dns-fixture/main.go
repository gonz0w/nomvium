// SPDX-License-Identifier: BSD-3-Clause
// Development fixture writer, deliberately limited to fixed synthetic zones.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const apex = "secure.test."
const ttl uint32 = 120

type record struct {
	name string
	kind uint16
	data []byte
	text string
}

var types = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 16: "TXT", 28: "AAAA", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY"}

func nameWire(name string) ([]byte, error) {
	if len(name) > 254 {
		return nil, fmt.Errorf("name exceeds fixture input limit")
	}
	if !strings.HasSuffix(name, ".") {
		return nil, fmt.Errorf("fixture name must be absolute")
	}
	if name == "." {
		return []byte{0}, nil
	}
	var wire []byte
	for _, label := range strings.Split(strings.ToLower(strings.TrimSuffix(name, ".")), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid label length")
		}
		for _, char := range []byte(label) {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return nil, fmt.Errorf("unsupported fixture label")
			}
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	wire = append(wire, 0)
	if len(wire) > 255 {
		return nil, fmt.Errorf("name exceeds DNS wire limit")
	}
	return wire, nil
}

func mustName(name string) []byte {
	wire, err := nameWire(name)
	if err != nil {
		panic(err) // All names here are fixed developer-owned constants.
	}
	return wire
}

func u16(data []byte, value uint16) []byte { return binary.BigEndian.AppendUint16(data, value) }
func u32(data []byte, value uint32) []byte { return binary.BigEndian.AppendUint32(data, value) }

func keyData(public ed25519.PublicKey) []byte {
	return append([]byte{1, 1, 3, 15}, public...) // SEP/zone key, protocol 3, Ed25519.
}

func keyTag(data []byte) uint16 {
	var sum uint32
	for index, value := range data {
		if index%2 == 0 {
			sum += uint32(value) << 8
		} else {
			sum += uint32(value)
		}
	}
	sum += (sum >> 16) & 0xffff
	return uint16(sum & 0xffff)
}

func signedPayload(rr record, rrTTL uint32, tag uint16, inception, expiration time.Time) ([]byte, []byte) {
	header := u16(nil, rr.kind)
	header = append(header, 15, byte(len(strings.Split(strings.TrimSuffix(rr.name, "."), "."))))
	header = u32(header, rrTTL)
	header = u32(header, uint32(expiration.Unix()))
	header = u32(header, uint32(inception.Unix()))
	header = u16(header, tag)
	header = append(header, mustName(apex)...)
	wire := append([]byte{}, mustName(rr.name)...)
	wire = u16(wire, rr.kind)
	wire = u16(wire, 1)
	wire = u32(wire, rrTTL)
	wire = u16(wire, uint16(len(rr.data)))
	wire = append(wire, rr.data...)
	return header, append(append([]byte{}, header...), wire...)
}

func signature(rr record, private ed25519.PrivateKey, tag uint16, now time.Time) string {
	inception, expiration := now.Add(-48*time.Hour), now.Add(24*time.Hour)
	if rr.kind == 1 && rr.name == "expired."+apex {
		inception, expiration = now.Add(-96*time.Hour), now.Add(-72*time.Hour)
	}
	if rr.kind == 1 && rr.name == "future."+apex {
		inception, expiration = now.Add(72*time.Hour), now.Add(96*time.Hour)
	}
	return signRecord(rr, ttl, private, tag, inception, expiration)
}

func signRecord(rr record, rrTTL uint32, private ed25519.PrivateKey, tag uint16, inception, expiration time.Time) string {
	_, payload := signedPayload(rr, rrTTL, tag, inception, expiration)
	sig := ed25519.Sign(private, payload)
	return fmt.Sprintf("%s %d IN RRSIG %s 15 %d %d %s %s %d %s %s\n", rr.name,
		rrTTL, types[rr.kind], len(strings.Split(strings.TrimSuffix(rr.name, "."), ".")), rrTTL,
		expiration.UTC().Format("20060102150405"), inception.UTC().Format("20060102150405"),
		tag, apex, base64.StdEncoding.EncodeToString(sig))
}

func soa(name string, minimum uint32) record {
	mname, rname := "ns."+name, "hostmaster."+name
	data := append(append([]byte{}, mustName(mname)...), mustName(rname)...)
	for _, number := range []uint32{2026100801, 60, 60, 86400, minimum} {
		data = u32(data, number)
	}
	return record{name, 6, data, fmt.Sprintf("%s %s 2026100801 60 60 86400 %d", mname, rname, minimum)}
}

func a(name string, address byte) record {
	return record{name, 1, []byte{192, 0, 2, address}, fmt.Sprintf("192.0.2.%d", address)}
}

func canonicalLess(left, right string) bool {
	a := strings.Split(strings.TrimSuffix(left, "."), ".")
	b := strings.Split(strings.TrimSuffix(right, "."), ".")
	for i, j := len(a)-1, len(b)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if a[i] != b[j] {
			return bytes.Compare([]byte(a[i]), []byte(b[j])) < 0
		}
	}
	return len(a) < len(b)
}

func nsecRecords(records []record) []record {
	byName := map[string][]uint16{}
	for _, rr := range records {
		byName[rr.name] = append(byName[rr.name], rr.kind)
	}
	var names []string
	for name := range byName {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return canonicalLess(names[i], names[j]) })
	var result []record
	for index, name := range names {
		kinds := append(byName[name], 46, 47)
		sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
		bitmap := make([]byte, int(kinds[len(kinds)-1])/8+1)
		var text []string
		for _, kind := range kinds {
			bitmap[kind/8] |= 1 << (7 - kind%8)
			text = append(text, types[kind])
		}
		next := names[(index+1)%len(names)]
		data := append(append([]byte{}, mustName(next)...), 0, byte(len(bitmap)))
		data = append(data, bitmap...)
		result = append(result, record{name, 47, data, next + " " + strings.Join(text, " ")})
	}
	return result
}

func render(rr record, rrTTL uint32) string {
	return fmt.Sprintf("%s %d IN %s %s\n", rr.name, rrTTL, types[rr.kind], rr.text)
}

func generate(output string, now time.Time) error {
	if err := os.Mkdir(output, 0o700); err != nil {
		return err // Never overwrite a supplied directory or existing fixtures.
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	wrong, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	anchor := func(key ed25519.PublicKey) string {
		return fmt.Sprintf("%s %d IN DNSKEY 257 3 15 %s\n", apex, ttl, base64.StdEncoding.EncodeToString(key))
	}
	key := record{apex, 48, keyData(public), "257 3 15 " + base64.StdEncoding.EncodeToString(public)}
	records := []record{soa(apex, 60), key,
		{apex, 2, mustName("ns." + apex), "ns." + apex},
		{"ns." + apex, 1, []byte{127, 0, 0, 1}, "127.0.0.1"},
		a("ok."+apex, 30), a("bogus."+apex, 31), a("expired."+apex, 32),
		a("future."+apex, 33), a("cache."+apex, 34), a("cold."+apex, 35),
		{"unsigned." + apex, 2, mustName("ns.unsigned." + apex), "ns.unsigned." + apex},
	}
	var txtData []byte
	var txtText []string
	for range 4 {
		chunk := strings.Repeat("x", 200)
		txtData = append(txtData, 200)
		txtData = append(txtData, chunk...)
		txtText = append(txtText, "\""+chunk+"\"")
	}
	records = append(records, record{"large." + apex, 16, txtData, strings.Join(txtText, " ")})
	records = append(records, nsecRecords(records)...)
	var zone strings.Builder
	tag := keyTag(key.data)
	for _, rr := range records {
		published := rr
		if rr.kind == 1 && rr.name == "bogus."+apex {
			published = a(rr.name, 99) // Deliberately change data after signing.
		}
		zone.WriteString(render(published, ttl))
		if !(rr.kind == 2 && rr.name == "unsigned."+apex) {
			zone.WriteString(signature(rr, private, tag, now))
		}
	}
	// Below-cut glue is neither authoritative nor signed in the parent zone.
	zone.WriteString("ns.unsigned." + apex + " 120 IN A 127.0.0.1\n")
	child := "unsigned." + apex
	unsigned := render(soa(child, 60), ttl) + render(record{child, 2, mustName("ns." + child), "ns." + child}, ttl) +
		render(record{"ns." + child, 1, []byte{127, 0, 0, 1}, "127.0.0.1"}, ttl) + render(a("ok."+child, 40), ttl)
	files := map[string]string{"secure.zone": zone.String(), "unsigned.zone": unsigned,
		"anchor": anchor(public), "wrong-anchor": anchor(wrong),
		"clock-override": now.Add(7*24*time.Hour).UTC().Format("20060102150405") + "\n"}
	hashes := map[string]string{}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(output, name), []byte(content), 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(content))
		hashes[name] = hex.EncodeToString(sum[:])
	}
	metadata, err := json.MarshalIndent(map[string]any{"schema": 1, "algorithm": "Ed25519 (15)",
		"generated": now.UTC().Format(time.RFC3339), "key_tag": tag, "files_sha256": hashes,
		"private_keys_written": false}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(output, "fixture.json"), append(metadata, '\n'), 0o600)
}

func main() {
	generateFixture := generate
	switch {
	case len(os.Args) == 3 && os.Args[1] == "--m1-reference":
		generateFixture = generateReference
	case len(os.Args) == 3 && os.Args[1] == "--scope-private":
		generateFixture = func(output string, now time.Time) error { return generateScopeZones(output, now, true) }
	case len(os.Args) == 2 && !strings.HasPrefix(os.Args[1], "--"):
	default:
		fmt.Fprintln(os.Stderr, "usage: dns-fixture [--m1-reference|--scope-private] NEW_OUTPUT_DIRECTORY")
		os.Exit(1)
	}
	if err := generateFixture(os.Args[len(os.Args)-1], time.Now().UTC().Truncate(time.Second)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

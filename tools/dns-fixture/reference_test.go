// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReferenceFilesAgainstCorpus(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fixtures")
	now := time.Unix(1791489600, 0).UTC()
	if err := generateReference(dir, now); err != nil {
		t.Fatal(err)
	}
	if err := generateReference(dir, now.Add(time.Hour)); err == nil {
		t.Fatal("overwrote existing fixture")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var receipt struct {
		Hashes map[string]string `json:"files_sha256"`
		Start  time.Time         `json:"signature_inception"`
		End    time.Time         `json:"signature_expiration"`
	}
	if err := json.Unmarshal([]byte(read("fixture.json")), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Start.After(now) || !receipt.End.After(now.Add(24*time.Hour)) || len(receipt.Hashes) != 4 {
		t.Fatal("incomplete public receipt or soak coverage")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 5 {
		t.Fatalf("unexpected fixture file set: %v", files)
	}
	owners := map[string]map[string]string{}
	nsec := map[string][]string{}
	sigs := map[string]string{}
	for zone, origin := range map[string]string{
		"secure.zone": "secure.test.", "private.zone": "home.arpa.",
		"reverse.zone": "100.51.198.in-addr.arpa.", "anchor": "",
	} {
		body := read(zone)
		if receipt.Hashes[zone] != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) {
			t.Fatal("hash mismatch:", zone)
		}
		if zone == "anchor" {
			continue
		}
		wantTTL := "0"
		if zone == "secure.zone" {
			wantTTL = "3600"
		}
		for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 || f[1] != wantTTL || f[2] != "IN" {
				t.Fatal("invalid record:", line)
			}
			if f[0] != origin && !strings.HasSuffix(f[0], "."+origin) {
				t.Fatalf("%s contains out-of-zone owner %s", zone, f[0])
			}
			if f[3] == "RRSIG" {
				if zone != "secure.zone" || len(f) != 13 || f[7] != wantTTL || f[8] != receipt.End.Format("20060102150405") || f[9] != receipt.Start.Format("20060102150405") {
					t.Fatal("invalid signature fields:", line)
				}
				sigs[f[0]+" "+f[4]] = line
				continue
			}
			if f[3] == "SOA" && f[len(f)-1] != wantTTL {
				t.Fatal("wrong negative cache minimum:", line)
			}
			if owners[f[0]] == nil {
				owners[f[0]] = map[string]string{}
			}
			if _, ok := owners[f[0]][f[3]]; ok {
				t.Fatal("duplicate RRset:", line)
			}
			owners[f[0]][f[3]] = strings.Join(f[4:], " ")
			if f[3] == "NSEC" {
				nsec[f[0]] = f[4:]
			}
		}
	}
	checkReferenceCorpus(t, owners)
	t.Run("namespace ACL matrix", func(t *testing.T) { checkScopeMatrix(t, owners) })
	checkReferenceDenial(t, owners, nsec, sigs)
	if key := owners[apex]["DNSKEY"]; read("anchor") != apex+" 3600 IN DNSKEY "+key+"\n" {
		t.Fatal("anchor differs from signed key")
	}
	checkReferenceAAAA(t, read("anchor"), sigs["load01.secure.test. AAAA"], receipt.Start, receipt.End)
}

func checkReferenceCorpus(t *testing.T, owners map[string]map[string]string) {
	t.Helper()
	f, err := os.Open("../fixtures/m1-reference/corpus.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 129 {
		t.Fatalf("invalid oracle: %v", err)
	}
	for _, row := range rows[1:] {
		name, kind := row[1], row[2]
		if row[3] == "NXDOMAIN" {
			if owners[name] != nil {
				t.Fatal("expected absent owner:", name)
			}
			continue
		}
		if target := row[5]; target != "" {
			if owners[name]["CNAME"] != target {
				t.Fatal("wrong alias:", name)
			}
			name = target
		}
		if owners[name][kind] != row[6] {
			t.Fatalf("wrong %s %s", name, kind)
		}
	}
}

func checkReferenceDenial(t *testing.T, owners map[string]map[string]string, nsec map[string][]string, sigs map[string]string) {
	t.Helper()
	// All reference names have one label below the apex. The apex comes first
	// and its children follow in label order, including the final wrap to apex.
	names := []string{}
	for name, rrsets := range owners {
		if !strings.HasSuffix(name, ".secure.test.") && name != "secure.test." {
			continue
		}
		for kind := range rrsets {
			if sigs[name+" "+kind] == "" {
				t.Fatalf("unsigned %s %s", name, kind)
			}
		}
		if name != apex {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	names = append([]string{apex}, names...)
	for i, name := range names {
		entry := nsec[name]
		if len(entry) < 2 || entry[0] != names[(i+1)%len(names)] {
			t.Fatalf("broken denial chain at %s", name)
		}
		kinds := append([]string(nil), entry[1:]...)
		slices.Sort(kinds)
		want := []string{"RRSIG"}
		for kind := range owners[name] {
			want = append(want, kind)
		}
		slices.Sort(want)
		if !slices.Equal(kinds, want) {
			t.Fatalf("incorrect NSEC types at %s", name)
		}
	}
}

// Verify an emitted signature against an independently encoded example from
// the oracle, without calling the writer's name, address or RRSIG encoders.
func checkReferenceAAAA(t *testing.T, anchor, sig string, start, end time.Time) {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(strings.Fields(anchor)[7])
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatal("invalid public key")
	}
	fields := strings.Fields(sig)
	tag, err := strconv.ParseUint(fields[10], 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0, 28, 15, 3, 0, 0, 14, 16}
	header = binary.BigEndian.AppendUint32(header, uint32(end.Unix()))
	header = binary.BigEndian.AppendUint32(header, uint32(start.Unix()))
	header = binary.BigEndian.AppendUint16(header, uint16(tag))
	zone := []byte("\x06secure\x04test\x00")
	msg := bytes.Join([][]byte{header, zone, []byte("\x06load01"), zone,
		{0, 28, 0, 1, 0, 0, 14, 16, 0, 16},
		{0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}, nil)
	signature, err := base64.StdEncoding.DecodeString(fields[12])
	if err != nil || !ed25519.Verify(key, msg, signature) {
		t.Fatal("AAAA signature does not validate with emitted anchor")
	}
}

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
	"os"
	"strconv"
	"strings"
	"syscall"
)

const transportMatrixDigest = "b58ab3ab08108ca839902893702657f08fe1437d509adb47de3e0ca54c55b61f"

const scopeMatrixDigest = "992086dc374e33bda4bcdf0ba3f8d8bab88c5fab17d1e97b68640c76f1829352"

var scopeTransports = []string{"udp4", "tcp4", "udp6", "tcp6"}

const privacyMatrixDigest = "fd9e38c0a08f8273340dc5b8dfa672889e1775fd92a3631541463d2b1a80e110"

const privateMatrixDigest = "4c51af9986453d063f83c499ed106a12dd0f58cbea3069cf75c5b37a83931a4a"

type scopeCase struct {
	id      string
	want    corpusRow
	observe bool
	outcome string
}

// The access matrix primes the signed opening name from the VPN prefix.
func openingCase(id string) bool {
	return id == "open" || id == "vpn"
}

func loadScopeCases(path string) ([]scopeCase, error) {
	return loadMatrix(path, scopeMatrixDigest)
}

func loadMatrix(path, pin string) ([]scopeCase, error) {
	raw, err := readPinnedFile(path, pin, 4096)
	if err != nil {
		return nil, err
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		return nil, err
	}
	var cases []scopeCase
	for _, row := range rows[1:] {
		want, err := questionRow(row[2], row[3], row[6])
		if err != nil {
			return nil, err
		}
		want.refused = row[4] == "REFUSED"
		want.negative = row[4] == "NXDOMAIN"
		want.authenticated = row[5] == "1"
		if want.authenticated {
			want.originalTTL = referenceOriginalTTL
		}
		if openingCase(row[0]) {
			want.minimumTTL = 1
		}
		if want.negative {
			_, zone, _ := strings.Cut(row[2], ".") // Both missing names are direct children.
			want.denialZone = wireName(zone)
		}
		cases = append(cases, scopeCase{id: row[0], want: want, observe: row[7] == "observe", outcome: row[4]})
	}
	return cases, nil
}

// The scope client uses a fixed ID per matrix row and advertises 1232
// bytes with DO set. Only the rotation control carries a synthetic subnet.
func (c scopeCase) checkClientQuery(tcp bool, query []byte, row int) error {
	w, err := dnsMessage(tcp, query)
	if err != nil {
		return err
	}
	expected := append([]byte{0x58, byte(row), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, c.want.question...)
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	if c.id == "rotated" {
		opt[10] = 11
		opt = append(opt, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2)
	}
	if !bytes.Equal(w, append(expected, opt...)) {
		return errors.New("unexpected scope client query")
	}
	return nil
}

// Match the entire additional section, including the literal root owner.
// The general campaign parser allows other EDNS settings and options.
func (c scopeCase) checkClientOPT(w []byte) error {
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}
	var ede byte
	switch c.outcome {
	case "REFUSED":
		opt[7] = 0
		ede = 18 // Prohibited
	case "SERVFAIL":
		ede = 10 // RRSIGs Missing
	case "STALE":
		ede = 6 // DNSSEC Bogus
	case "EXPIRED":
		ede = 7 // Signature Expired
	}
	if ede != 0 {
		opt[10] = 6
		opt = append(opt, 0, 15, 0, 2, 0, ede)
	}
	if !bytes.Equal(w, opt) {
		return errors.New("unexpected scope client OPT or trailing data")
	}
	return nil
}

// Match the unsigned fixture's client record before name expansion can
// hide changes in case or compression. All suffixes point into the
// uncompressed question at byte 12. The matrix pins each name and zone.
func (c scopeCase) checkUnsignedRecord(w []byte, at int, rr replyRR) error {
	be := binary.BigEndian
	pointer := func(suffix string) []byte {
		return be.AppendUint16(nil, 0xc000|uint16(12+len(c.want.name)-len(suffix)))
	}
	owner := pointer(c.want.name)
	kind, data := c.want.qtype, []byte(c.want.data)
	switch {
	case c.want.negative:
		owner = pointer(c.want.denialZone)
		kind = 6
		data = append([]byte("\x02ns"), owner...)
		data = append(data, "\x0ahostmaster"...)
		data = append(data, owner...)
		for _, field := range []uint32{2026100801, 60, 60, 86400, 0} {
			data = be.AppendUint32(data, field)
		}
	case c.outcome == "CNAME":
		kind = 5
		data = append([]byte("\x06target"), pointer(wireName("public.test."))...)
	case kind == 12:
		data = append([]byte(strings.TrimSuffix(c.want.data, wireName("arpa."))), pointer(wireName("arpa."))...)
	}
	// The ten bytes before RDATA hold type, class, TTL and length.
	if !bytes.Equal(w[at:rr.start-10], owner) || rr.kind != kind || rr.class != 1 ||
		rr.ttl != 0 || !bytes.Equal(w[rr.start:rr.end], data) {
		return errors.New("unexpected unsigned scope record")
	}
	return nil
}

// For ordinary replies, constrain sections that the shared answer and
// signature checker otherwise skips. Filtered replies have their own
// stricter header and CNAME checks and share the OPT check above.
func (c scopeCase) checkClientSections(tcp bool, reply []byte) error {
	w, err := dnsMessage(tcp, reply)
	if err != nil {
		return err
	}
	at := 12 + len(c.want.question)
	if len(w) < at || !bytes.Equal(w[12:at], c.want.question) {
		return errors.New("unexpected scope reply question")
	}
	answers, authority := 1, 0
	switch {
	case c.want.refused:
		answers = 0
	case c.want.negative:
		answers, authority = 0, 1
	case c.want.authenticated:
		answers = 2 // Data and its signature.
	}
	be := binary.BigEndian
	if int(be.Uint16(w[6:])) != answers || int(be.Uint16(w[8:])) != authority {
		return errors.New("unexpected scope answer or authority count")
	}
	if c.want.refused && be.Uint16(w[10:]) == 0 && at == len(w) {
		return nil
	}
	if be.Uint16(w[10:]) != 1 {
		return errors.New("expected a single scope OPT")
	}
	for range answers + authority {
		rr, err := readRR(w, at)
		if err != nil {
			return err
		}
		if !c.want.authenticated {
			if err := c.checkUnsignedRecord(w, at, rr); err != nil {
				return err
			}
		}
		at = rr.end
	}
	return c.checkClientOPT(w[at:])
}

func readScopeMessage(root *os.Root, name string, tcp bool) ([]byte, error) {
	entry, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, errors.New("expected a regular message file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	limit := int64(65535)
	if tcp {
		limit += 2
	}
	if !os.SameFile(entry, info) || info.Size() == 0 || info.Size() > limit {
		return nil, errors.New("expected a nonempty bounded regular message file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() {
		return nil, errors.New("message size changed while reading")
	}
	return data, nil
}

func scopeClients(args []string, out io.Writer, mode string) error {
	var next *referenceTrust
	if mode == "scope-privacy" {
		if len(args) < 8 {
			return errors.New("scope-privacy requires NEXT_ANCHOR NEXT_SHA256 before the client replay arguments")
		}
		var err error
		next, err = loadReferenceTrust(args[0], args[1], args[5], args[6])
		if err != nil {
			return err
		}
		args = args[2:]
	}
	var hostSpan int64
	if len(args) == 8 && args[6] == "--host-span-us" {
		var err error
		hostSpan, err = strconv.ParseInt(args[7], 10, 64)
		if err != nil || hostSpan <= 0 || hostSpan > 1700_000_000 {
			return errors.New("invalid host observation interval")
		}
	} else if len(args) != 6 && (len(args) != 10 || args[6] != "--observations") {
		return errors.New("usage: scope-clients|scope-private|scope-access MATRIX ANCHOR ANCHOR_SHA256 START_UTC END_UTC DIRECTORY [--observations CSV SHA256 CLOCK_ERROR_US | --host-span-us MAX_US]")
	}
	pin, kind := scopeMatrixDigest, "scope_client_messages"
	if mode == "scope-access" {
		pin, kind = transportMatrixDigest, "scope_access_messages"
	} else if mode == "scope-private" {
		pin, kind = privateMatrixDigest, "scope_private_messages"
	} else if next != nil {
		pin, kind = privacyMatrixDigest, "scope_privacy_messages"
	}
	cases, err := loadMatrix(args[0], pin)
	if err != nil {
		return err
	}
	trust, err := loadReferenceTrust(args[1], args[2], args[3], args[4])
	if err != nil {
		return err
	}
	var timing *scopeTiming
	if next != nil && bytes.Equal(next.key, trust.key) {
		return errors.New("rollover requires distinct trust anchors")
	}
	if len(args) == 10 {
		timing, err = loadScopeTiming(args[7], args[8], args[9], trust, cases)
		if err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(args[5])
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	count := 2 * len(cases) * len(scopeTransports)
	fileCount := count
	for _, c := range cases {
		if c.needsAuthority() {
			fileCount += len(scopeTransports)
		}
	}
	entries, err := dir.ReadDir(fileCount + 1)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) != fileCount {
		return errors.New("unexpected scope capture file count")
	}

	digests := map[string]string{}
	authority := map[string]string{}
	for _, transport := range scopeTransports {
		tcp := strings.HasPrefix(transport, "tcp")
		digest := sha256.New()
		for i, c := range cases {
			stem := transport + "-" + c.id
			q, err := readScopeMessage(root, stem+".query", tcp)
			if err != nil {
				return fmt.Errorf("%s query: %w", stem, err)
			}
			if err := c.checkClientQuery(tcp, q, i+1); err != nil {
				return fmt.Errorf("%s query: %w", stem, err)
			}
			r, err := readScopeMessage(root, stem+".reply", tcp)
			if err != nil {
				return fmt.Errorf("%s reply: %w", stem, err)
			}
			if timing != nil {
				lane := timing.Lanes[transport]
				observation := lane.exchanges[i]
				if observation.queryHash != fmt.Sprintf("%x", sha256.Sum256(q)) || observation.replyHash != fmt.Sprintf("%x", sha256.Sum256(r)) {
					return fmt.Errorf("%s: observed message digest mismatch", stem)
				}
				if openingCase(c.id) {
					c.want.minimumTTL = lane.MinimumOpeningTTL
				}
			}
			if hostSpan > 0 && openingCase(c.id) {
				c.want.minimumTTL = hostSpan/1_000_000 + 2
			}
			if c.outcome == "TLSFAIL" {
				err = c.filtered(tcp, q, r)
			} else if c.needsAuthority() {
				upstream, readErr := readScopeMessage(root, stem+".authority", false)
				if readErr != nil {
					return readErr
				}
				source := trust
				if next != nil {
					source = next
				}
				if err := c.authority(upstream, source); err != nil {
					return fmt.Errorf("%s authority: %w", stem, err)
				}
				authority[stem] = fmt.Sprintf("%x", sha256.Sum256(upstream))
				err = c.filtered(tcp, q, r)
			} else {
				if err := c.checkClientSections(tcp, r); err != nil {
					return fmt.Errorf("%s reply: %w", stem, err)
				}
				active := trust
				if next != nil && c.id != "open" && c.id != "overlap" {
					active = next
				}
				err = c.want.checkExchangeReply(tcp, q, r, active, false)
			}
			if err != nil {
				return fmt.Errorf("%s reply: %w", stem, err)
			}
			for _, data := range [][]byte{q, r} {
				digest.Write(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
				digest.Write(data)
			}
		}
		digests[transport] = fmt.Sprintf("%x", digest.Sum(nil))
	}
	receipt := map[string]any{
		"kind": kind, "exchanges_checked": count / 2, "matrix_sha256": pin,
		"anchor_sha256": args[2], "start_utc": args[3], "end_utc": args[4], "wire_sha256": digests,
	}
	if next != nil {
		receipt["next_anchor_sha256"] = next.digest
		receipt["authority_sha256"] = authority
	}
	if mode == "scope-private" {
		receipt["authority_sha256"] = authority
	}
	if hostSpan > 0 {
		receipt["host_span_us"] = hostSpan
		receipt["minimum_opening_ttl_s"] = hostSpan/1_000_000 + 2
	}
	if timing != nil {
		receipt["timing"] = timing
	}
	return json.NewEncoder(out).Encode(receipt)
}

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"path"
	"strconv"
	"strings"

	"github.com/gonz0w/nomvium/internal/records"
)

// Native launch/resource/reload-settlement qualification is deliberately absent.
// This cannot be overridden by configuration, CLI input or a parsed message.
var ErrNativeQualification = errors.New("publisher native launch, resource and reload-settlement qualification unavailable")

const publisherStateLimit = 196608
const publisherWireLimit = 73728
const publisherMagic = "nomvium-publication-state-v1\n"
const publisherChecksum = "nomvium-publication-state-checksum-v1\n"

type publisherPolicy struct {
	Version                    uint8  `json:"v"`
	Principal                  string `json:"principal"`
	Reference                  string `json:"reference"`
	Incarnation                string `json:"incarnation"`
	UID                        uint32 `json:"uid"`
	GID                        uint32 `json:"gid"`
	ManagementPolicy           string `json:"management_policy"`
	ZoneID                     string `json:"zone_id"`
	Zone                       string `json:"zone"`
	NS                         string `json:"ns"`
	RName                      string `json:"rname"`
	NSAddress                  string `json:"ns_address"`
	ZoneFile                   string `json:"zone_file"`
	NSDConfig                  string `json:"nsd_config"`
	ResolverConfig             string `json:"resolver_config"`
	ManagementExecutable       string `json:"management_executable"`
	ManagementExecutableSHA256 string `json:"management_executable_sha256"`
	Profile                    string `json:"profile"`
	Authority4                 string `json:"authority4"`
	Authority6                 string `json:"authority6"`
	Resolver4                  string `json:"resolver4"`
	Resolver6                  string `json:"resolver6"`
	TTL                        uint32 `json:"ttl"`
	Refresh                    uint32 `json:"refresh"`
	Retry                      uint32 `json:"retry"`
	Expire                     uint32 `json:"expire"`
	Minimum                    uint32 `json:"minimum"`
}

// Exact reserialization rejects duplicate/unknown fields, alternate numeric
// spellings, escaped identities, omitted required fields and trailing input.
func publisherJSON(data []byte, limit int, dst any) error {
	if len(data) == 0 || len(data) > limit {
		return ErrInput
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return ErrInput
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(data, canonical) {
		return ErrInput
	}
	return nil
}
func publisherDigest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func digestText(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != strings.Repeat("0", 64)
}
func revisionText(s string) bool {
	return strings.HasPrefix(s, "sha256:") && digestText(strings.TrimPrefix(s, "sha256:"))
}
func publisherDNSName(s string) bool {
	if len(s) < 2 || len(s) > 254 || !strings.HasSuffix(s, ".") {
		return false
	}
	for _, label := range strings.Split(s[:len(s)-1], ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func (p *publisherPolicy) validate() bool {
	if p == nil || p.Version != 1 || !identifier(p.Principal) || !identifier(p.Reference) || !identifier(p.Incarnation) || !identifier(p.ZoneID) || p.UID == 0 || p.GID == 0 {
		return false
	}
	if !digestText(p.ManagementPolicy) || !digestText(p.ManagementExecutableSHA256) || !digestText(p.Profile) || !publisherDNSName(p.Zone) || !publisherDNSName(p.NS) || !publisherDNSName(p.RName) || !strings.HasSuffix(p.NS, "."+p.Zone) {
		return false
	}
	// This profile has exactly one managed file, fixed daemon configurations and
	// executable. A request can select none of them; root policy binds the zone.
	if p.ZoneFile != "/var/nsd/zones/nomvium.zone" || p.NSDConfig != "/var/nsd/etc/nsd.conf" || p.ResolverConfig != "/var/unbound/etc/unbound.conf" || p.ManagementExecutable != "/usr/local/libexec/nomvium-management" || path.Clean(p.ZoneFile) != p.ZoneFile {
		return false
	}
	ns, err := netip.ParseAddr(p.NSAddress)
	if err != nil || !ns.Is4() || ns.String() != p.NSAddress {
		return false
	}
	for i, endpoint := range []string{p.Authority4, p.Authority6, p.Resolver4, p.Resolver6} {
		addr, err := netip.ParseAddrPort(endpoint)
		if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.String() != endpoint || addr.Addr().Zone() != "" || (i%2 == 0) != addr.Addr().Is4() || addr.Addr().Is4In6() {
			return false
		}
	}
	return p.TTL > 0 && p.TTL <= 86400 && p.Refresh > 0 && p.Retry > 0 && p.Expire > p.Refresh && p.Minimum > 0 && p.Minimum <= 86400
}
func parsePublisherPolicy(data []byte) (*publisherPolicy, error) {
	var p publisherPolicy
	if publisherJSON(data, 8192, &p) != nil || !p.validate() {
		return nil, ErrConfiguration
	}
	return &p, nil
}

type publisherRecord struct {
	ID     string `json:"id"`
	ZoneID string `json:"zone_id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	TTL    uint64 `json:"ttl"`
	Owner  struct {
		Kind   string `json:"kind"`
		Source string `json:"source"`
	} `json:"owner"`
}
type publisherCatalog struct {
	Records []publisherRecord `json:"records"`
	Version int               `json:"version"`
	Zones   []struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"zones"`
}

func publisherRows(p *publisherPolicy, d *records.Draft) (*publisherCatalog, error) {
	if d == nil || !p.validate() {
		return nil, ErrInput
	}
	var c publisherCatalog
	if json.Unmarshal(d.Export(), &c) != nil || len(c.Zones) != 1 || c.Zones[0].ID != p.ZoneID || c.Zones[0].Name != p.Zone || c.Zones[0].Kind != "forward" {
		return nil, ErrInput
	}
	for _, r := range c.Records {
		if r.ZoneID != p.ZoneID || (r.Type != "A" && r.Type != "AAAA") || r.Owner.Kind != "manual" || r.Owner.Source != "" || r.Name == p.NS {
			return nil, ErrInput
		}
	}
	return &c, nil
}
func publisherDelta(p *publisherPolicy, before, after *records.Draft) (publisherRecord, error) {
	old, err := publisherRows(p, before)
	if err != nil {
		return publisherRecord{}, err
	}
	next, err := publisherRows(p, after)
	if err != nil {
		return publisherRecord{}, err
	}
	prior := make(map[string]publisherRecord, len(old.Records))
	for _, r := range old.Records {
		prior[r.ID] = r
	}
	changes := 0
	var changed publisherRecord
	for _, r := range next.Records {
		if b, ok := prior[r.ID]; ok {
			delete(prior, r.ID)
			if b == r {
				continue
			}
			// Replacement may change only one existing A record's address.
			same := r
			same.Value = b.Value
			if b.Type != "A" || same != b {
				return publisherRecord{}, ErrInput
			}
		} else if r.Type != "A" {
			return publisherRecord{}, ErrInput
		}
		changes++
		changed = r
	}
	if changes != 1 || len(prior) != 0 {
		return publisherRecord{}, ErrInput
	}
	return changed, nil
}
func publisherZone(p *publisherPolicy, d *records.Draft, serial uint32) ([]byte, error) {
	c, err := publisherRows(p, d)
	if err != nil || serial == 0 {
		return nil, ErrInput
	}
	var out strings.Builder
	out.WriteString("$ORIGIN " + p.Zone + "\n")
	out.WriteString(p.Zone + " " + strconv.FormatUint(uint64(p.TTL), 10) + " IN SOA " + p.NS + " " + p.RName + " (")
	for _, n := range []uint32{serial, p.Refresh, p.Retry, p.Expire, p.Minimum} {
		out.WriteString(" " + strconv.FormatUint(uint64(n), 10))
	}
	out.WriteString(" )\n" + p.Zone + " " + strconv.FormatUint(uint64(p.TTL), 10) + " IN NS " + p.NS + "\n" + p.NS + " " + strconv.FormatUint(uint64(p.TTL), 10) + " IN A " + p.NSAddress + "\n")
	for _, r := range c.Records {
		out.WriteString(r.Name + " " + strconv.FormatUint(r.TTL, 10) + " IN " + r.Type + " " + r.Value + "\n")
	}
	if out.Len() > publisherWireLimit {
		return nil, ErrInput
	}
	return []byte(out.String()), nil
}

type publisherState struct {
	Version              uint8           `json:"v"`
	Phase                string          `json:"phase"`
	Policy               string          `json:"policy"`
	Incarnation          string          `json:"incarnation"`
	Epoch                uint64          `json:"epoch"`
	MaxGeneration        uint64          `json:"max_generation"`
	Serial               uint32          `json:"serial"`
	ReservedSerial       uint32          `json:"reserved_serial"`
	Catalog              json.RawMessage `json:"catalog"`
	ZoneHash             string          `json:"zone_hash"`
	AckGeneration        uint64          `json:"ack_generation"`
	AckReceipt           string          `json:"ack_receipt"`
	Pending              json.RawMessage `json:"pending,omitempty"`
	PendingGeneration    uint64          `json:"pending_generation,omitempty"`
	PendingSerial        uint32          `json:"pending_serial,omitempty"`
	PendingZoneHash      string          `json:"pending_zone_hash,omitempty"`
	PendingReceipt       string          `json:"pending_receipt,omitempty"`
	ManagementGeneration uint64          `json:"management_generation,omitempty"`
	ManagementHash       string          `json:"management_hash,omitempty"`
}

func (s *publisherState) validate(p *publisherPolicy, policyHash string) bool {
	if s.Version != 1 || s.Policy != policyHash || s.Incarnation != p.Incarnation || s.Epoch == 0 || s.Serial == 0 || s.ReservedSerial < s.Serial || !digestText(s.ZoneHash) || s.AckGeneration > s.MaxGeneration {
		return false
	}
	d, err := records.ParseDraft(s.Catalog)
	if err != nil || !bytes.Equal(s.Catalog, d.Export()) {
		return false
	}
	zone, err := publisherZone(p, d, s.Serial)
	if err != nil || publisherDigest(zone) != s.ZoneHash {
		return false
	}
	if (s.AckGeneration == 0) != (s.AckReceipt == "") || s.AckGeneration > 0 && !digestText(s.AckReceipt) {
		return false
	}
	if s.Phase != "Clean" && s.Phase != "Busy" && s.Phase != "Observed" && s.Phase != "Recovery" {
		return false
	}
	if (s.Phase == "Busy" || s.Phase == "Observed") && (s.ManagementGeneration == 0 || !digestText(s.ManagementHash)) {
		return false
	}
	if s.Phase == "Clean" && s.AckGeneration > 0 && (s.ManagementGeneration <= s.AckGeneration || !digestText(s.ManagementHash)) {
		return false
	}
	if len(s.Pending) == 0 {
		return (s.Phase == "Clean" || s.Phase == "Busy" || s.Phase == "Recovery") && s.PendingGeneration == 0 && s.PendingSerial == 0 && s.PendingZoneHash == "" && s.PendingReceipt == "" && (s.ManagementGeneration == 0) == (s.ManagementHash == "") && (s.ManagementHash == "" || digestText(s.ManagementHash))
	}
	if s.Phase == "Clean" || s.PendingGeneration == 0 || s.PendingGeneration != s.MaxGeneration || s.PendingSerial <= s.Serial || s.PendingSerial != s.ReservedSerial || !digestText(s.PendingZoneHash) || s.PendingGeneration <= s.ManagementGeneration || !digestText(s.ManagementHash) {
		return false
	}
	target, err := records.ParseDraft(s.Pending)
	if err != nil || !bytes.Equal(s.Pending, target.Export()) {
		return false
	}
	if _, err = publisherDelta(p, d, target); err != nil {
		return false
	}
	zone, err = publisherZone(p, target, s.PendingSerial)
	return err == nil && publisherDigest(zone) == s.PendingZoneHash && ((s.Phase == "Observed" && digestText(s.PendingReceipt)) || (s.Phase != "Observed" && s.PendingReceipt == ""))
}
func publisherStateBytes(s *publisherState) []byte {
	data, err := json.Marshal(s)
	if err != nil || len(data)+len(publisherMagic)+36 > publisherStateLimit {
		return nil
	}
	out := append([]byte(publisherMagic), binary.BigEndian.AppendUint32(nil, uint32(len(data)))...)
	out = append(out, data...)
	sum := sha256.Sum256(append([]byte(publisherChecksum), out...))
	return append(out, sum[:]...)
}
func parsePublisherState(data []byte, p *publisherPolicy, hash string) (*publisherState, error) {
	offset := len(publisherMagic) + 4
	if len(data) < offset+32 || len(data) > publisherStateLimit || string(data[:len(publisherMagic)]) != publisherMagic || uint64(binary.BigEndian.Uint32(data[len(publisherMagic):offset])) != uint64(len(data)-offset-32) {
		return nil, ErrInput
	}
	sum := sha256.Sum256(append([]byte(publisherChecksum), data[:len(data)-32]...))
	if !bytes.Equal(sum[:], data[len(data)-32:]) {
		return nil, ErrInput
	}
	var s publisherState
	if publisherJSON(data[offset:len(data)-32], publisherStateLimit, &s) != nil || !s.validate(p, hash) {
		return nil, ErrInput
	}
	return &s, nil
}

type publisherMessage struct {
	Version     uint8           `json:"v"`
	Kind        string          `json:"kind"`
	Epoch       uint64          `json:"epoch"`
	Incarnation string          `json:"incarnation"`
	Policy      string          `json:"policy"`
	Generation  uint64          `json:"generation,omitempty"`
	Base        string          `json:"base,omitempty"`
	Ack         string          `json:"ack,omitempty"`
	Target      string          `json:"target,omitempty"`
	Serial      uint32          `json:"serial,omitempty"`
	Receipt     string          `json:"receipt,omitempty"`
	Checkpoint  string          `json:"checkpoint,omitempty"`
	Candidate   json.RawMessage `json:"candidate,omitempty"`
}

func (m *publisherMessage) valid() bool {
	if m.Version != 1 || m.Epoch == 0 || !identifier(m.Incarnation) || !digestText(m.Policy) {
		return false
	}
	switch m.Kind {
	case "Hello":
		return revisionText(m.Base) && m.Generation == 0 && m.Ack == "" && m.Target == "" && m.Serial == 0 && m.Receipt == "" && m.Checkpoint == "" && len(m.Candidate) == 0
	case "Apply":
		d, err := records.ParseDraft(m.Candidate)
		return err == nil && bytes.Equal(m.Candidate, d.Export()) && m.Target == d.Revision() && m.Generation > 0 && revisionText(m.Base) && (m.Ack == "" || revisionText(m.Ack)) && m.Serial == 0 && m.Receipt == "" && m.Checkpoint == ""
	case "Observed":
		return m.Generation > 0 && revisionText(m.Target) && m.Serial > 0 && digestText(m.Receipt) && m.Base == "" && m.Ack == "" && m.Checkpoint == "" && len(m.Candidate) == 0
	case "Complete":
		return m.Generation > 0 && digestText(m.Checkpoint) && m.Base == "" && m.Ack == "" && m.Target == "" && m.Serial == 0 && m.Receipt == "" && len(m.Candidate) == 0
	case "NoApply":
		return m.Generation == 0 && m.Base == "" && m.Ack == "" && m.Target == "" && m.Serial == 0 && m.Receipt == "" && m.Checkpoint == "" && len(m.Candidate) == 0
	}
	return false
}
func publisherRead(r io.Reader) (*publisherMessage, error) {
	// No io.ReadFull: repeated (0,nil) is an error, not an unbounded spin.
	read := func(b []byte) error {
		for len(b) > 0 {
			n, err := r.Read(b)
			if n <= 0 || n > len(b) {
				return ErrInput
			}
			b = b[n:]
			if err != nil && len(b) != 0 {
				return ErrInput
			}
		}
		return nil
	}
	var prefix [4]byte
	if r == nil || read(prefix[:]) != nil {
		return nil, ErrInput
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > publisherWireLimit {
		return nil, ErrInput
	}
	data := make([]byte, int(n))
	if read(data) != nil {
		return nil, ErrInput
	}
	var m publisherMessage
	if publisherJSON(data, publisherWireLimit, &m) != nil || !m.valid() || m.Kind != "Apply" && len(data) > 4096 {
		return nil, ErrInput
	}
	return &m, nil
}
func publisherWrite(w io.Writer, m publisherMessage) error {
	if w == nil || !m.valid() {
		return ErrInput
	}
	data, err := json.Marshal(m)
	if err != nil || len(data) > publisherWireLimit || m.Kind != "Apply" && len(data) > 4096 {
		return ErrInput
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	frame = append(frame, data...)
	n, err := w.Write(frame)
	if err != nil || n != len(frame) {
		return ErrUnavailable
	}
	return nil
}
func publisherPairMatches(m *publisherMessage, s *publisherState) bool {
	return m != nil && m.Epoch == s.Epoch && m.Incarnation == s.Incarnation && m.Policy == s.Policy
}
func publisherCanReserve(s *publisherState, g uint64) bool {
	return s.Phase == "Busy" && len(s.Pending) == 0 && g > s.MaxGeneration && g < math.MaxUint64 && s.ReservedSerial < math.MaxUint32
}

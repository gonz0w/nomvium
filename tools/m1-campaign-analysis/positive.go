// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"time"
)

const referenceOriginalTTL = 3600

type referenceTrust struct {
	key        ed25519.PublicKey
	tag        uint16
	digest     string
	start, end time.Time
}
type positiveReceipt struct {
	Anchor  string    `json:"anchor_sha256"`
	Start   time.Time `json:"start_utc"`
	End     time.Time `json:"end_utc"`
	Replies uint32    `json:"positive_replies_verified"`
	RRsets  uint32    `json:"single_record_rrsets_verified"`
}

func loadReferenceTrust(path, digest, from, through string) (*referenceTrust, error) {
	body, err := readPinnedFile(path, digest, 512)
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(body))
	if len(f) != 8 || strings.Join(f[:7], " ") != "secure.test. 3600 IN DNSKEY 257 3 15" {
		return nil, errors.New("expected the M1 public Ed25519 DNSKEY anchor")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(f[7])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public DNSKEY")
	}
	// RFC 4034 Appendix B, over the DNSKEY RDATA including flags/protocol/algorithm.
	data := append([]byte{1, 1, 3, 15}, key...)
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	tag := uint16(sum + (sum >> 16))

	start, err := utcSecond(from)
	if err != nil {
		return nil, err
	}
	end, err := utcSecond(through)
	if err != nil {
		return nil, err
	}
	if !start.Before(end) || end.Unix()-start.Unix() >= 1<<31 {
		return nil, errors.New("invalid signature verification interval")
	}
	return &referenceTrust{key, tag, digest, start, end}, nil
}

func utcSecond(text string) (time.Time, error) {
	const layout = "2006-01-02T15:04:05Z"
	t, err := time.Parse(layout, text)
	if err != nil || t.Format(layout) != text || t.Unix() < 0 || t.Unix() > math.MaxUint32 {
		return time.Time{}, errors.New("expected a whole UTC second within the reference DNS time epoch")
	}
	return t, nil
}

func (p *referenceTrust) checkWindow(specs []intervalSpec) error {
	var minimum time.Duration
	for _, s := range specs {
		minimum += time.Duration(s.slots-1)*2*time.Millisecond + deadlineUS*time.Microsecond
	}
	if p.end.Sub(p.start) < minimum {
		return errors.New("verification window shorter than scheduled intervals and drains")
	}
	return nil
}

func referenceSignatureEnvelope(data []byte) bool {
	return len(data) == 18+len(referenceApex)+ed25519.SignatureSize && data[2] == 15 && equalWireFold(data[18:len(data)-ed25519.SignatureSize], []byte(referenceApex))
}

// verify receives an envelope already checked against the owner, covered type,
// algorithm, canonical signer and signature size. The answer checker separately
// requires the received single-record RRset to equal these canonical corpus bytes.
func (p *referenceTrust) verify(sig []byte, owner string, kind uint16, data string) error {
	be := binary.BigEndian
	labels := 0
	for i := 0; owner[i] != 0; i += 1 + int(owner[i]) {
		labels++
	}
	if int(sig[3]) != labels || be.Uint32(sig[4:]) != referenceOriginalTTL || be.Uint16(sig[16:]) != p.tag {
		return errors.New("RRSIG labels, original TTL or key tag mismatch")
	}
	exp, inc := int64(be.Uint32(sig[8:])), int64(be.Uint32(sig[12:]))
	if exp <= inc || exp-inc >= 1<<31 || inc > p.start.Unix() || exp < p.end.Unix() {
		return errors.New("RRSIG does not cover the reviewed UTC window")
	}
	msg := append([]byte(nil), sig[:18]...)
	msg = append(msg, referenceApex...)
	msg = append(msg, owner...)
	msg = be.AppendUint16(msg, kind)
	msg = be.AppendUint16(msg, 1)
	msg = be.AppendUint32(msg, referenceOriginalTTL)
	msg = be.AppendUint16(msg, uint16(len(data)))
	msg = append(msg, data...)
	if !ed25519.Verify(p.key, msg, sig[len(sig)-ed25519.SignatureSize:]) {
		return errors.New("invalid Ed25519 reference signature")
	}
	return nil
}

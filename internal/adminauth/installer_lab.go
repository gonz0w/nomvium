// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_installer_lab && !nomvium_publisher

package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

// LabInputs contains no permission to write. The signed installer-only
// member pins the complete second optical sector before the VM is started.
type LabInputs struct {
	Verifier, Policy, Initial []byte
	incarnation               string
}

func ParseLabInputs(raw [2048]byte, pin, instance [32]byte) (LabInputs, bool) {
	var in LabInputs
	if instance == [32]byte{} || sha256.Sum256(raw[:]) != pin || !bytes.Equal(raw[:32], instance[:]) {
		return in, false
	}
	rest := raw[38:]
	for i, out := range []*[]byte{&in.Verifier, &in.Policy, &in.Initial} {
		n := int(binary.BigEndian.Uint16(raw[32+i*2:]))
		if n == 0 || n > len(rest) {
			return LabInputs{}, false
		}
		*out, rest = rest[:n:n], rest[n:]
	}
	if !bytes.Equal(rest, make([]byte, len(rest))) {
		return LabInputs{}, false
	}
	v, err := parseVerifier(in.Verifier)
	if err != nil {
		return LabInputs{}, false
	}
	p, err := parseOwnerPolicy(in.Policy)
	if err != nil || p.principal != v.principal || p.reference != v.policy || p.incarnation != "lab-"+hex.EncodeToString(instance[:12]) {
		return LabInputs{}, false
	}
	draft, err := records.ParseDraft(in.Initial)
	// This experiment admits only the canonical empty assigned-zone seed.
	if err != nil || !bytes.Equal(draft.Export(), in.Initial) || !bytes.Equal(catalogZones(draft), p.zones) || !bytes.HasPrefix(in.Initial, []byte(`{"records":[],`)) {
		return LabInputs{}, false
	}
	in.incarnation = p.incarnation
	return in, true
}

func (in LabInputs) Prepared(raw []byte) bool {
	c, err := ownercheckpoint.Parse(raw)
	if err != nil || in.incarnation == "" {
		return false
	}
	s := c.Summary()
	return s.Phase == ownercheckpoint.Ready && s.Generation == 1 && s.Incarnation == in.incarnation &&
		s.PolicyDigest == sha256.Sum256(in.Policy) && !s.HasAck && !s.HasPending &&
		bytes.Equal(c.IntendedCatalog(), in.Initial) && bytes.Equal(c.Export(), raw)
}

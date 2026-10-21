// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/gonz0w/nomvium/internal/records"
)

func FuzzOwnerReviewPolicy(f *testing.F) {
	f.Add([]byte("nomvium-owner-policy-v1\nprincipal=admin\nreference=policy\nincarnation=owner-a\nzone=lan\thome.arpa.\tforward\n"))
	f.Add([]byte("nomvium-owner-policy-v1\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8193 {
			return
		}
		before := bytes.Clone(data)
		p, err := parseOwnerPolicy(data)
		if !bytes.Equal(before, data) {
			t.Fatal("policy parser mutated input")
		}
		if err != nil {
			if p != nil || err != ErrConfiguration {
				t.Fatal("partial policy/error disclosure")
			}
			return
		}
		if len(data) > 8192 || !identifier(p.principal) || !identifier(p.reference) || !identifier(p.incarnation) || p.digest != sha256.Sum256(data) || len(p.zoneIDs) < 1 || len(p.zoneIDs) > 8 {
			t.Fatal("invalid accepted policy")
		}
		wire := append([]byte(`{"records":[],"version":1,"zones":`), p.zones...)
		wire = append(wire, '}')
		if _, err := records.ParseDraft(wire); err != nil {
			t.Fatal("policy bypassed R-M01 zone rules")
		}
	})
}

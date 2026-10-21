// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"crypto/sha256"
	"strings"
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

func FuzzRecordReviewEnvelope(f *testing.F) {
	f.Add([]byte(`{"incarnation":"owner-a","generation":8,"revision":"sha256:` + strings.Repeat("0", 64) + `","candidate":{"records":[],"version":1,"zones":[{"id":"lan","kind":"forward","name":"home.arpa."}]}}`))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 66561 {
			return
		}
		before := bytes.Clone(data)
		stamp, candidate, status := parseCLIRecordReview(data)
		if !bytes.Equal(before, data) {
			t.Fatal("envelope parser changed input")
		}
		if status != 0 {
			if status != 400 || stamp.Generation != 0 || candidate != nil {
				t.Fatal("partial refused envelope")
			}
			return
		}
		if len(data) > 66560 || len(candidate) > 65536 || !identifier(stamp.Incarnation) || stamp.Generation == 0 || len(stamp.Revision) != 71 {
			t.Fatal("unbounded accepted envelope")
		}
		if len(candidate) > 0 {
			candidate[0] ^= 1
			if !bytes.Equal(before, data) {
				t.Fatal("envelope output aliases input")
			}
		}
	})
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTLSPeerFixtures(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	serial := int64(0)
	issue := func(name string, parent *x509.Certificate, signer ed25519.PrivateKey, from, to time.Time, usage x509.ExtKeyUsage) (*x509.Certificate, ed25519.PrivateKey) {
		t.Helper()
		key, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serial++
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: to, BasicConstraintsValid: true}
		if parent == nil {
			c.IsCA, c.KeyUsage, parent, signer = true, x509.KeyUsageCertSign, c, priv
		} else {
			c.DNSNames, c.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{usage}
		}
		raw, err := x509.CreateCertificate(rand.Reader, c, parent, key, signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return parsed, priv
	}
	from, to := start.Add(-48*time.Hour), end.Add(24*time.Hour)
	const server = x509.ExtKeyUsageServerAuth
	ca, key := issue("fixture CA", nil, nil, from, to, server)
	other, otherKey := issue("second CA", nil, nil, from, to, server)
	valid, _ := issue(tlsPeerName, ca, key, from, to, server)
	wrongName, _ := issue(tlsOtherName, ca, key, from, to, server)
	wrongCA, _ := issue(tlsPeerName, other, otherKey, from, to, server)
	expired, _ := issue(tlsPeerName, ca, key, from, start.Add(-time.Second), server)
	baseline := map[string]*x509.Certificate{"trusted-ca": ca, "alternate-ca": other, "valid": valid, "wrong-name": wrongName, "wrong-ca": wrongCA, "expired": expired}
	lateExpiry, _ := issue(tlsPeerName, ca, key, from, end.Add(-time.Second), server)
	future, _ := issue(tlsPeerName, ca, key, end, to, server)
	badExpired, _ := issue(tlsOtherName, ca, key, from, expired.NotAfter, server)
	clientOnly, _ := issue(tlsPeerName, other, otherKey, from, to, x509.ExtKeyUsageClientAuth)
	for _, tc := range []struct {
		name, replace string
		der           []byte
	}{
		{"valid handoff", "", nil},
		{"wrong name also trusted for intended name", "wrong-name", valid.Raw},
		{"wrong name has unknown issuer", "wrong-name", wrongCA.Raw},
		{"wrong issuer accepted", "wrong-ca", valid.Raw},
		{"wrong issuer also lacks server usage", "wrong-ca", clientOnly.Raw},
		{"expired peer also has wrong name", "expired", badExpired.Raw},
		{"future peer passed as expired", "expired", future.Raw},
		{"valid expires within window", "valid", lateExpiry.Raw},
		{"root used as peer", "valid", ca.Raw},
		{"reused CA", "alternate-ca", ca.Raw},
		{"substituted pinned CA", "trusted-ca", other.Raw},
		{"trailing data", "wrong-name", append(bytes.Clone(wrongName.Raw), 0)},
		{"oversized certificate", "valid", make([]byte, (16<<10)+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			want := map[string]string{}
			for name, cert := range baseline {
				raw := cert.Raw
				if name == tc.replace {
					raw = tc.der
				}
				if err := os.WriteFile(filepath.Join(dir, name+".der"), raw, 0600); err != nil {
					t.Fatal(err)
				}
				want[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
			}
			var out bytes.Buffer
			err := run([]string{"tls-peer-fixtures", dir, fmt.Sprintf("%x", sha256.Sum256(ca.Raw)), start.Format(time.RFC3339), end.Format(time.RFC3339)}, &out)
			if tc.replace != "" {
				if err == nil || out.Len() != 0 {
					t.Fatalf("expected failure without receipt, got %v, %s", err, &out)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var receipt struct {
				Kind   string
				Name   string            `json:"dns_name"`
				Start  time.Time         `json:"start_utc"`
				End    time.Time         `json:"end_utc"`
				Hashes map[string]string `json:"der_sha256"`
			}
			if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
				t.Fatal(err)
			}
			if receipt.Kind != "tls_peer_fixtures" || receipt.Name != tlsPeerName || !receipt.Start.Equal(start) || !receipt.End.Equal(end) || len(receipt.Hashes) != len(want) {
				t.Fatalf("unexpected receipt %s", &out)
			}
			for name, hash := range want {
				if receipt.Hashes[name] != hash {
					t.Fatalf("wrong %s digest", name)
				}
			}
		})
	}
}

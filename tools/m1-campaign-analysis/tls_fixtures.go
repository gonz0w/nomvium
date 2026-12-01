// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

const tlsPeerName = "upstream.test"
const tlsOtherName = "other.test"

// Each fixture leaf chains directly to one explicitly supplied root.
func fixturePool(cert *x509.Certificate) (*x509.CertPool, error) {
	if !cert.IsCA || !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
		return nil, errors.New("expected a self-signed fixture CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

func verifyFixturePeer(leaf *x509.Certificate, roots *x509.CertPool, name string, at time.Time) error {
	if leaf.IsCA {
		return errors.New("expected a peer leaf certificate")
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: name, CurrentTime: at, Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func tlsPeerFixtures(args []string, out io.Writer) error {
	if len(args) != 4 {
		return errors.New("usage: tls-peer-fixtures DIRECTORY TRUSTED_CA_SHA256 START_UTC END_UTC")
	}
	start, err := utcSecond(args[2])
	if err != nil {
		return err
	}
	end, err := utcSecond(args[3])
	if err != nil || !end.After(start) {
		return errors.New("expected a later end UTC second")
	}
	certs := make(map[string]*x509.Certificate)
	hashes := make(map[string]string)
	for _, name := range []string{"trusted-ca", "alternate-ca", "valid", "wrong-name", "wrong-ca", "expired"} {
		raw, err := readBoundedFile(filepath.Join(args[0], name+".der"), 16<<10)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		certs[name], err = x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		hashes[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	if hashes["trusted-ca"] != args[1] {
		return errors.New("trusted fixture CA digest mismatch")
	}
	trusted, err := fixturePool(certs["trusted-ca"])
	if err != nil {
		return err
	}
	alternate, err := fixturePool(certs["alternate-ca"])
	if err != nil {
		return err
	}
	if bytes.Equal(certs["trusted-ca"].RawSubjectPublicKeyInfo, certs["alternate-ca"].RawSubjectPublicKeyInfo) {
		return errors.New("fixture CA keys must be distinct")
	}

	expired := certs["expired"]
	if !expired.NotAfter.Before(start) {
		return errors.New("expired peer must expire before the window opens")
	}
	if err := verifyFixturePeer(expired, trusted, tlsPeerName, expired.NotAfter); err != nil {
		return fmt.Errorf("expired peer at last valid second: %w", err)
	}
	for _, at := range []time.Time{start, end} {
		for _, control := range []struct {
			leaf  string
			roots *x509.CertPool
			name  string
		}{
			{"valid", trusted, tlsPeerName},
			{"wrong-name", trusted, tlsOtherName},
			{"wrong-ca", alternate, tlsPeerName},
		} {
			if err := verifyFixturePeer(certs[control.leaf], control.roots, control.name, at); err != nil {
				return fmt.Errorf("%s positive control at %s: %w", control.leaf, at, err)
			}
		}
		var nameError x509.HostnameError
		if err := verifyFixturePeer(certs["wrong-name"], trusted, tlsPeerName, at); !errors.As(err, &nameError) {
			return errors.New("wrong-name peer must fail hostname verification")
		}
		var authorityError x509.UnknownAuthorityError
		if err := verifyFixturePeer(certs["wrong-ca"], trusted, tlsPeerName, at); !errors.As(err, &authorityError) {
			return errors.New("wrong-ca peer must fail issuer verification")
		}
		var validityError x509.CertificateInvalidError
		if err := verifyFixturePeer(expired, trusted, tlsPeerName, at); !errors.As(err, &validityError) || validityError.Reason != x509.Expired || !expired.Equal(validityError.Cert) {
			return errors.New("expired peer must fail leaf validity verification")
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"kind": "tls_peer_fixtures", "dns_name": tlsPeerName, "start_utc": start, "end_utc": end, "der_sha256": hashes,
	})
}

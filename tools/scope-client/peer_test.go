// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

// Keep the TLS exchange in memory while exposing distinct socket endpoints.
type fixtureConn struct {
	net.Conn
	port int
}

func (fixtureConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 58, 3, 2), Port: 18530}
}

func (c fixtureConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 58, 3, 1), Port: c.port}
}

func TestPeerHandshakeEvidence(t *testing.T) {
	now := time.Now()
	ders, raw, err := certificates(now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParseECPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(ders["trusted-ca"])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	client := &tls.Config{
		RootCAs: roots, ServerName: "upstream.test", MinVersion: tls.VersionTLS13,
		ClientSessionCache: tls.NewLRUClientSessionCache(2),
		Time:               func() time.Time { return now },
	}
	for i, mode := range []string{"valid", "valid", "wrong-name", "expired", "wrong-ca", "no-sni", "other-sni", "valid"} {
		t.Run(mode, func(t *testing.T) {
			var log bytes.Buffer
			der := ders[mode]
			config := client.Clone()
			sni := "expected"
			if mode == "no-sni" {
				sni = "absent"
				// IP literals omit SNI. Keep verification enabled and expect a name failure.
				config.ServerName = "192.0.2.1"
				der = ders["valid"]
			} else if mode == "other-sni" {
				sni = "other"
				config.ServerName = "other.test"
				der = ders["valid"]
			}
			cfg := peerConfig(der, key, &log)
			if !cfg.SessionTicketsDisabled {
				t.Fatal("tickets enabled")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			if err := b.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- peerHandshake(tls.Server(fixtureConn{a, 31000 + i}, cfg), &log) }()
			c := tls.Client(b, config)
			clientErr := c.Handshake()
			serverErr := <-done
			want := fmt.Sprintf("ACCEPT 10.58.3.1:%d 10.58.3.2:18530\nSELECT %x sni=%s\n", 31000+i, sha256.Sum256(der), sni)
			if mode == "valid" {
				if clientErr != nil || serverErr != nil {
					t.Fatalf("client %v server %v", clientErr, serverErr)
				}
				state := c.ConnectionState()
				if state.DidResume || !bytes.Equal(state.PeerCertificates[0].Raw, der) {
					t.Fatal("unexpected peer")
				}
				want += "HANDSHAKE 0304 resumed=false\n"
			} else {
				var failure *tls.CertificateVerificationError
				if !errors.As(clientErr, &failure) || serverErr == nil {
					t.Fatalf("expected certificate rejection, client %v server %v", clientErr, serverErr)
				}
			}
			if log.String() != want {
				t.Fatalf("unexpected transcript %q", log.String())
			}
		})
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"
)

// Only public DER leaves the upstream snapshot. One disposable server key
// keeps the certificate substitution independent of the DNS backend.
func certificates(now time.Time) (map[string][]byte, []byte, error) {
	certs := map[string][]byte{}
	leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	for i, issuer := range []string{"trusted-ca", "alternate-ca"} {
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		ca := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: issuer},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour),
		}
		certs[issuer], err = x509.CreateCertificate(rand.Reader, ca, ca, &signer.PublicKey, signer)
		if err != nil {
			return nil, nil, err
		}
		for j, id := range []string{"valid", "wrong-name", "expired", "wrong-ca"} {
			if (i == 1) != (id == "wrong-ca") {
				continue
			}
			name := "upstream.test"
			if id == "wrong-name" {
				name = "other.test"
			}
			end := now.Add(24 * time.Hour)
			if id == "expired" {
				end = now.Add(-time.Hour)
			}
			c := &x509.Certificate{
				SerialNumber: big.NewInt(int64(j + 10)), DNSNames: []string{name},
				NotBefore: now.Add(-24 * time.Hour), NotAfter: end,
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			certs[id], err = x509.CreateCertificate(rand.Reader, c, ca, &leaf.PublicKey, signer)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	key, err := x509.MarshalECPrivateKey(leaf)
	return certs, key, err
}

func peer(mode string) error {
	if mode == "prepare" {
		certs, key, err := certificates(time.Now())
		if err != nil {
			return err
		}
		if err = os.Mkdir("/var/peer", 0700); err != nil {
			return err
		}
		for id, der := range certs {
			if err = os.WriteFile("/var/peer/"+id, der, 0600); err != nil {
				return err
			}
			fmt.Println("DER", id, base64.StdEncoding.EncodeToString(der))
		}
		return os.WriteFile("/var/peer/key", key, 0600)
	}
	switch mode {
	case "valid", "wrong-ca", "wrong-name", "expired":
	default:
		return errors.New("unknown peer")
	}
	der, err := os.ReadFile("/var/peer/" + mode)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile("/var/peer/key")
	if err != nil {
		return err
	}
	key, err := x509.ParseECPrivateKey(raw)
	if err != nil {
		return err
	}
	cfg := peerConfig(der, key, os.Stdout)
	listener, err := net.Listen("tcp4", "10.58.3.2:18530")
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Printf("READY %x\n", sha256.Sum256(der))
	for range 64 {
		raw, err := listener.Accept()
		if err != nil {
			return err
		}
		conn := tls.Server(raw, cfg)
		err = serveTLS(conn)
		raw.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Println("END", err)
		}
	}
	return errors.New("connection limit")
}

func peerConfig(der []byte, key *ecdsa.PrivateKey, log io.Writer) *tls.Config {
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		// Leave Certificates empty so selection is recorded even without SNI.
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Never print arbitrary client-supplied names into the console.
			sni := "other"
			switch hello.ServerName {
			case "upstream.test":
				sni = "expected"
			case "":
				sni = "absent"
			}
			if _, err := fmt.Fprintf(log, "SELECT %x sni=%s\n", sha256.Sum256(leaf.Certificate[0]), sni); err != nil {
				return nil, err
			}
			return leaf, nil
		},
	}
}

func peerHandshake(conn *tls.Conn, log io.Writer) error {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(log, "ACCEPT", conn.RemoteAddr(), conn.LocalAddr()); err != nil {
		return err
	}
	if err := conn.Handshake(); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if _, err := fmt.Fprintf(log, "HANDSHAKE %04x resumed=%t\n", state.Version, state.DidResume); err != nil {
		return err
	}
	if state.DidResume {
		return errors.New("unexpected session resumption")
	}
	return nil
}

func serveTLS(conn *tls.Conn) error {
	if err := peerHandshake(conn, os.Stdout); err != nil {
		return err
	}
	for range 16 {
		var size uint16
		if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
			return err
		}
		fmt.Println("FRAME", size)
		if size < 12 || size > 1232 {
			return errors.New("invalid question size")
		}
		q := make([]byte, size)
		if _, err := io.ReadFull(conn, q); err != nil {
			return err
		}
		fmt.Println("DNS", base64.StdEncoding.EncodeToString(q))
		reply, err := authorityReply(q)
		if err != nil {
			return err
		}
		if _, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)); err != nil {
			return err
		}
	}
	return errors.New("query limit")
}

func authorityReply(q []byte) ([]byte, error) {
	backend, err := net.DialTimeout("udp4", "10.58.3.2:15454", time.Second)
	if err != nil {
		return nil, err
	}
	defer backend.Close()
	if err = backend.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, err
	}
	if _, err = backend.Write(q); err != nil {
		return nil, err
	}
	answer := make([]byte, 4096)
	n, err := backend.Read(answer)
	return answer[:n], err
}

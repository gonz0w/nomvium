// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math"
	"time"
)

const (
	preloginDomain     = "nomvium-admin-prelogin-v1\n"
	preloginCSRFDomain = "nomvium-admin-prelogin-csrf-v1\n"
	preloginLife       = int64(5 * time.Minute)
)

type preloginToken struct {
	issued     int64
	nonce, mac [32]byte
}

func preloginDigest(epoch [32]byte, domain string, issued int64, nonce [32]byte) [32]byte {
	h := hmac.New(sha256.New, epoch[:])
	h.Write([]byte(domain))
	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(issued))
	h.Write(stamp[:])
	h.Write(nonce[:])
	var result [32]byte
	h.Sum(result[:0])
	return result
}

func preloginValues(epoch [32]byte, issued int64, nonce [32]byte) (string, string) {
	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(issued))
	mac := preloginDigest(epoch, preloginDomain, issued, nonce)
	csrf := preloginDigest(epoch, preloginCSRFDomain, issued, nonce)
	return "1." + hex.EncodeToString(stamp[:]) + "." + base64.RawURLEncoding.EncodeToString(nonce[:]) + "." + base64.RawURLEncoding.EncodeToString(mac[:]), base64.RawURLEncoding.EncodeToString(csrf[:])
}

func parsePrelogin(value string) (preloginToken, error) {
	var result preloginToken
	if len(value) != 106 || value[0] != '1' || value[1] != '.' || value[18] != '.' || value[62] != '.' {
		return result, ErrInput
	}
	for i := 2; i < 18; i++ {
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return result, ErrInput
		}
	}
	var stamp [8]byte
	if _, err := hex.Decode(stamp[:], []byte(value[2:18])); err != nil {
		return result, ErrInput
	}
	rawTime := binary.BigEndian.Uint64(stamp[:])
	if rawTime > math.MaxInt64 {
		return result, ErrInput
	}
	nonce, err := decode(value[19:62])
	if err != nil {
		return result, ErrInput
	}
	mac, err := decode(value[63:])
	if err != nil {
		return result, ErrInput
	}
	return preloginToken{int64(rawTime), nonce, mac}, nil
}

func (m *Manager) verifyPrelogin(token preloginToken, csrf string) int {
	raw, err := decode(csrf)
	if err != nil {
		return 400
	}
	s := m.state
	s.mu.Lock()
	if err := s.sample(); err != nil {
		s.mu.Unlock()
		return 503
	}
	now, epoch := s.last, s.epoch
	s.mu.Unlock()
	if token.issued > now || now-token.issued >= preloginLife {
		return 403
	}
	mac := preloginDigest(epoch, preloginDomain, token.issued, token.nonce)
	expected := preloginDigest(epoch, preloginCSRFDomain, token.issued, token.nonce)
	macOK := subtle.ConstantTimeCompare(token.mac[:], mac[:])
	csrfOK := subtle.ConstantTimeCompare(raw[:], expected[:])
	if macOK&csrfOK != 1 {
		return 403
	}
	return 0
}

func (m *Manager) admitPrelogin(issued int64) int {
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return 503
	}
	if s.last-issued >= preloginLife {
		return 503
	}
	return 0
}

func encodeHTTPToken(raw [32]byte) string { return base64.RawURLEncoding.EncodeToString(raw[:]) }

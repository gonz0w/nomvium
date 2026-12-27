// SPDX-License-Identifier: BSD-3-Clause
package installbinding

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"sync/atomic"
)

// Bind the independent controller to this launch before accepting any
// console key. The host gets endpoint from the original measured parent,
// never from the consumer's request. This is a lab extension, not G/T/C.
func launchMessage(a Assignment, endpoint, nonce Digest, controller ed25519.PublicKey) []byte {
	m, ok := a.message(nonce)
	if !ok || endpoint == (Digest{}) || len(controller) != ed25519.PublicKeySize || Digest(controller) == (Digest{}) {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("nomvium/bootweave/launch-lab/1\x00"))
	h.Write(m)
	h.Write(endpoint[:])
	h.Write(controller)
	return h.Sum(nil)
}

// LaunchIssuer lives in a private host process from before media assembly.
// The public key is pinned in the measured consumer before boot.
func LaunchIssuer() (ed25519.PublicKey, func(Assignment, Digest, Digest, ed25519.PublicKey) []byte) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil
	}
	var spent atomic.Bool
	return pub, func(a Assignment, endpoint, nonce Digest, controller ed25519.PublicKey) []byte {
		if !spent.CompareAndSwap(false, true) {
			return nil
		}
		defer clear(priv)
		m := launchMessage(a, endpoint, nonce, controller)
		if m == nil {
			return nil
		}
		return ed25519.Sign(priv, m)
	}
}

func LaunchChallenge(pin ed25519.PublicKey, a Assignment, endpoint Digest) (Digest, func(ed25519.PublicKey, []byte) bool) {
	if len(pin) != ed25519.PublicKeySize || Digest(pin) == (Digest{}) || endpoint == (Digest{}) {
		return Digest{}, nil
	}
	key := append(ed25519.PublicKey(nil), pin...)
	var n Digest
	rand.Read(n[:])
	var spent atomic.Bool
	return n, func(controller ed25519.PublicKey, proof []byte) bool {
		if !spent.CompareAndSwap(false, true) {
			return false
		}
		m := launchMessage(a, endpoint, n, controller)
		return m != nil && len(proof) == ed25519.SignatureSize && ed25519.Verify(key, m, proof)
	}
}

// SPDX-License-Identifier: BSD-3-Clause
// Package installbinding binds a one-shot consumer challenge to independently
// measured installation inputs. It cannot establish launch custody.
package installbinding

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sync/atomic"
)

type Digest = [sha256.Size]byte

type Assignment struct {
	Instance, Kernel, Setup, Launcher, Catalog, RPZ Digest
	Device, Inode                                   uint64
}

func (a Assignment) message(nonce Digest) ([]byte, bool) {
	if a.Device == 0 || a.Inode == 0 {
		return nil, false
	}
	h := sha256.New()
	h.Write([]byte("nomvium/bootweave/filter-lab/1\x00"))
	for _, d := range [...]Digest{a.Instance, a.Kernel, a.Setup, a.Launcher, a.Catalog, a.RPZ, nonce} {
		if d == (Digest{}) {
			return nil, false
		}
		h.Write(d[:])
	}
	h.Write(binary.BigEndian.AppendUint64(nil, a.Device))
	h.Write(binary.BigEndian.AppendUint64(nil, a.Inode))
	return h.Sum(nil), true
}

// Start belongs to the original endpoint owner, never the site medium.
// Return a single-use verification closure that captures immutable inputs.
func Start(pin ed25519.PublicKey, a Assignment) (Digest, func([]byte) bool) {
	var nonce Digest
	if len(pin) != ed25519.PublicKeySize {
		return nonce, nil
	}
	rand.Read(nonce[:])
	msg, ok := a.message(nonce)
	if !ok {
		return Digest{}, nil
	}
	key := append(ed25519.PublicKey(nil), pin...)
	var consumed atomic.Bool
	return nonce, func(sig []byte) bool {
		return consumed.CompareAndSwap(false, true) && len(sig) == ed25519.SignatureSize && ed25519.Verify(key, msg, sig)
	}
}

// Issuer runs in the original host producer. Consume even malformed attempts.
func Issuer(a Assignment) (ed25519.PublicKey, func(Digest) []byte) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil
	}
	var consumed atomic.Bool
	return pub, func(nonce Digest) []byte {
		if !consumed.CompareAndSwap(false, true) {
			return nil
		}
		defer clear(priv)
		msg, ok := a.message(nonce)
		if !ok {
			return nil
		}
		return ed25519.Sign(priv, msg)
	}
}

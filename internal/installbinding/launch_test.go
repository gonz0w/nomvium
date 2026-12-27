// SPDX-License-Identifier: BSD-3-Clause
package installbinding

import (
	"crypto/ed25519"
	"testing"
)

func TestLaunchBoundOnce(t *testing.T) {
	for _, fault := range []string{"ok", "endpoint", "target", "instance", "setup", "controller", "nonce", "pin", "empty", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			a := assignment()
			peer := Digest{10}
			pin, issue := LaunchIssuer()
			controller, _, _ := ed25519.GenerateKey(nil)
			other := a
			link := peer
			switch fault {
			case "endpoint":
				link[2]++
			case "target":
				other.Device++
			case "instance":
				other.Instance[2]++
			case "setup":
				other.Setup[2]++
			case "pin":
				pin[0]++
			case "empty":
				link = Digest{}
			}
			nonce, check := LaunchChallenge(pin, a, peer)
			if fault == "nonce" {
				nonce[0]++
			}
			proof := issue(other, link, nonce, controller)
			if fault == "controller" {
				controller[2]++
			}
			if fault == "malformed" {
				proof = append(proof, 1)
			}
			if check(controller, proof) != (fault == "ok") || check(controller, proof) || issue(a, peer, nonce, controller) != nil {
				t.Fatal("launch decision or replay")
			}
			_, again := LaunchChallenge(pin, a, peer)
			if again(controller, proof) {
				t.Fatal("proof survived a new consumer")
			}
		})
	}
}

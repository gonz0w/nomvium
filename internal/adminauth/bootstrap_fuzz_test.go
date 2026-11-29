// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"encoding/base64"
	"testing"
)

func FuzzBootstrap(f *testing.F) {
	fixture := bootstrapLiterals(f)
	f.Add(literalBytes(fixture.Configurations["valid"].Bytes))
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4097 {
			return
		}
		config, err := parseVerifier(data)
		if err != nil {
			if err != ErrConfiguration || config != (bootstrapConfig{}) {
				t.Fatal("partial/nonfixed parser refusal")
			}
		} else {
			copyInput := append([]byte(nil), data...)
			detached, e := parseVerifier(copyInput)
			if e != nil {
				t.Fatal("inconsistent bounded parse")
			}
			for i := range copyInput {
				copyInput[i] ^= 255
			}
			if detached != config {
				t.Fatal("parsed configuration aliases input")
			}
		}
		var owner bootstrapState
		var terminal uint32
		var shared *Manager
		var active *bootstrapFilesFake
		for i, value := range data {
			if i == 32 {
				break
			}
			var b *Bootstrap
			var e error
			switch value % 6 {
			case 0, 1, 2:
				name := "valid"
				if value%6 == 1 {
					name = "configuration-wrong-magic"
				}
				if value%6 == 2 {
					name = "factory-error"
				}
				files := newBootstrapFiles(fixture, fixture.LoaderCases[name].Input)
				b, e = files.start(&owner)
				if b != nil {
					active = files
				}
			case 3:
				b, e = owner.current()
			case 4:
				b, e = owner.current()
				if b != nil {
					m, policy := b.Authentication(), b.PolicyReference()
					copyHandle := *b
					*b = Bootstrap{}
					b, e = owner.current()
					if b == nil || b.Authentication() != m || copyHandle.Authentication() != m || b.PolicyReference() != policy {
						t.Fatal("wrapper mutation changed shared startup")
					}
				}
			case 5:
				b, e = owner.current()
				if b != nil && active != nil {
					active.clockFailure.Store(true)
					public := publicPattern("zero")
					if _, err := b.Authentication().Lookup(Browser, base64.RawURLEncoding.EncodeToString(public[:])); err != ErrUnavailable {
						t.Fatal("clock poison was not retained")
					}
				}
			}
			if e != nil && b != nil {
				t.Fatal("error returned a bootstrap")
			}
			if b != nil {
				if b.Authentication() == nil {
					t.Fatal("ready bootstrap has no manager")
				}
				if shared != nil && shared != b.Authentication() {
					t.Fatal("initializer replaced shared manager")
				}
				shared = b.Authentication()
			}
			phase := owner.phase.Load()
			if terminal != 0 && phase != terminal {
				t.Fatal("terminal startup phase changed")
			}
			if phase == bootstrapReady || phase == bootstrapFailed {
				terminal = phase
			}
		}
	})
}

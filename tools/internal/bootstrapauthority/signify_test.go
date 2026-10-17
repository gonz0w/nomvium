// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

func signifyTestInputs(t *testing.T, body []byte) ([]byte, []byte) {
	t.Helper()
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id := make([]byte, 8)
	if _, e = rand.Read(id); e != nil {
		t.Fatal(e)
	}
	encode := func(raw []byte) []byte {
		return []byte("untrusted comment: synthetic ephemeral test key\n" + base64.StdEncoding.EncodeToString(raw) + "\n")
	}
	key := encode(append(append([]byte("Ed"), id...), public...))
	signed := append(encode(append(append([]byte("Ed"), id...), ed25519.Sign(private, body)...)), body...)
	return key, signed
}
func TestBootstrapSignifyAuthentication(t *testing.T) {
	body := []byte("binary\x00body\r\nretains original bytes\n")
	key, signed := signifyTestInputs(t, body)
	got, e := VerifySignify(key, signed)
	if e != nil || !bytes.Equal(got, body) {
		t.Fatal("original body authentication", e)
	}
	got[0] = 'x'
	again, e := VerifySignify(key, signed)
	if e != nil || !bytes.Equal(again, body) {
		t.Fatal("body aliases original")
	}
	mutateSignature := func(b []byte) []byte {
		_, rest, _ := bytes.Cut(b, []byte{'\n'})
		line, _, _ := bytes.Cut(rest, []byte{'\n'})
		raw, e := base64.StdEncoding.Strict().DecodeString(string(line))
		if e != nil || len(raw) != 2+8+ed25519.SignatureSize {
			t.Fatal("invalid original signature fixture", e)
		}
		// Keep the algorithm/key ID and canonical encoding intact. Flip a real
		// signature bit; replacing a random base64 character with 'A' can be a no-op.
		raw[2+8] ^= 1
		copy(line, base64.StdEncoding.EncodeToString(raw))
		return b
	}
	for name, change := range map[string]func([]byte) []byte{
		"body":      func(b []byte) []byte { b[len(b)-2] ^= 1; return b },
		"signature": mutateSignature,
		"leading":   func(b []byte) []byte { return append([]byte{'x'}, b...) },
		"crlf":      func(b []byte) []byte { return bytes.Replace(b, []byte{'\n'}, []byte{'\r', '\n'}, 1) },
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
		"extra":     func(b []byte) []byte { return append(b, '\n') },
		"oversize":  func(b []byte) []byte { return bytes.Repeat([]byte{'x'}, bootstrapSignedMax+1) },
	} {
		t.Run(name, func(t *testing.T) {
			tampered := change(bytes.Clone(signed))
			if bytes.Equal(tampered, signed) {
				t.Fatal("tamper fixture did not change original input")
			}
			if _, e := VerifySignify(key, tampered); e == nil {
				t.Fatal("tampered signed input accepted")
			}
		})
	}
	wrong, _ := signifyTestInputs(t, body)
	if _, e := VerifySignify(wrong, signed); e == nil {
		t.Fatal("wrong key accepted")
	}
	if _, e := VerifySignify(append(bytes.Clone(key), '\n'), signed); e == nil {
		t.Fatal("key trailing content")
	}
	// The unsigned comment is deliberately not key selection or signed content.
	changed := bytes.Replace(signed, []byte("synthetic ephemeral test key"), []byte("../../untrusted-key.pub"), 1)
	if got, e := VerifySignify(key, changed); e != nil || !bytes.Equal(got, body) {
		t.Fatal("comment selected a key", e)
	}
}
func TestBootstrapChecksumsExactNames(t *testing.T) {
	line := fmt.Sprintf("SHA256 (cc) = %064x\n", 1)
	m, e := Checksums([]byte(line))
	if e != nil || len(m) != 1 || m["cc"][31] != 1 {
		t.Fatal("valid manifest", e)
	}
	for _, body := range []string{"", line + line, line[:len(line)-1], "\n" + line, fmt.Sprintf("SHA256 (../cc) = %064x\n", 1), fmt.Sprintf("SHA256 (cc/clang) = %064x\n", 1), fmt.Sprintf("SHA256 (cc\t) = %064x\n", 1), "SHA256 (cc) = " + string(bytes.Repeat([]byte{'A'}, 64)) + "\n", "SHA256 (cc) = +1\n"} {
		if _, e := Checksums([]byte(body)); e == nil {
			t.Fatalf("invalid manifest %q", body)
		}
	}
}
func FuzzBootstrapSignify(f *testing.F) {
	f.Add([]byte("untrusted comment: test\nRWQ=\nbody\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _ = bootstrapSignifyHeader(b, 74); _, _ = Checksums(b) })
}

// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const bootstrapSignedMax = 16 << 20

// The release's usr.bin/signify/signify.c defines Ed + 8-byte key identity +
// public key/signature, and verifies the exact embedded body. This strict subset
// uses Go's standard Ed25519 implementation; comments never select a key/path.
// Authenticating the installed key, owned inputs, source and runtime is separate.
func bootstrapSignifyHeader(data []byte, size int) (raw, body []byte, err error) {
	if (size != 42 && size != 74) || len(data) == 0 || len(data) > bootstrapSignedMax {
		return nil, nil, errors.New("signed input bound")
	}
	first, rest, ok := bytes.Cut(data, []byte{'\n'})
	if !ok || len(first) < 19 || len(first) > 1024 || !bytes.HasPrefix(first, []byte("untrusted comment: ")) {
		return nil, nil, errors.New("signify comment framing")
	}
	for _, c := range first {
		if c < 32 || c > 126 {
			return nil, nil, errors.New("signify comment byte")
		}
	}
	line, body, ok := bytes.Cut(rest, []byte{'\n'})
	if !ok || len(line) != base64.StdEncoding.EncodedLen(size) {
		return nil, nil, errors.New("signify base64 framing")
	}
	raw, err = base64.StdEncoding.Strict().DecodeString(string(line))
	if err != nil || len(raw) != size || base64.StdEncoding.EncodeToString(raw) != string(line) || !bytes.Equal(raw[:2], []byte("Ed")) {
		return nil, nil, errors.New("signify algorithm/encoding")
	}
	return raw, body, nil
}
func VerifySignify(key, signed []byte) ([]byte, error) {
	public, tail, e := bootstrapSignifyHeader(key, 2+8+ed25519.PublicKeySize)
	if e != nil || len(tail) != 0 {
		return nil, errors.New("invalid fixed signify public key")
	}
	signature, body, e := bootstrapSignifyHeader(signed, 2+8+ed25519.SignatureSize)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(public[2:10], signature[2:10]) || !ed25519.Verify(ed25519.PublicKey(public[10:]), body, signature[10:]) {
		return nil, errors.New("signify signature/key identity")
	}
	return bytes.Clone(body), nil
}

// Signed manifest names are a bounded flat set. No path, duplicate, unknown
// digest syntax, partial line or selected-name substring may grant authority.
func Checksums(body []byte) (map[string][32]byte, error) {
	if len(body) == 0 || len(body) > 64<<10 || body[len(body)-1] != '\n' || bytes.Count(body, []byte{'\n'}) > 128 {
		return nil, errors.New("checksum manifest bound")
	}
	result := make(map[string][32]byte)
	for _, line := range strings.Split(string(body[:len(body)-1]), "\n") {
		if !strings.HasPrefix(line, "SHA256 (") {
			return nil, errors.New("checksum manifest prefix")
		}
		name, text, ok := strings.Cut(line[8:], ") = ")
		if !ok || len(name) == 0 || len(name) > 128 || len(text) != 64 {
			return nil, errors.New("checksum manifest row")
		}
		for _, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return nil, errors.New("checksum manifest name")
			}
		}
		if name == "." || name == ".." {
			return nil, errors.New("checksum manifest name")
		}
		digest, e := hex.DecodeString(text)
		if e != nil || hex.EncodeToString(digest) != text {
			return nil, errors.New("checksum manifest digest")
		}
		if _, ok := result[name]; ok {
			return nil, errors.New("duplicate checksum manifest name")
		}
		var d [32]byte
		copy(d[:], digest)
		result[name] = d
	}
	return result, nil
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"encoding/base64"
	"errors"
	"io"
	"testing"
)

type terminalCLIReader struct {
	frame []byte
	err   error
	calls int
}

func (r *terminalCLIReader) Read(p []byte) (int, error) {
	r.calls++
	return copy(p, r.frame), r.err
}

func TestReadCLISecretTerminalFrame(t *testing.T) {
	raw := publicPattern("ascending")
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	for _, tc := range []struct {
		name string
		err  error
		ok   bool
	}{
		{"full", nil, true},
		{"full-with-eof", io.EOF, true},
		{"full-with-io-error", errors.New("fixture input failed"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &terminalCLIReader{frame: []byte(secret + "\n"), err: tc.err}
			got, err := readCLISecret(r)
			if tc.ok && (err != nil || got != secret) || !tc.ok && (err != ErrCLIUnavailable || got != "") {
				t.Fatal("wrong terminal frame result")
			}
			if r.calls != 1 {
				t.Fatal("read past one frame")
			}
		})
	}
}

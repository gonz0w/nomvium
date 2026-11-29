// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"testing"
)

type cancelCLIInput struct {
	reader   io.Reader
	cancel   context.CancelFunc
	reads    int
	fragment bool
}

func (r *cancelCLIInput) Read(p []byte) (int, error) {
	r.reads++
	if r.fragment && len(p) > 1 {
		p = p[:1]
	}
	n, err := r.reader.Read(p)
	if r.cancel != nil {
		r.cancel()
	}
	return n, err
}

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

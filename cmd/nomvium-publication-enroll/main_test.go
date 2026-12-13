// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"io"
	"testing"
)

type statusWriter struct {
	calls int
	short bool
	err   error
	line  string
}

func (w *statusWriter) Write(data []byte) (int, error) {
	w.calls++
	w.line = string(data)
	if w.short {
		return len(data) - 1, w.err
	}
	return len(data), w.err
}

func TestStatusRequiresOneCompleteWrite(t *testing.T) {
	for _, w := range []*statusWriter{{}, {short: true}, {err: io.ErrClosedPipe}, {short: true, err: io.ErrClosedPipe}} {
		if ok := writeRecovery(w); ok != (!w.short && w.err == nil) || w.calls != 1 || w.line != "NOMVIUM-PUBLICATION/1 RECOVERY\n" {
			t.Fatalf("status ok=%v writer=%+v", ok, w)
		}
	}
}

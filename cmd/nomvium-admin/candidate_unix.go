// SPDX-License-Identifier: BSD-3-Clause
//go:build unix

package main

import (
	"io"
	"os"
	"syscall"
)

const maxCandidateBytes = 65536

func readCandidate(path string) ([]byte, error) {
	selected, err := os.Stat(path)
	if err != nil || !candidateFile(selected) {
		return nil, errCandidateUnavailable
	}

	// A regular path can be replaced between Stat and OpenFile. Never wait
	// for a FIFO writer, and verify the descriptor before reading from it.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errCandidateUnavailable
	}
	before, err := f.Stat()
	if err != nil || !candidateFile(before) || !os.SameFile(selected, before) ||
		selected.Size() != before.Size() || !selected.ModTime().Equal(before.ModTime()) {
		_ = f.Close()
		return nil, errCandidateUnavailable
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxCandidateBytes+1))
	after, statErr := f.Stat()
	closeErr := f.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(data)) != before.Size() ||
		after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, errCandidateUnavailable
	}
	return data, nil
}

func candidateFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxCandidateBytes
}

// SPDX-License-Identifier: BSD-3-Clause
//go:build !unix

package main

func readCandidate(string) ([]byte, error) {
	return nil, errCandidateUnavailable
}

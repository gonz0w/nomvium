// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

var errCandidateUnavailable = errors.New("candidate unavailable")

// Offline/local management-role command. It never connects to or stops a daemon.
// The secret is one44-byte stdin frame, never an argument/environment value.
func main() {
	if len(os.Args) != 2 && len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: nomvium-admin current | review CANDIDATE.json (offline management role)")
		os.Exit(2)
	}
	var candidate []byte
	if os.Args[1] == "review" && len(os.Args) == 3 {
		var err error
		candidate, err = readCandidate(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	} else if os.Args[1] != "current" || len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "invalid management operation")
		os.Exit(2)
	}
	if err := adminauth.RunLocalRecordCLI(context.Background(), os.Stdin, candidate, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

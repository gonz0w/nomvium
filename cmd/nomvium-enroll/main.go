// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

// Source entrypoint only; it is never invoked by HTTP/CLI record requests.
// Local root inputs/lock/verifier must already be enrolled by an operator.
func main() {
	if len(os.Args) != 1 || runtime.GOOS != "openbsd" {
		fmt.Fprintln(os.Stderr, "review enrollment unavailable")
		os.Exit(1)
	}
	if _, err := adminauth.StartBootstrap(); err != nil {
		fmt.Fprintln(os.Stderr, "review enrollment unavailable")
		os.Exit(1)
	}
	if err := adminauth.EnrollReviewState(); err != nil {
		fmt.Fprintln(os.Stderr, "review enrollment unavailable; retain state for inspection")
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "Review-only initial state enrolled. No service started or DNS published.")
}

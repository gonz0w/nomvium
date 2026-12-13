// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

// A fixed installer step, not an HTTP operation or general root hook. The
// configured nonroot management role invokes it without arguments or stdin.
func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "commission takes no arguments")
		os.Exit(64)
	}
	if adminauth.RunFreshCommission() != nil {
		fmt.Fprintln(os.Stderr, "commission unavailable; retain partial state")
		os.Exit(77)
	}
	if !writePrepared(os.Stdout) {
		os.Exit(77)
	}
}

func writePrepared(out io.Writer) bool {
	const line = "NOMVIUM-COMMISSION/1 PREPARED\n"
	n, err := io.WriteString(out, line)
	return err == nil && n == len(line)
}

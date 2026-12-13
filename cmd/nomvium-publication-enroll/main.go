// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(64)
	}
	if adminauth.RunInitialPublicationEnrollment() != nil {
		fmt.Fprintln(os.Stderr, "initial publication enrollment unavailable; retain partial state")
		os.Exit(77)
	}
	if !writeRecovery(os.Stdout) {
		os.Exit(77)
	}
}

func writeRecovery(out io.Writer) bool {
	const line = "NOMVIUM-PUBLICATION/1 RECOVERY\n"
	n, err := io.WriteString(out, line)
	return err == nil && n == len(line)
}

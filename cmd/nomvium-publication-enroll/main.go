// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

func main() {
	if len(os.Args) == 2 {
		var run func() error
		var line string
		switch os.Args[1] {
		case "--filter-seed":
			run, line = adminauth.RunInitialFilterSeedPreparation, "NOMVIUM-FILTER/1 SEED\n"
		case "--filter":
			run, line = adminauth.RunInitialFilterEnrollment, "NOMVIUM-FILTER/1 PREPARED\n"
		default:
			os.Exit(64)
		}
		if run() != nil || !writeStatus(os.Stdout, line) {
			os.Exit(77)
		}
		return
	}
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
	return writeStatus(out, "NOMVIUM-PUBLICATION/1 RECOVERY\n")
}
func writeStatus(out io.Writer, line string) bool {
	n, err := io.WriteString(out, line)
	return err == nil && n == len(line)
}

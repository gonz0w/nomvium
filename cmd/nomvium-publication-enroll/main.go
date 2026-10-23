// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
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
	fmt.Fprint(os.Stdout, "NOMVIUM-PUBLICATION/1 RECOVERY\n")
}

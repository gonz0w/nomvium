//go:build !openbsd || !nomvium_filter_source

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"os"
)

func main() {
	// No production leaf/FD/resource qualification issuer exists. This gate is
	// checked before wrapping inherited descriptors or any HTTPS operation.
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "feed updater takes no arguments")
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "feed updater native qualification unavailable")
	os.Exit(1)
}

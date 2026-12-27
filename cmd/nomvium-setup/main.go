// SPDX-License-Identifier: BSD-3-Clause
// The privileged package entry is distinct from nonroot management commission.
package main

import "os"

func main() {
	if len(os.Args) != 1 {
		os.Exit(64)
	}
	if !setup() {
		os.Exit(77)
	}
}

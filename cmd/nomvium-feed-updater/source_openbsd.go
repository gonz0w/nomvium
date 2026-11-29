//go:build openbsd && nomvium_filter_source

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"github.com/gonz0w/nomvium/internal/feedfetch"
	"os"
)

func main() {
	if len(os.Args) != 1 || feedfetch.RunInheritedSource() != nil {
		os.Exit(1)
	}
}

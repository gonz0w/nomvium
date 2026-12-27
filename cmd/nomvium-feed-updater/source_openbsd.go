//go:build openbsd && nomvium_filter_source

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"os"

	"github.com/gonz0w/nomvium/internal/feedfetch"
	"github.com/gonz0w/nomvium/internal/filtering"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "--offline-seed" {
		if filtering.RunOfflineSeed(os.Args[2], os.Args[3]) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 || feedfetch.RunInheritedSource() != nil {
		os.Exit(1)
	}
}

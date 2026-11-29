// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

// Fixed inherited-child role, not a listener or administrator-selected helper.
// Parent/channel/resource admission is unqualified; default entrypoint refuses.
func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "management child takes no arguments")
		os.Exit(2)
	}
	if err := adminauth.RunPublisherManagement(context.Background(), os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

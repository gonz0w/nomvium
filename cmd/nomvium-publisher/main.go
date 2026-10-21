// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "publisher takes no request-selected arguments")
		os.Exit(2)
	}
	if err := adminauth.RunPublisher(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

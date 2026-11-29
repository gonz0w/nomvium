// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"fmt"
	"github.com/gonz0w/nomvium/internal/adminauth"
	"os"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	if e := adminauth.RunFilterManagement(context.Background(), os.Stdin); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

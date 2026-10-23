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
		fmt.Fprintln(os.Stderr, "filter publisher takes no request-selected arguments")
		os.Exit(2)
	}
	if e := adminauth.RunFilterPublisher(context.Background(), os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

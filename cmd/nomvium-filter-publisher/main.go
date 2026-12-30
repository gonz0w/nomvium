// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/gonz0w/nomvium/internal/adminauth"
)

func main() {
	manual := len(os.Args) == 2 && os.Args[1] == "--manual"
	initial := len(os.Args) == 2 && os.Args[1] == "--initial"
	if len(os.Args) != 1 && !manual && !initial {
		fmt.Fprintln(os.Stderr, "filter publisher takes no request-selected arguments")
		os.Exit(2)
	}
	var e error
	if initial {
		e = adminauth.RunInitialFilterPublisher(context.Background(), os.Stdout)
	} else if manual {
		e = adminauth.RunManualFilterPublisher(context.Background(), os.Stdin, os.Stdout)
	} else {
		e = adminauth.RunFilterPublisher(context.Background(), os.Stdout)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

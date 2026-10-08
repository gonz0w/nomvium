// SPDX-License-Identifier: BSD-3-Clause
// This executable checks the development toolchain; it is not a DNS service.
package main

import (
	"fmt"
	"runtime"
)

func main() {
	fmt.Printf("Development toolchain: %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

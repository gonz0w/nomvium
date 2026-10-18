//go:build openbsd || linux

// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import "syscall"

// OpenBSD and Linux expose Ctim in their actual Go syscall types. This is read
// comparison only, not native ABI, source, profile or execution qualification.
func sameChangeTime(a, b *syscall.Stat_t) bool {
	return a != nil && b != nil && a.Ctim == b.Ctim
}

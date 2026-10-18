// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import "syscall"

// Use the actual Go syscall type; no target layout, offset or C ABI is inferred.
func sameChangeTime(a, b *syscall.Stat_t) bool {
	return a != nil && b != nil && a.Ctimespec == b.Ctimespec
}

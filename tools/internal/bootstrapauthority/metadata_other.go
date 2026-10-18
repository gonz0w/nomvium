//go:build !darwin && !openbsd && !linux

// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import "syscall"

// Unknown host metadata cannot establish a stable authority comparison.
func sameChangeTime(a, b *syscall.Stat_t) bool { return false }

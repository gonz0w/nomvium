//go:build !darwin && !openbsd && !linux

// SPDX-License-Identifier: BSD-3-Clause
package filemeta

import (
	"syscall"
	"time"
)

// Unsupported host metadata cannot establish a stable comparison.
func changeTime(*syscall.Stat_t) (time.Time, bool) { return time.Time{}, false }

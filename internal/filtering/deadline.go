// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"context"
	"time"
)

// ContextErr checks a filtering operation at a handoff or I/O boundary.
// A deadline can pass before the timer callback closes Done. Keep the
// original context for cancellation, physical I/O deadlines and cleanup.
func ContextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if until, ok := ctx.Deadline(); ok && time.Until(until) <= 0 {
		return context.DeadlineExceeded
	}
	return nil
}

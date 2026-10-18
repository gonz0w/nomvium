// SPDX-License-Identifier: BSD-3-Clause
package filemeta

import (
	"syscall"
	"time"
)

// Actual Go host fields only; no native C layout/offset or ABI is inferred.
func changeTime(st *syscall.Stat_t) (time.Time, bool) {
	sec, ns := int64(st.Ctimespec.Sec), int64(st.Ctimespec.Nsec)
	if ns < 0 || ns >= 1e9 {
		return time.Time{}, false
	}
	return time.Unix(sec, ns).UTC(), true
}

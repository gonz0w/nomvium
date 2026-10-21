// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import "errors"

var (
	ErrInput           = errors.New("invalid authentication input")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrThrottled       = errors.New("authentication throttled")
	ErrBusy            = errors.New("authentication capacity unavailable")
	ErrUnavailable     = errors.New("authentication unavailable")
)

var ErrConfiguration = errors.New("administrator configuration unavailable")

func identifier(value string) bool {
	if len(value) < 1 || len(value) > 32 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '-') {
			continue
		}
		return false
	}
	return true
}

// verifierFacts intentionally omits access time. Every included field must stay
// equal; these observations are consistency checks, not a same-UID/root snapshot.
type verifierFacts struct {
	device, size                     int64
	inode, links                     uint64
	uid, gid, mode                   uint32
	mtimeS, mtimeNS, ctimeS, ctimeNS int64
	flags, generation                uint32
}

type verifierFiles interface {
	effectiveUID() int64
	lstat(string) (verifierFacts, error)
	open(string, bool) (int, error)
	fstat(int) (verifierFacts, error)
	pread(int, []byte, int64) (int, error)
	close(int) error
}

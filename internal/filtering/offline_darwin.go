// SPDX-License-Identifier: BSD-3-Clause
package filtering

import "syscall"

// Host fixture adapter. Only OpenBSD exposes the command.
func offlineStat(s *syscall.Stat_t) offlineFacts {
	return offlineFacts{int32(s.Dev), s.Ino, s.Uid, s.Gid, uint32(s.Mode), uint32(s.Nlink), s.Size, s.Mtimespec.Sec, s.Mtimespec.Nsec, s.Ctimespec.Sec, s.Ctimespec.Nsec, s.Flags, s.Gen}
}

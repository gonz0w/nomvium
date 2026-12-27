// SPDX-License-Identifier: BSD-3-Clause
package filtering

import "syscall"

func offlineStat(s *syscall.Stat_t) offlineFacts {
	return offlineFacts{int32(s.Dev), s.Ino, s.Uid, s.Gid, s.Mode, uint32(s.Nlink), s.Size, s.Mtim.Sec, s.Mtim.Nsec, s.Ctim.Sec, s.Ctim.Nsec, s.Flags, s.Gen}
}

var offlineSeedRetained offlineSeedOwner

// RunOfflineSeed prepares only local data. One invocation per process.
func RunOfflineSeed(inputDirectory, outputDirectory string) error {
	return offlineSeedRetained.run(inputDirectory, outputDirectory)
}

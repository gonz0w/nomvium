// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import "syscall"

func nativeVerifierFacts(s syscall.Stat_t) verifierFacts {
	return verifierFacts{device: int64(s.Dev), inode: s.Ino, uid: s.Uid, gid: s.Gid, mode: uint32(s.Mode), links: uint64(s.Nlink), size: s.Size, mtimeS: s.Mtimespec.Sec, mtimeNS: s.Mtimespec.Nsec, ctimeS: s.Ctimespec.Sec, ctimeNS: s.Ctimespec.Nsec, flags: s.Flags, generation: s.Gen}
}

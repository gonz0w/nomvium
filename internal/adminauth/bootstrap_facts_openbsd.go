// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import "syscall"

func nativeVerifierFacts(s syscall.Stat_t) verifierFacts {
	return verifierFacts{device: int64(s.Dev), inode: s.Ino, uid: s.Uid, gid: s.Gid, mode: s.Mode, links: uint64(s.Nlink), size: s.Size, mtimeS: s.Mtim.Sec, mtimeNS: s.Mtim.Nsec, ctimeS: s.Ctim.Sec, ctimeNS: s.Ctim.Nsec, flags: s.Flags, generation: s.Gen}
}

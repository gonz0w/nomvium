// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"syscall"
	"testing"
)

func TestOfflineSeedPurePathAndMetadataAdmission(t *testing.T) {
	for _, pair := range [][2]string{{"/input", "/input"}, {"/input", "/input/child"}, {"/input/child", "/input"}, {"relative", "/output"}, {"/input/../other", "/output"}, {"/input", "/output/"}, {"/input\x00", "/output"}} {
		if offlinePaths(pair[0], pair[1]) {
			t.Fatal("unsafe/overlapping data paths accepted")
		}
	}
	if !offlinePaths("/home/operator/input", "/home/operator/output") {
		t.Fatal("distinct data directories rejected")
	}
	f := offlineFacts{uid: 1000, gid: 1000, mode: syscall.S_IFREG | 0o600, links: 1, size: 5}
	if !offlineInput(f, 1000, 5) {
		t.Fatal("owned regular input rejected")
	}
	for _, bad := range []offlineFacts{
		{uid: 2000, mode: syscall.S_IFREG | 0o600, links: 1},
		{uid: 1000, mode: syscall.S_IFLNK | 0o600, links: 1},
		{uid: 1000, mode: syscall.S_IFIFO | 0o600, links: 1},
		{uid: 1000, mode: syscall.S_IFREG | 0o620, links: 1},
		{uid: 1000, mode: syscall.S_IFREG | 0o600, links: 2},
		{uid: 1000, mode: syscall.S_IFREG | 0o600, links: 1, size: 6},
	} {
		if offlineInput(bad, 1000, 5) {
			t.Fatal("unsafe/linked/oversize input accepted")
		}
	}
	before := syscall.Stat_t{Dev: 1, Ino: 2, Mode: syscall.S_IFREG | 0o600, Nlink: 1, Uid: 1000, Gid: 1000, Size: 5}
	after := before
	after.Atim.Sec = 123
	if offlineStat(&before) != offlineStat(&after) {
		t.Fatal("atime became immutable data identity")
	}
	after.Ctim.Sec = 1
	if offlineStat(&before) == offlineStat(&after) {
		t.Fatal("ctime drift lost")
	}
	dir := offlineFacts{uid: 1000, mode: syscall.S_IFDIR | 0o700, links: 2}
	changed := dir
	changed.links, changed.size, changed.mtime = 3, 1024, 10
	if !changed.sameDirectory(dir) || !offlineDirectory(changed, 1000) {
		t.Fatal("own directory creation falsely treated as replacement")
	}
	changed.ino++
	if changed.sameDirectory(dir) {
		t.Fatal("directory replacement accepted")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"
	"time"
)

// Only the two configured Unix control sockets may be special files. The root is
// reused after verified per-fixture cleanup, giving both arms identical paths.
func servingBound(root string, total, single int64) error {
	var bytes int64
	entries := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if errors.Is(e, os.ErrNotExist) && p != root {
			return nil
		}
		if e != nil {
			return e
		}
		entries++
		if entries > 2000 {
			return errors.New("serving member bound")
		}
		st, e := d.Info()
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		if e != nil {
			return e
		}
		if st.IsDir() {
			return nil
		}
		if st.Mode()&os.ModeSocket != 0 && (p == root+"/protocol/control.sock" || p == root+"/security/unbound/control.sock") {
			return nil
		}
		if !st.Mode().IsRegular() {
			return errors.New("serving special file/link")
		}
		bytes += st.Size()
		if st.Size() > single || bytes > total {
			return errors.New("serving byte bound")
		}
		return nil
	})
}

func runServing(lab, root string) error {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return errors.New("native OpenBSD root fixture only")
	}
	for _, p := range []struct {
		path, pattern string
		mode          fs.FileMode
	}{
		{lab, `^/var/dns-lab-source\.[a-zA-Z0-9]{8}$`, 0700},
		{root, `^/var/dns-lab-serving\.[a-zA-Z0-9]{8}$`, 0755},
	} {
		st, e := os.Lstat(p.path)
		if e != nil {
			return e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !regexp.MustCompile(p.pattern).MatchString(p.path) || !st.IsDir() || st.Mode().Perm() != p.mode || !ok || owner.Uid != 0 {
			return errors.New("private serving directory identity")
		}
	}
	objects := filepath.Join(lab, "objects")
	for _, arm := range []string{"stock", "rebuilt"} {
		binaries := "/usr/sbin"
		if arm == "rebuilt" {
			binaries = objects
		}
		for _, suite := range []string{"protocol", "security"} {
			name := arm + "-" + suite + ".log"
			f, e := os.OpenFile(filepath.Join(lab, name), os.O_WRONLY|os.O_TRUNC, 0600)
			if e != nil {
				return e
			}
			cmd, hold, e := command(objects, objects, lab, "/bin/ksh", "/var/dns-lab-source-input/"+suite+".sh", "--compare", root+"/"+suite, binaries)
			if e != nil {
				f.Close()
				return e
			}
			e = supervise(cmd, f, objects, 300*time.Second, func() error { return servingBound(root, 32<<20, 8<<20) })
			hold.Close()
			cmd.Stdin.(*os.File).Close()
			f.Close()
			if e != nil {
				return fmt.Errorf("%s: %w", name, e)
			}
			if _, e := os.Lstat(root + "/" + suite); !errors.Is(e, os.ErrNotExist) {
				return errors.New("serving fixture path remains")
			}
		}
	}
	return nil
}

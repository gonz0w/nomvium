// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
)

type Object struct {
	Kind     byte  `json:"kind"`
	Mode     int64 `json:"mode"`
	UID, GID int
	Bytes    int64    `json:"bytes"`
	SHA256   [32]byte `json:"sha256"`
	Target   string   `json:"target,omitempty"`
	Asset    string   `json:"asset"`
}
type Inventory struct {
	objects  map[string]Object
	Members  int   `json:"members"`
	Expanded int64 `json:"expanded"`
}

func (i Inventory) ObjectsCount() int                 { return len(i.objects) }
func (i Inventory) Lookup(name string) (Object, bool) { o, ok := i.objects[name]; return o, ok }

func archiveName(name string) (string, error) {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimSuffix(name, "/")
	if name == "." || name == "" {
		return "", nil
	}
	if len(name) > 1024 || path.IsAbs(name) || path.Clean(name) != name || strings.Contains(name, "\\") {
		return "", errors.New("noncanonical installed archive route")
	}
	for _, c := range []byte(name) {
		if c < 33 || c > 126 {
			return "", errors.New("invalid installed archive name")
		}
	}
	for _, p := range strings.Split(name, "/") {
		if p == ".." {
			return "", errors.New("installed archive traversal")
		}
	}
	return name, nil
}
func selectedInstalled(name string) bool {
	for _, prefix := range []string{"usr/include", "usr/lib/clang"} {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			return true
		}
	}
	if strings.HasPrefix(name, "usr/lib/lib") && strings.Contains(path.Base(name), ".so.") {
		return true
	}
	switch name {
	case "usr", "etc", "usr/bin", "usr/lib", "usr/libexec", "etc/signify", "usr/bin/cc", "usr/bin/c++", "usr/bin/clang", "usr/bin/clang++", "usr/bin/ld", "usr/bin/ld.lld", "usr/bin/signify", "usr/libexec/ld.so", "etc/signify/openbsd-79-base.pub", "etc/signify/openbsd-79-syspatch.pub":
		return true
	}
	return false
}

type checkedReader struct {
	r     io.Reader
	check func() error
	total int64
	max   int64
}

func (r *checkedReader) Read(p []byte) (int, error) {
	if e := r.check(); e != nil {
		return 0, e
	}
	if len(p) > 128<<10 {
		p = p[:128<<10]
	}
	n, e := r.r.Read(p)
	r.total += int64(n)
	if r.total > r.max {
		return n, errors.New("installed archive expanded bound")
	}
	return n, e
}
func scanInstalled(input io.Reader, asset string, check func() error) (Inventory, error) {
	inventory := Inventory{objects: map[string]Object{}}
	z, e := gzip.NewReader(input)
	if e != nil {
		return inventory, e
	}
	defer z.Close()
	expanded := &checkedReader{r: z, check: check, max: 2 << 30}
	t := tar.NewReader(expanded)
	seen := map[string]bool{}
	for {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return inventory, e
		}
		inventory.Members++
		if inventory.Members > 200000 {
			return inventory, errors.New("installed archive member bound")
		}
		name, e := archiveName(h.Name)
		if e != nil {
			return inventory, e
		}
		if name == "" {
			if h.Typeflag != tar.TypeDir {
				return inventory, errors.New("invalid root archive member")
			}
			continue
		}
		if seen[name] {
			return inventory, errors.New("duplicate installed archive member")
		}
		seen[name] = true
		if h.Size < 0 || h.Size > 512<<20 || h.Mode < 0 || h.Uid < 0 || h.Gid < 0 || uint64(h.Uid) > math.MaxUint32 || uint64(h.Gid) > math.MaxUint32 {
			return inventory, errors.New("installed archive file bound")
		}
		// Retain every hard-link edge so approved compiler alias counts include
		// aliases outside a selected basename. Other files remain unselected.
		if !selectedInstalled(name) && h.Typeflag != tar.TypeLink {
			continue
		}
		o := Object{Kind: h.Typeflag, Mode: h.Mode & 07777, UID: h.Uid, GID: h.Gid, Bytes: h.Size, Asset: asset}
		if (o.UID != 0 && !strings.HasPrefix(name, "usr/include/") && !strings.HasPrefix(name, "usr/lib/clang/")) || o.Mode&022 != 0 && h.Typeflag != tar.TypeSymlink {
			return inventory, errors.New("installed object ownership/access")
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			hash, n, e := digestWithCheck(t, h.Size, check)
			if e != nil || n != h.Size {
				return inventory, errors.Join(errors.New("installed object length"), e)
			}
			o.SHA256 = hash
			o.Kind = tar.TypeReg
		case tar.TypeDir:
		case tar.TypeLink:
			o.Target, e = archiveName(h.Linkname)
			if e != nil || o.Target == "" || h.Size != 0 {
				return inventory, errors.New("installed hard-link route")
			}
		case tar.TypeSymlink:
			if h.Size != 0 || h.Linkname == "" || path.IsAbs(h.Linkname) || strings.ContainsAny(h.Linkname, "\\\t\r\n ") {
				return inventory, errors.New("installed symlink route")
			}
			resolved := path.Clean(path.Join(path.Dir(name), h.Linkname))
			if !selectedInstalled(resolved) || resolved == "usr" || resolved == "etc" || resolved == "usr/bin" || resolved == "usr/lib" || resolved == "usr/libexec" || resolved == "etc/signify" {
				return inventory, errors.New("installed symlink closure")
			}
			o.Target = h.Linkname
		default:
			return inventory, errors.New("installed selected special file")
		}
		inventory.objects[name] = o
		if len(inventory.objects) > 20000 {
			return inventory, errors.New("installed selected object bound")
		}
	}
	// Include every gzip byte/trailer; a truncated tail cannot become a partial
	// authenticated inventory merely because tar reached its zero blocks.
	if _, e = io.Copy(io.Discard, expanded); e != nil {
		return inventory, e
	}
	inventory.Expanded = expanded.total
	return inventory, nil
}
func (b *Bundle) InstalledInventory(check func() error) (Inventory, error) {
	result := Inventory{objects: map[string]Object{}}
	if e := b.CheckRoutes(check); e != nil {
		return result, e
	}
	names := []string{"base79.tgz", "comp79.tgz"}
	var patches []string
	for name := range b.assets {
		if strings.HasPrefix(name, "syspatch79-") {
			patches = append(patches, name)
		}
	}
	slices.Sort(patches)
	names = append(names, patches...)
	for _, name := range names {
		index, ok := b.indexes[name]
		if !ok {
			return result, errors.New("missing authenticated installed index")
		}
		if e := check(); e != nil {
			return result, e
		}

		result.Members += index.Members
		result.Expanded += index.Expanded
		for p, o := range index.objects {
			result.objects[p] = o
		}
		if len(result.objects) > 20000 {
			return result, errors.New("installed inventory bound")
		}
	}
	// Drop unrelated hard links; selected links must resolve through a closed,
	// bounded graph to authenticated regular content. Cycles never grant aliases.
	for name, o := range result.objects {
		if o.Kind == tar.TypeLink {
			target := o.Target
			var targetObject Object
			found := false
			for n := 0; n < 32; n++ {
				next, ok := result.objects[target]
				if !ok {
					break
				}
				if next.Kind == tar.TypeReg {
					targetObject = next
					found = true
					break
				}
				if next.Kind != tar.TypeLink {
					break
				}
				target = next.Target
			}
			if !found {
				if selectedInstalled(name) {
					return result, errors.New("unresolved installed tool alias")
				}
				delete(result.objects, name)
				continue
			}
			if o.Mode != targetObject.Mode || o.UID != targetObject.UID || o.GID != targetObject.GID {
				return result, errors.New("installed alias metadata disagreement")
			}
		}
	}
	if e := b.CheckRoutes(check); e != nil {
		return result, e
	}
	return result, nil
}

// Read-only comparison against a rooted installed filesystem. Actual descriptor
// and namespace facts are checked, but this does not qualify running kernel,
// process profile, VM entry/permit or compiler ownership.
func (i Inventory) CheckInstalled(root *os.Root, check func() error) error {
	if root == nil || check == nil || len(i.objects) == 0 {
		return errors.New("missing installed inventory/root")
	}
	if e := i.checkHeaderNamespace(root, check); e != nil {
		return e
	}
	aliasCounts := map[string]uint64{}
	resolve := func(name string) (string, Object, error) {
		for n := 0; n < 32; n++ {
			o, ok := i.objects[name]
			if !ok {
				return "", Object{}, errors.New("unadmitted installed alias")
			}
			if o.Kind != tar.TypeLink {
				return name, o, nil
			}
			name = o.Target
		}
		return "", Object{}, errors.New("installed alias cycle")
	}
	for name, o := range i.objects {
		if o.Kind == tar.TypeReg || o.Kind == tar.TypeLink {
			target, _, e := resolve(name)
			if e != nil {
				return e
			}
			aliasCounts[target]++
		}
	}
	verifiedFiles := map[string]os.FileInfo{}
	aliases := map[string]os.FileInfo{}
	for name, o := range i.objects {
		if e := check(); e != nil {
			return e
		}
		before, e := root.Lstat(name)
		if e != nil {
			return fmt.Errorf("%s: %w", name, e)
		}
		meta, ok := before.Sys().(*syscall.Stat_t)
		if !ok || meta.Uid != uint32(o.UID) || meta.Gid != uint32(o.GID) || int64(before.Mode().Perm()) != o.Mode&0777 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return fmt.Errorf("%s: installed mode/owner mismatch", name)
		}
		switch o.Kind {
		case tar.TypeDir:
			if !before.IsDir() {
				return errors.New("installed header directory type")
			}
		case tar.TypeSymlink:
			target, e := root.Readlink(name)
			if e != nil || before.Mode()&os.ModeSymlink == 0 || target != o.Target {
				return errors.New("installed header symlink drift")
			}
		case tar.TypeReg, tar.TypeLink:
			target, content, e := resolve(name)
			if e != nil {
				return e
			}
			if !before.Mode().IsRegular() || before.Size() != content.Bytes || uint64(meta.Nlink) != aliasCounts[target] {
				return fmt.Errorf("%s: installed file/alias shape", name)
			}
			if o.Kind == tar.TypeLink {
				other, e := root.Lstat(target)
				if e != nil || !os.SameFile(before, other) {
					return errors.New("installed hard-link inode disagreement")
				}
				aliases[name] = before
				continue // Content is hashed once through its canonical regular inode.
			}
			f, e := root.Open(name)
			if e != nil {
				return e
			}
			held, e := f.Stat()
			if e != nil || !sameMetadata(before, held) {
				_ = f.Close()
				return errors.New("installed file open race")
			}
			digest, n, readErr := digestWithCheck(f, content.Bytes, check)
			after, statErr := f.Stat()
			closeErr := f.Close()
			route, routeErr := root.Lstat(name)
			if e = errors.Join(readErr, statErr, closeErr, routeErr); e != nil {
				return e
			}
			if n != content.Bytes || digest != content.SHA256 || !sameMetadata(before, after) || !sameMetadata(route, after) {
				return fmt.Errorf("%s: installed bytes/route changed", name)
			}
			verifiedFiles[name] = after
		default:
			return errors.New("unknown installed inventory kind")
		}
	}
	for name, before := range aliases {
		if e := check(); e != nil {
			return e
		}
		target, _, e := resolve(name)
		if e != nil {
			return e
		}
		content, ok := verifiedFiles[target]
		after, e := root.Lstat(name)
		if e != nil || !ok || !sameMetadata(before, after) || !os.SameFile(after, content) {
			return errors.New("installed alias changed after content verification")
		}
	}
	return i.checkHeaderNamespace(root, check)
}

// Enumerate installed include namespaces in fixed chunks without following
// symlinks or allocating an unbounded directory listing. Extra files fail before
// a compiler can discover foreign inputs; header aliases remain explicit rows.
func (i Inventory) checkHeaderNamespace(root *os.Root, check func() error) error {
	var queue []string
	for _, name := range []string{"usr/include", "usr/lib/clang"} {
		if o, ok := i.objects[name]; ok {
			if o.Kind != tar.TypeDir {
				return errors.New("header namespace root kind")
			}
			queue = append(queue, name)
		}
	}
	total := 0
	for len(queue) > 0 {
		if e := check(); e != nil {
			return e
		}
		name := queue[0]
		queue = queue[1:]
		if len(name) > 1024 || strings.Count(name, "/") > 64 {
			return errors.New("installed header directory depth")
		}
		before, e := root.Lstat(name)
		if e != nil || !before.IsDir() {
			return errors.New("installed header namespace route")
		}
		f, e := root.Open(name)
		if e != nil {
			return e
		}
		held, e := f.Stat()
		if e != nil || !sameMetadata(before, held) {
			_ = f.Close()
			return errors.New("header directory open race")
		}
		var failure error
		for {
			if e := check(); e != nil {
				failure = e
				break
			}
			entries, e := f.ReadDir(128)
			if e != nil && e != io.EOF {
				failure = e
				break
			}
			for _, entry := range entries {
				total++
				if total > 20000 {
					failure = errors.New("installed header namespace count")
					break
				}
				target := path.Join(name, entry.Name())
				o, ok := i.objects[target]
				if !ok || path.Base(entry.Name()) != entry.Name() {
					failure = errors.New("unadmitted installed header entry")
					break
				}
				if entry.IsDir() {
					if o.Kind != tar.TypeDir {
						failure = errors.New("installed header entry type")
						break
					}
					queue = append(queue, target)
				}
			}
			if failure != nil || e == io.EOF {
				break
			}
		}
		after, statErr := f.Stat()
		closeErr := f.Close()
		route, routeErr := root.Lstat(name)
		if e := errors.Join(failure, statErr, closeErr, routeErr); e != nil {
			return e
		}
		if !sameMetadata(before, after) || !sameMetadata(route, after) {
			return errors.New("installed header directory changed")
		}
	}
	return check()
}

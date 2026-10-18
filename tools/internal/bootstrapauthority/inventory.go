// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bufio"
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
	if path.Dir(name) == "usr/lib" && (strings.HasSuffix(name, ".a") || strings.HasSuffix(name, ".o") || strings.HasSuffix(name, ".so") || strings.Contains(path.Base(name), ".so.")) {
		return true
	}
	for _, prefix := range []string{"usr/share/relink/usr/lib/libc.so.", "usr/share/relink/usr/lib/libcrypto.so."} {
		if strings.HasPrefix(name, prefix) && path.Dir(name) == "usr/share/relink/usr/lib" && strings.HasSuffix(name, ".a") {
			return true
		}
	}
	switch name {
	case "etc/rc", "usr/libexec/reorder_kernel", "usr/bin/ar", "usr/share", "usr/share/relink", "usr/share/relink/usr", "usr/share/relink/usr/lib", "usr/share/relink/usr/libexec", "usr/share/relink/usr/libexec/ld.so.a":
		return true
	case "usr", "etc", "usr/bin", "usr/lib", "usr/libexec", "etc/signify", "usr/bin/cc", "usr/bin/c++", "usr/bin/clang", "usr/bin/clang++", "usr/bin/ld", "usr/bin/ld.lld", "usr/bin/signify", "usr/libexec/ld.so", "etc/signify/openbsd-79-base.pub", "etc/signify/openbsd-79-syspatch.pub":
		return true
	}
	return false
}

type checkedReader struct {
	r       io.Reader
	check   func() error
	total   int64
	max     int64
	reads   int
	failure error
}

func (r *checkedReader) Read(p []byte) (int, error) {
	if r.r == nil || r.check == nil || r.max < 0 || r.total < 0 {
		return 0, errors.New("invalid archive read bound/guard")
	}
	// io.ReadFull may consume a full chunk and suppress that call's error.
	// Retain it for the required drain; never retry the failed source.
	if r.failure != nil {
		return 0, errors.Join(r.failure, r.check())
	}
	if r.total > r.max {
		return 0, errors.New("invalid archive read total")
	}
	if e := r.check(); e != nil {
		r.failure = e
		return 0, e
	}
	if len(p) > 128<<10 {
		p = p[:128<<10]
	}
	r.reads++
	n, e := readAndCheck(r.r, p, r.check)
	r.total += int64(n)
	if r.total > r.max {
		e = errors.Join(errors.New("installed archive expanded bound"), e)
	}
	if e != nil && e != io.EOF {
		r.failure = e
	}
	return n, e
}
func scanInstalled(input io.Reader, asset string, check func() error) (Inventory, error) {
	inventory := Inventory{objects: map[string]Object{}}
	// gzip's default 4-KiB buffer on non-ByteReader files multiplies native
	// compressed reads. A fixed 128-KiB buffer preserves the existing checked
	// reader chunk ceiling; complete checksum/trailer/expanded bounds remain.
	z, e := gzip.NewReader(bufio.NewReaderSize(input, 128<<10))
	if e != nil {
		return inventory, e
	}
	defer z.Close()
	expanded := &checkedReader{r: z, check: check, max: 2 << 30}
	t := tar.NewReader(expanded)
	seen := map[string]bool{}
	var scratch []byte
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
		// Preserve this exact signed build-directory fact for the read-only
		// inventory. It is not approval of a writer/account or relink authority.
		buildDirectory := name == "usr/share/relink/usr" && h.Typeflag == tar.TypeDir && o.UID == 21 && o.GID == 0 && o.Mode == 0770
		if !buildDirectory && ((o.UID != 0 && !strings.HasPrefix(name, "usr/include/") && !strings.HasPrefix(name, "usr/lib/clang/")) || o.Mode&022 != 0 && h.Typeflag != tar.TypeSymlink) {
			return inventory, fmt.Errorf("%s: installed object ownership/access", name)
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if scratch == nil {
				scratch = make([]byte, 128<<10)
			}
			hash, n, e := digestWithBuffer(t, h.Size, check, scratch)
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

// InstalledComparisonFailure records a completed read's independently observed
// byte and route facts. A stable content mismatch is not automatically tampering
// or approved relinking. This diagnostic never confers execution authority.
type InstalledComparisonFailure struct {
	Path           string `json:"path"`
	Asset          string `json:"asset"`
	ExpectedBytes  int64  `json:"expected_bytes"`
	ObservedBytes  int64  `json:"observed_bytes"`
	ExpectedSHA256 string `json:"expected_sha256"`
	ObservedSHA256 string `json:"observed_sha256"`
	HeldStable     bool   `json:"held_stable"`
	RouteStable    bool   `json:"route_stable"`
}

func (f *InstalledComparisonFailure) Error() string {
	return fmt.Sprintf("%s: installed bytes/route changed (bytes-match=%t held-stable=%t route-stable=%t)", f.Path, f.ExpectedSHA256 == f.ObservedSHA256 && f.ExpectedBytes == f.ObservedBytes, f.HeldStable, f.RouteStable)
}

// Read-only comparison against a rooted installed filesystem. Actual descriptor
// and namespace facts are checked, but this does not qualify running kernel,
// process profile, VM entry/permit or compiler ownership.
func (i Inventory) CheckInstalled(root *os.Root, check func() error) error {
	return i.checkInstalled(root, check, nil)
}

// A non-nil observation is available only through the fixed construction audit.
// It records three generated candidates without approving them. The legacy strict
// comparison has no exclusions and keeps rejecting changed generated bytes.
func (i Inventory) checkInstalled(root *os.Root, check func() error, observation *ConstructionObservation) error {
	if root == nil || check == nil || len(i.objects) == 0 || len(i.objects) > 20000 {
		return errors.New("missing installed inventory/root")
	}
	if e := i.checkInputNamespace(root, check); e != nil {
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
	comparedRoutes := make(map[string]installedRouteObservation, len(i.objects))
	aliases := map[string]os.FileInfo{}
	var scratch []byte
	names := make([]string, 0, len(i.objects))
	for name := range i.objects {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		o := i.objects[name]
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
		comparedRoutes[name] = installedRouteObservation{info: before, link: o.Target}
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
			if observation != nil && generatedConstructionPath(name) {
				observed, e := observeGenerated(root, name, o, before, check)
				if e != nil {
					return e
				}
				observation.Generated = append(observation.Generated, observed)
				continue
			}
			target, content, e := resolve(name)
			if e != nil {
				return e
			}
			if !before.Mode().IsRegular() || before.Size() != content.Bytes || uint64(meta.Nlink) != aliasCounts[target] {
				return fmt.Errorf("%s: installed file/alias shape (regular=%t size=%d expected=%d links=%d expected=%d)", name, before.Mode().IsRegular(), before.Size(), content.Bytes, uint64(meta.Nlink), aliasCounts[target])
			}
			if o.Kind == tar.TypeLink {
				other, e := root.Lstat(target)
				if e != nil || !os.SameFile(before, other) {
					return errors.New("installed hard-link inode disagreement")
				}
				aliases[name] = before
				continue // Content is hashed once through its canonical regular inode.
			}
			f, e := openInstalledRoute(root, name, before)
			if e != nil {
				return e
			}
			if scratch == nil {
				scratch = make([]byte, 128<<10)
			}
			digest, n, readErr := digestWithBuffer(f, content.Bytes, check, scratch)
			after, statErr := f.Stat()
			closeErr := f.Close()
			route, routeErr := root.Lstat(name)
			if e = errors.Join(readErr, statErr, closeErr, routeErr); e != nil {
				return e
			}
			if n != content.Bytes || digest != content.SHA256 || !sameMetadata(before, after) || !sameMetadata(route, after) {
				return &InstalledComparisonFailure{Path: name, Asset: content.Asset,
					ExpectedBytes: content.Bytes, ObservedBytes: n,
					ExpectedSHA256: fmt.Sprintf("%x", content.SHA256), ObservedSHA256: fmt.Sprintf("%x", digest),
					HeldStable: sameMetadata(before, after), RouteStable: sameMetadata(route, after)}
			}
			verifiedFiles[name] = after
			if observation != nil {
				observation.RegularFilesCompared++
			}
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
	if e := i.checkInputNamespace(root, check); e != nil {
		return e
	}
	return checkInstalledRoutes(root, names, comparedRoutes, check)
}

type installedRouteObservation struct {
	info os.FileInfo
	link string
}

// Close the comparison pass against the original per-route observations, rather
// than learning fresh expectations after later files were read. This detects
// intervening drift; it is not an atomic snapshot or a retained launch permit.
func checkInstalledRoutes(root *os.Root, names []string, observed map[string]installedRouteObservation, check func() error) error {
	if root == nil || check == nil || len(names) == 0 || len(names) > 20000 || len(names) != len(observed) {
		return errors.New("incomplete installed route observations")
	}
	for n, name := range names {
		if n > 0 && names[n-1] >= name {
			return errors.New("unordered or repeated installed route observations")
		}
		if e := check(); e != nil {
			return e
		}
		before, ok := observed[name]
		if !ok || before.info == nil {
			return errors.New("missing original installed route observation")
		}
		after, e := root.Lstat(name)
		var failure error
		if e != nil || !sameMetadata(before.info, after) {
			failure = errors.Join(fmt.Errorf("%s: installed route drift after comparison", name), e)
		} else if before.info.Mode()&os.ModeSymlink != 0 {
			link, readErr := root.Readlink(name)
			end, statErr := root.Lstat(name)
			if readErr != nil || statErr != nil || link != before.link || !sameMetadata(before.info, end) {
				failure = errors.Join(fmt.Errorf("%s: installed symlink drift after comparison", name), readErr, statErr)
			}
		}
		// Preserve a simultaneous read/drift failure and original deadline error.
		if e := errors.Join(failure, check()); e != nil {
			return e
		}
	}
	return nil // Every final guard/read is charged to the original check context.
}

// A route swapped to a FIFO must not block the original bounded audit. Never
// follow a replacement final symlink, and compare held ownership/link facts too.
func openInstalledRoute(root *os.Root, name string, before os.FileInfo) (*os.File, error) {
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	held, e := f.Stat()
	if e != nil || !sameMetadata(before, held) {
		return nil, errors.Join(errors.New("installed route open race"), e, f.Close())
	}
	return f, nil
}

// Enumerate fixed include and linker search namespaces in bounded chunks.
// Header trees are closed recursively; library/relink directories are closed for
// selected input names only. This neither authenticates relinked outputs nor
// approves archive extraction or a compiler invocation.
func (i Inventory) checkInputNamespace(root *os.Root, check func() error) error {
	type scope struct {
		name      string
		recursive bool
	}
	var queue []scope
	for _, name := range []string{"usr/include", "usr/lib/clang", "usr/lib", "usr/share/relink/usr/lib", "usr/share/relink/usr/libexec"} {
		if o, ok := i.objects[name]; ok {
			if o.Kind != tar.TypeDir {
				return errors.New("input namespace root kind")
			}
			queue = append(queue, scope{name: name, recursive: name == "usr/include" || name == "usr/lib/clang"})
		}
	}
	total := 0
	for len(queue) > 0 {
		if e := check(); e != nil {
			return e
		}
		current := queue[0]
		name := current.name
		queue = queue[1:]
		if len(name) > 1024 || strings.Count(name, "/") > 64 {
			return errors.New("installed input directory depth")
		}
		before, e := root.Lstat(name)
		if e != nil || !before.IsDir() {
			return errors.New("installed input namespace route")
		}
		f, e := openInstalledRoute(root, name, before)
		if e != nil {
			return e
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
					failure = errors.New("installed input namespace count")
					break
				}
				target := path.Join(name, entry.Name())
				if !current.recursive && !selectedInstalled(target) {
					continue
				}
				o, ok := i.objects[target]
				if !ok || path.Base(entry.Name()) != entry.Name() {
					failure = errors.New("unadmitted installed input entry")
					break
				}
				if current.recursive && entry.IsDir() {
					if o.Kind != tar.TypeDir {
						failure = errors.New("installed input entry type")
						break
					}
					queue = append(queue, scope{name: target, recursive: true})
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
			return errors.New("installed input directory changed")
		}
	}
	return check()
}

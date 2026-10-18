// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/tools/internal/filemeta"
)

const bootstrapInstalledNodesMax = 256

// Internal installed-file guard, distinct from private bootstrapRoute/artifacts.
// A native producer must authenticate these facts from the installed provenance
// graph BEFORE supplying them. Neither a captured Stat nor a nonzero digest is
// authentication. There is no CLI, discovery, chmod, copy or execution operation.
// One object describes one held regular inode, all approved hard-link names,
// symlink routes and the directories needed to reach them below a held anchor.
// Native callers use the authenticated root anchor/UID 0; tests use private roots.
type bootstrapInstalledNode struct {
	Path    string // Canonical anchor-relative name; "." denotes the anchor.
	Initial os.FileInfo
	Link    string // Exact readlink bytes, supplied by the authenticated graph.
}

type bootstrapInstalledFacts struct {
	dev, ino, links   uint64
	uid, gid          uint32
	mode              os.FileMode
	size              int64
	modified, changed time.Time
}

func bootstrapInstalledStat(info os.FileInfo) (bootstrapInstalledFacts, error) {
	if info == nil {
		return bootstrapInstalledFacts{}, errors.New("missing installed metadata")
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s == nil {
		return bootstrapInstalledFacts{}, errors.New("unknown installed metadata")
	}
	changed, valid := filemeta.ChangeTime(info)
	if !valid {
		return bootstrapInstalledFacts{}, errors.New("unknown installed change time")
	}
	return bootstrapInstalledFacts{uint64(s.Dev), uint64(s.Ino), uint64(s.Nlink), s.Uid, s.Gid, info.Mode(), info.Size(), info.ModTime().UTC(), changed}, nil
}

type bootstrapInstalledEntry struct {
	path, link string
	facts      bootstrapInstalledFacts
}

type bootstrapInstalledFile struct {
	anchor, file *os.File // Caller-owned, read-only, CLOEXEC; never closed here.
	root         string
	authority    [32]byte
	input        bootstrapCompilerInput
	entries      []bootstrapInstalledEntry
	byName       map[string]int
	aliases      []string
}

// Freeze bounded expected facts, never learn them from the current filesystem.
// aliases names every authorized access route. Every graph node must participate
// in resolving one of them. The regular-node count must equal the inode's exact
// authenticated link count; extra unlisted hard links cannot be accepted.
func newBootstrapInstalledFile(anchor, file *os.File, root string, authority [32]byte, input bootstrapCompilerInput, uid uint32, executable bool, nodes []bootstrapInstalledNode, aliases []string) (*bootstrapInstalledFile, error) {
	if anchor == nil || file == nil || authority == ([32]byte{}) || input.SHA256 == ([32]byte{}) || input.Bytes == 0 || input.Bytes > uint64(^uint64(0)>>1) ||
		!filepath.IsAbs(root) || filepath.Clean(root) != root || len(root) > 1024 || len(nodes) < 2 || len(nodes) > bootstrapInstalledNodesMax || len(aliases) == 0 || len(aliases) > bootstrapInstalledNodesMax {
		return nil, errors.New("installed file authority/bounds")
	}
	f := &bootstrapInstalledFile{anchor: anchor, file: file, root: root, authority: authority, input: input, byName: make(map[string]int, len(nodes)), aliases: slices.Clone(aliases)}
	for _, n := range nodes {
		if n.Path != "." && (!bootstrapDependencyPath(n.Path) || filepath.IsAbs(n.Path)) || len(n.Link) > 1024 {
			return nil, errors.New("installed graph name/link")
		}
		if _, duplicate := f.byName[n.Path]; duplicate {
			return nil, errors.New("duplicate installed graph node")
		}
		facts, err := bootstrapInstalledStat(n.Initial)
		if err != nil {
			return nil, err
		}
		kind := facts.mode.Type()
		if facts.uid != uid || facts.ino == 0 || facts.links == 0 || facts.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
			kind != os.ModeSymlink && facts.mode.Perm()&0022 != 0 || kind != 0 && kind != os.ModeDir && kind != os.ModeSymlink ||
			(kind == os.ModeSymlink) != (n.Link != "") || n.Path == "." && kind != os.ModeDir {
			return nil, errors.New("unsafe installed graph metadata")
		}
		f.byName[n.Path] = len(f.entries)
		f.entries = append(f.entries, bootstrapInstalledEntry{n.Path, n.Link, facts})
	}
	if _, ok := f.byName["."]; !ok {
		return nil, errors.New("missing installed anchor")
	}
	used := make(map[string]bool)
	seen := make(map[string]bool)
	regular := 0
	var inode bootstrapInstalledFacts
	for _, a := range f.aliases {
		if !bootstrapDependencyPath(a) || filepath.IsAbs(a) || seen[a] {
			return nil, errors.New("installed alias name/duplicate")
		}
		seen[a] = true
		entry, err := f.resolve(a, used)
		if err != nil || entry.facts.mode.Type() != 0 {
			return nil, errors.Join(errors.New("installed alias resolution"), err)
		}
		if inode.ino == 0 {
			inode = entry.facts
		}
		if entry.facts != inode {
			return nil, errors.New("installed aliases do not share exact inode metadata")
		}
	}
	for _, n := range f.entries {
		if !used[n.path] {
			return nil, errors.New("unused installed graph node")
		}
		if n.facts.mode.Type() == 0 {
			regular++
			if n.facts != inode {
				return nil, errors.New("foreign installed graph inode")
			}
		}
	}
	if uint64(regular) != inode.links || uint64(inode.size) != input.Bytes || inode.size <= 0 || executable && inode.mode.Perm()&0111 == 0 {
		return nil, errors.New("installed link/size/executable closure")
	}
	relative, err := filepath.Rel(root, input.Path)
	if err != nil || !seen[relative] || filepath.Join(root, relative) != input.Path {
		return nil, errors.New("installed input route not an approved alias")
	}
	return f, nil
}

// Resolve only the frozen graph, including directory symlinks. Filesystem data
// cannot add a node or normalize a changed link. Relative links may use '..' only
// while remaining inside the authenticated anchor. Cycles/long chains fail closed.
func (f *bootstrapInstalledFile) resolve(name string, used map[string]bool) (bootstrapInstalledEntry, error) {
	used["."] = true
	stack := []string{}
	pending := strings.Split(name, "/")
	links := 0
	current := f.entries[f.byName["."]]
	for steps := 0; len(pending) > 0; steps++ {
		if steps >= bootstrapInstalledNodesMax*33 {
			return bootstrapInstalledEntry{}, errors.New("installed resolution step bound")
		}
		part := pending[0]
		pending = pending[1:]
		if current.facts.mode.Type() != os.ModeDir {
			return bootstrapInstalledEntry{}, errors.New("installed non-directory component")
		}
		if part == "." {
			continue
		}
		if part == ".." {
			if len(stack) == 0 {
				return bootstrapInstalledEntry{}, errors.New("installed link escapes anchor")
			}
			stack = stack[:len(stack)-1]
			parent := "."
			if len(stack) > 0 {
				parent = strings.Join(stack, "/")
			}
			current = f.entries[f.byName[parent]]
			continue
		}
		if !bootstrapDependencyPath(part) || strings.Contains(part, "/") {
			return bootstrapInstalledEntry{}, errors.New("installed link component")
		}
		path := strings.Join(append(slices.Clone(stack), part), "/")
		index, ok := f.byName[path]
		if !ok {
			return bootstrapInstalledEntry{}, errors.New("installed route outside graph")
		}
		n := f.entries[index]
		used[path] = true
		if n.facts.mode.Type() == os.ModeSymlink {
			links++
			if links > 32 {
				return bootstrapInstalledEntry{}, errors.New("installed symlink cycle/hop bound")
			}
			target := n.link
			if filepath.IsAbs(target) {
				prefix := f.root
				if prefix != "/" {
					prefix += "/"
				}
				if !strings.HasPrefix(target, prefix) {
					return bootstrapInstalledEntry{}, errors.New("installed absolute link outside anchor")
				}
				target = strings.TrimPrefix(target, prefix)
				stack = nil
				current = f.entries[f.byName["."]]
			}
			pending = append(strings.Split(target, "/"), pending...)
			continue
		}
		stack = append(stack, part)
		current = n
	}
	return current, nil
}

func (f *bootstrapInstalledFile) metadata(guard func() error) error {
	if f == nil || guard == nil {
		return errors.New("missing installed guard")
	}
	// Check before/after each bounded metadata operation, preserving the deadline,
	// cancellation and independent VM guard error. No timeout goroutine is created.
	check := func(operation func() error) error {
		if err := guard(); err != nil {
			return err
		}
		original := operation()
		return errors.Join(original, guard())
	}
	if err := check(func() error {
		canonical, err := filepath.EvalSymlinks(f.root)
		if err != nil || canonical != f.root {
			return errors.Join(errors.New("installed anchor route drift"), err)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, n := range f.entries {
		if err := check(func() error {
			info, err := os.Lstat(filepath.Join(f.root, n.path))
			if err != nil {
				return err
			}
			current, err := bootstrapInstalledStat(info)
			if err != nil || current != n.facts {
				return errors.Join(errors.New("installed node metadata drift"), err)
			}
			return nil
		}); err != nil {
			return err
		}
		if n.link != "" {
			if err := check(func() error {
				target, err := os.Readlink(filepath.Join(f.root, n.path))
				if err != nil || target != n.link {
					return errors.Join(errors.New("installed symlink target drift"), err)
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
	for i, file := range []*os.File{f.anchor, f.file} {
		if err := check(func() error {
			info, err := file.Stat()
			if err != nil {
				return err
			}
			current, err := bootstrapInstalledStat(info)
			expected := f.entries[f.byName["."]].facts
			if i == 1 {
				n, e := f.resolve(f.aliases[0], make(map[string]bool))
				if e != nil {
					return e
				}
				expected = n.facts
			}
			access, ae := bootstrapAccess(file)
			flags, fe := bootstrapDescriptorFlags(file)
			if err != nil || current != expected || ae != nil || fe != nil || access != syscall.O_RDONLY || flags != syscall.FD_CLOEXEC {
				return errors.Join(errors.New("installed held descriptor drift"), err, ae, fe)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Hash only the held inode through bounded ReadAt calls; never open an alias or
// execute the tool. Callers retain actual installation/write-exclusion authority
// and the original preparation/guest/host clocks. This is not an atomic snapshot
// against a hostile writer or a substitute for native closure qualification.
func (f *bootstrapInstalledFile) verify(authority [32]byte, guard func() error) error {
	if f == nil || authority == ([32]byte{}) || authority != f.authority {
		return errors.New("installed authority mismatch")
	}
	if err := f.metadata(guard); err != nil {
		return err
	}
	h := sha256.New()
	buffer := make([]byte, 128<<10)
	for offset := uint64(0); offset < f.input.Bytes; {
		if err := guard(); err != nil {
			return err
		}
		want := int(min(uint64(len(buffer)), f.input.Bytes-offset))
		n, original := f.file.ReadAt(buffer[:want], int64(offset))
		after := guard()
		if n != want || original != nil || after != nil {
			return errors.Join(errors.New("installed held read incomplete"), original, after)
		}
		_, _ = h.Write(buffer[:n])
		offset += uint64(n)
	}
	if err := f.metadata(guard); err != nil {
		return err
	}
	if !slices.Equal(h.Sum(nil), f.input.SHA256[:]) {
		return errors.New("installed held digest drift")
	}
	return nil
}

// The set is a native Check building block: all held tools/loaders/libraries must
// belong to the SAME previously admitted input authority and compiler closure.
// It does not infer a complete transitive runtime inventory from this list.
func checkBootstrapInstalledFiles(files []*bootstrapInstalledFile, authority [32]byte, inputs []bootstrapCompilerInput, guard func() error) error {
	if len(files) == 0 || len(files) > bootstrapInstalledNodesMax || len(inputs) == 0 || len(inputs) > bootstrapDependencyFilesMax || guard == nil {
		return errors.New("installed file set bounds/guard")
	}
	_, err := newBootstrapDependencyClosure(inputs)
	if err != nil {
		return err
	}
	admitted := make(map[string]bootstrapCompilerInput, len(inputs))
	for _, input := range inputs {
		admitted[input.Path] = input
	}
	// No callback may replace a later member or rewrite expected graph facts.
	// Bound before copying, then use only these private snapshots for the handoff.
	frozen := make([]bootstrapInstalledFile, len(files))
	seen := make(map[string]bool)
	for i, f := range files {
		if f == nil || seen[f.input.Path] || admitted[f.input.Path] != f.input || f.authority != authority ||
			len(f.entries) < 2 || len(f.entries) > bootstrapInstalledNodesMax || len(f.byName) != len(f.entries) || len(f.aliases) == 0 || len(f.aliases) > bootstrapInstalledNodesMax {
			return errors.New("installed file outside prior input authority/closure")
		}
		seen[f.input.Path] = true
		frozen[i] = *f
		frozen[i].entries = slices.Clone(f.entries)
		frozen[i].byName = maps.Clone(f.byName)
		frozen[i].aliases = slices.Clone(f.aliases)
	}
	for i := range frozen {
		if err := frozen[i].verify(authority, guard); err != nil {
			return err
		}
	}
	// A later member's read must not hide drift in an earlier verified member.
	// Recheck original facts, without granting a new digest/time window or lock.
	for i := range frozen {
		if err := frozen[i].metadata(guard); err != nil {
			return err
		}
	}

	return nil
}

// Validate the image runtime's direct files before any installed read, then check
// the complete producer-supplied held set. Native authority must separately prove
// that this set includes every transitive dependency and tool/loader search route.
func checkBootstrapInstalledRuntime(files []*bootstrapInstalledFile, authority [32]byte, inputs []bootstrapCompilerInput, profiles [3]bootstrapELFProfile, guard func() error) error {
	closure, err := newBootstrapDependencyClosure(inputs)
	if err != nil {
		return err
	}
	if err := closure.checkRuntimeProfiles(profiles); err != nil {
		return err
	}
	held := make(map[string]bootstrapCompilerInput)
	if len(files) > bootstrapInstalledNodesMax {
		return errors.New("installed runtime file bound")
	}
	for _, f := range files {
		if f != nil {
			held[f.input.Path] = f.input
		}
	}
	for _, p := range profiles {
		if p.Linkage == bootstrapELFStatic {
			continue
		}
		if held[p.Loader.Path] != p.Loader {
			return errors.New("ELF loader lacks held installed guard")
		}
		for _, lib := range p.Libraries {
			if held[lib.File.Path] != lib.File {
				return errors.New("ELF library lacks held installed guard")
			}
		}
	}
	return checkBootstrapInstalledFiles(files, authority, inputs, guard)
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Actual disposable host files/links/FDs; provenance and expected installation
// are explicitly synthetic. No base file is changed or tool/child executed.
type installedFixture struct {
	root         string
	anchor, file *os.File
	authority    [32]byte
	input        bootstrapCompilerInput
	nodes        []bootstrapInstalledNode
	aliases      []string
	content      []byte
}

func newInstalledFixture(t testing.TB) *installedFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &installedFixture{root: root, authority: sha256.Sum256([]byte("synthetic installed authority")), content: bytes.Repeat([]byte("synthetic tool bytes\n"), 17000)}
	for _, dir := range []string{"bin", "libexec"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(root, "libexec/compiler")
	if err := os.WriteFile(tool, f.content, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(tool, filepath.Join(root, "bin/clang")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("clang", filepath.Join(root, "bin/cc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("libexec", filepath.Join(root, "tools")); err != nil {
		t.Fatal(err)
	}
	f.aliases = []string{"bin/cc", "bin/clang", "libexec/compiler", "tools/compiler"}
	for _, name := range []string{".", "bin", "libexec", "libexec/compiler", "bin/clang", "bin/cc", "tools"} {
		info, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		n := bootstrapInstalledNode{Path: name, Initial: info}
		if info.Mode()&os.ModeSymlink != 0 {
			n.Link, err = os.Readlink(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
		}
		f.nodes = append(f.nodes, n)
	}
	f.anchor, err = os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.anchor.Close() })
	f.file, err = os.Open(tool)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.file.Close() })
	f.input = bootstrapCompilerInput{Path: filepath.Join(root, "bin/cc"), Bytes: uint64(len(f.content)), SHA256: sha256.Sum256(f.content)}
	return f
}
func (f *installedFixture) build() (*bootstrapInstalledFile, error) {
	return newBootstrapInstalledFile(f.anchor, f.file, f.root, f.authority, f.input, uint32(os.Geteuid()), true, f.nodes, f.aliases)
}
func installedNoDeadline() error { return nil } // Host-only guard; never native authority.

func TestBootstrapInstalledAliasesAndHeldBytes(t *testing.T) {
	f := newInstalledFixture(t)
	held, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	guard := func() error { calls++; return nil }
	if err := held.verify(f.authority, guard); err != nil {
		t.Fatal(err)
	}
	if calls != 2*(2+2*len(f.nodes)+4+4)+2*((len(f.content)+(128<<10)-1)/(128<<10)) {
		t.Fatal("guard/read inventory", calls)
	}
	offset, err := f.file.Seek(0, 1)
	if err != nil || offset != 0 {
		t.Fatal("ReadAt moved shared offset", offset, err)
	}
	if err := checkBootstrapInstalledFiles([]*bootstrapInstalledFile{held}, f.authority, []bootstrapCompilerInput{f.input}, guard); err != nil {
		t.Fatal(err)
	}
	// Alias support belongs solely to installed files. Private routes remain strict.
	info, err := f.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	private := bootstrapRoute{file: f.file, path: filepath.Join(f.root, "libexec/compiler"), initial: info, access: syscall.O_RDONLY, cap: int64(len(f.content))}
	if err := private.verify(uint32(os.Geteuid()), true, installedNoDeadline); err == nil {
		t.Fatal("private route accepted base-style hard links")
	}
}

func TestBootstrapInstalledGraphRejectsBeforeReading(t *testing.T) {
	cases := map[string]func(*installedFixture){
		"authority":          func(f *installedFixture) { f.authority = [32]byte{} },
		"digest":             func(f *installedFixture) { f.input.SHA256 = [32]byte{} },
		"zero-size":          func(f *installedFixture) { f.input.Bytes = 0 },
		"overflow-size":      func(f *installedFixture) { f.input.Bytes = ^uint64(0) },
		"wrong-size":         func(f *installedFixture) { f.input.Bytes++ },
		"outside-input":      func(f *installedFixture) { f.input.Path = filepath.Join(f.root, "foreign") },
		"noncanonical-input": func(f *installedFixture) { f.input.Path = f.root + "/bin/../bin/cc" },
		"relative-root":      func(f *installedFixture) { f.root = "relative" },
		"missing-anchor":     func(f *installedFixture) { f.nodes = f.nodes[1:] },
		"missing-directory":  func(f *installedFixture) { f.nodes = append(f.nodes[:1], f.nodes[2:]...) },
		"duplicate-node":     func(f *installedFixture) { f.nodes = append(f.nodes, f.nodes[1]) },
		"too-many-nodes":     func(f *installedFixture) { f.nodes = make([]bootstrapInstalledNode, bootstrapInstalledNodesMax+1) },
		"missing-info":       func(f *installedFixture) { f.nodes[1].Initial = nil },
		"absolute-node":      func(f *installedFixture) { f.nodes[1].Path = "/bin" },
		"traversal-node":     func(f *installedFixture) { f.nodes[1].Path = "../bin" },
		"no-aliases":         func(f *installedFixture) { f.aliases = nil },
		"duplicate-alias":    func(f *installedFixture) { f.aliases = append(f.aliases, f.aliases[0]) },
		"unknown-alias":      func(f *installedFixture) { f.aliases = append(f.aliases, "bin/unknown") },
		"directory-alias":    func(f *installedFixture) { f.aliases = append(f.aliases, "bin") },
		"unused-node":        func(f *installedFixture) { f.aliases = []string{"bin/clang", "libexec/compiler", "tools/compiler"} },
		"cycle":              func(f *installedFixture) { f.nodes[5].Link = "cc" },
		"escape":             func(f *installedFixture) { f.nodes[5].Link = "../../outside" },
		"missing-link":       func(f *installedFixture) { f.nodes[5].Link = "" },
		"link-on-regular":    func(f *installedFixture) { f.nodes[4].Link = "clang" },
		"foreign-target":     func(f *installedFixture) { f.nodes[5].Link = "/foreign/cc" },
		"file-as-directory":  func(f *installedFixture) { f.aliases = append(f.aliases, "bin/clang/cc") },
		"unlisted-hardlink":  func(f *installedFixture) { f.nodes = append(f.nodes[:4], f.nodes[5:]...) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInstalledFixture(t)
			mutate(f)
			if _, err := f.build(); err == nil {
				t.Fatal("accepted malformed prior graph")
			}
		})
	}
}

func TestBootstrapInstalledCurrentDrift(t *testing.T) {
	cases := map[string]func(*testing.T, *installedFixture){
		"bytes-restored-mtime": func(t *testing.T, f *installedFixture) {
			info, err := f.file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.Clone(f.content)
			changed[17] ^= 1
			if err := os.WriteFile(filepath.Join(f.root, "bin/clang"), changed, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(filepath.Join(f.root, "bin/clang"), info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
		},
		"extra-hardlink": func(t *testing.T, f *installedFixture) {
			if err := os.Link(filepath.Join(f.root, "bin/clang"), filepath.Join(f.root, "extra")); err != nil {
				t.Fatal(err)
			}
		},
		"missing-alias": func(t *testing.T, f *installedFixture) {
			if err := os.Remove(filepath.Join(f.root, "bin/cc")); err != nil {
				t.Fatal(err)
			}
		},
		"symlink-replaced": func(t *testing.T, f *installedFixture) {
			p := filepath.Join(f.root, "bin/cc")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../libexec/compiler", p); err != nil {
				t.Fatal(err)
			}
		},
		"directory-alias-replaced": func(t *testing.T, f *installedFixture) {
			p := filepath.Join(f.root, "tools")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("bin", p); err != nil {
				t.Fatal(err)
			}
		},
		"group-writable": func(t *testing.T, f *installedFixture) {
			if err := os.Chmod(filepath.Join(f.root, "bin/clang"), 0775); err != nil {
				t.Fatal(err)
			}
		},
		"size": func(t *testing.T, f *installedFixture) {
			if err := os.Truncate(filepath.Join(f.root, "bin/clang"), 1); err != nil {
				t.Fatal(err)
			}
		},
		"closed-tool": func(t *testing.T, f *installedFixture) {
			if err := f.file.Close(); err != nil {
				t.Fatal(err)
			}
		},
		"closed-anchor": func(t *testing.T, f *installedFixture) {
			if err := f.anchor.Close(); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInstalledFixture(t)
			held, err := f.build()
			if err != nil {
				t.Fatal(err)
			}
			mutate(t, f)
			if err := held.verify(f.authority, installedNoDeadline); err == nil {
				t.Fatal("accepted drift")
			}
		})
	}
}

func TestBootstrapInstalledGuardAndReadFailures(t *testing.T) {
	for _, position := range []int{1, 2, 24, 25, 26, 27, 30, 31, 54} {
		t.Run(strings.Repeat("x", position), func(t *testing.T) {
			f := newInstalledFixture(t)
			held, err := f.build()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			original := errors.New("original preparation/VM expiration")
			err = held.verify(f.authority, func() error {
				calls++
				if calls == position {
					return original
				}
				return nil
			})
			if !errors.Is(err, original) {
				t.Fatal("lost guard failure", position, calls, err)
			}
		})
	}
	t.Run("short-held-read", func(t *testing.T) {
		f := newInstalledFixture(t)
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		err = held.verify(f.authority, func() error {
			calls++
			if calls == 25 {
				return os.Truncate(filepath.Join(f.root, "bin/clang"), 1)
			}
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "held read incomplete") {
			t.Fatal(err)
		}
	})
	t.Run("mutation-after-first-chunk", func(t *testing.T) {
		f := newInstalledFixture(t)
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		info, err := f.file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		err = held.verify(f.authority, func() error {
			calls++
			if calls == 26 {
				changed := bytes.Clone(f.content)
				changed[(128<<10)+1] ^= 1
				if err := os.WriteFile(filepath.Join(f.root, "bin/clang"), changed, 0755); err != nil {
					return err
				}
				return os.Chtimes(filepath.Join(f.root, "bin/clang"), info.ModTime(), info.ModTime())
			}
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "node metadata drift") {
			t.Fatal(err)
		}
	})
}

func TestBootstrapInstalledSetPriorClosure(t *testing.T) {
	for _, name := range []string{"nil", "duplicate", "authority", "size", "digest", "path", "bad-closure", "nil-guard"} {
		t.Run(name, func(t *testing.T) {
			f := newInstalledFixture(t)
			held, err := f.build()
			if err != nil {
				t.Fatal(err)
			}
			files := []*bootstrapInstalledFile{held}
			inputs := []bootstrapCompilerInput{f.input}
			authority := f.authority
			guardCalls := 0
			guard := func() error { guardCalls++; return nil }
			switch name {
			case "nil":
				files[0] = nil
			case "duplicate":
				files = append(files, held)
			case "authority":
				authority = sha256.Sum256([]byte("other"))
			case "size":
				inputs[0].Bytes++
			case "digest":
				inputs[0].SHA256[0] ^= 1
			case "path":
				inputs[0].Path += "-foreign"
			case "bad-closure":
				inputs = append(inputs, inputs[0])
			case "nil-guard":
				guard = nil
			}
			if err := checkBootstrapInstalledFiles(files, authority, inputs, guard); err == nil || guardCalls != 0 {
				t.Fatal("bad prior closure performed current read", err, guardCalls)
			}
		})
	}
}

func TestBootstrapInstalledRuntimeConnectedClosure(t *testing.T) {
	loader, library := newInstalledFixture(t), newInstalledFixture(t)
	a, err := loader.build()
	if err != nil {
		t.Fatal(err)
	}
	b, err := library.build()
	if err != nil {
		t.Fatal(err)
	}
	p := bootstrapELFTestProfile(true)
	p.Loader = loader.input
	p.Libraries[0].File = library.input
	profiles := [3]bootstrapELFProfile{p, p, p}
	inputs := []bootstrapCompilerInput{loader.input, library.input}
	if err := checkBootstrapInstalledRuntime([]*bootstrapInstalledFile{a, b}, loader.authority, inputs, profiles, installedNoDeadline); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing-loader", "missing-library", "different-loader-bytes", "different-library-digest", "unheld-library", "foreign-authority"} {
		t.Run(name, func(t *testing.T) {
			prior := append([]bootstrapCompilerInput(nil), inputs...)
			held := []*bootstrapInstalledFile{a, b}
			authority := loader.authority
			switch name {
			case "missing-loader":
				prior = prior[1:]
			case "missing-library":
				prior = prior[:1]
			case "different-loader-bytes":
				prior[0].Bytes++
			case "different-library-digest":
				prior[1].SHA256[0] ^= 1
			case "unheld-library":
				held = held[:1]
			case "foreign-authority":
				authority[0] ^= 1
			}
			calls := 0
			if err := checkBootstrapInstalledRuntime(held, authority, prior, profiles, func() error { calls++; return nil }); err == nil || calls != 0 {
				t.Fatal("runtime closure performed reads before complete binding", err, calls)
			}
		})
	}
}

func TestBootstrapInstalledFrozenGraphAndFDs(t *testing.T) {
	t.Run("snapshot", func(t *testing.T) {
		f := newInstalledFixture(t)
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		f.nodes[5].Link = "changed"
		f.nodes[0].Path = "foreign"
		f.aliases[0] = "foreign"
		f.input.SHA256[0] ^= 1
		if err := held.verify(f.authority, installedNoDeadline); err != nil {
			t.Fatal("mutable expected graph", err)
		}
	})
	t.Run("read-write", func(t *testing.T) {
		f := newInstalledFixture(t)
		rw, err := os.OpenFile(filepath.Join(f.root, "bin/clang"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer rw.Close()
		f.file = rw
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		if err := held.verify(f.authority, installedNoDeadline); err == nil {
			t.Fatal("accepted writable descriptor")
		}
	})
	t.Run("inherited-fd", func(t *testing.T) {
		f := newInstalledFixture(t)
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.file.Fd(), syscall.F_SETFD, 0); errno != 0 {
			t.Fatal(errno)
		}
		defer syscall.CloseOnExec(int(f.file.Fd()))
		if err := held.verify(f.authority, installedNoDeadline); err == nil {
			t.Fatal("accepted inheritable descriptor")
		}
	})
	t.Run("absolute-link", func(t *testing.T) {
		f := newInstalledFixture(t)
		path := filepath.Join(f.root, "bin/cc")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(f.root, "libexec/compiler")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		for i := range f.nodes {
			info, err := os.Lstat(filepath.Join(f.root, f.nodes[i].Path))
			if err != nil {
				t.Fatal(err)
			}
			f.nodes[i].Initial = info
			if f.nodes[i].Path == "bin/cc" {
				f.nodes[i].Link = target
			}
		}
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		if err := held.verify(f.authority, installedNoDeadline); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzBootstrapInstalledGraph(f *testing.F) {
	fixture := newInstalledFixture(f)
	f.Add("bin/cc", "clang")
	f.Add("../outside", "../../foreign")
	f.Add("bin/cc", "cc")
	f.Fuzz(func(t *testing.T, name, target string) {
		if len(name) > 2048 || len(target) > 2048 {
			return
		}
		nodes := append([]bootstrapInstalledNode(nil), fixture.nodes...)
		nodes[5].Path = name
		nodes[5].Link = target
		_, _ = newBootstrapInstalledFile(fixture.anchor, fixture.file, fixture.root, fixture.authority, fixture.input, uint32(os.Geteuid()), true, nodes, fixture.aliases)
	})
}

func TestBootstrapInstalledLinkWalkDoesNotLexicallyClean(t *testing.T) {
	// A symlink followed by '..' walks the resolved directory, rather than the
	// lexical link parent. Reject a target whose real walk leaves this graph.
	f := newInstalledFixture(t)
	f.nodes[5].Link = "../tools/../bin/clang"
	held, err := f.build()
	if err != nil {
		t.Fatal("safe resolved parent walk rejected", err)
	}
	_ = held // Expected bytes differ from actual readlink; current read must fail.
	if err := held.verify(f.authority, installedNoDeadline); err == nil {
		t.Fatal("changed readlink admitted")
	}
	f.nodes[6].Link = "libexec/compiler"
	// tools is now a file, so tools/.. must fail, even if lexical Clean could hide it.
	if _, err := f.build(); err == nil {
		t.Fatal("normalized away non-directory before parent component")
	}
}

type installedChangedInfo struct {
	os.FileInfo
	stat *syscall.Stat_t
	mode os.FileMode
}

func (i installedChangedInfo) Sys() any          { return i.stat }
func (i installedChangedInfo) Mode() os.FileMode { return i.mode }

func TestBootstrapInstalledExpectedMetadataSafety(t *testing.T) {
	for _, kind := range []string{"foreign-uid", "zero-inode", "zero-links", "wrong-links", "foreign-inode", "foreign-group", "writable", "setuid", "setgid", "sticky", "device", "nil-stat", "nonexecutable"} {
		t.Run(kind, func(t *testing.T) {
			f := newInstalledFixture(t)
			for _, index := range []int{3, 4} {
				info := f.nodes[index].Initial
				original := info.Sys().(*syscall.Stat_t)
				stat := *original
				changed := installedChangedInfo{FileInfo: info, stat: &stat, mode: info.Mode()}
				switch kind {
				case "foreign-uid":
					stat.Uid++
				case "zero-inode":
					stat.Ino = 0
				case "zero-links":
					stat.Nlink = 0
				case "wrong-links":
					stat.Nlink++
				case "foreign-inode":
					if index == 4 {
						stat.Ino++
					}
				case "foreign-group":
					if index == 4 {
						stat.Gid++
					}
				case "writable":
					changed.mode = 0777
				case "setuid":
					changed.mode |= os.ModeSetuid
				case "setgid":
					changed.mode |= os.ModeSetgid
				case "sticky":
					changed.mode |= os.ModeSticky
				case "device":
					changed.mode |= os.ModeDevice
				case "nil-stat":
					changed.stat = nil
				case "nonexecutable":
					changed.mode = 0644
				}
				f.nodes[index].Initial = changed
			}
			if _, err := f.build(); err == nil {
				t.Fatal("accepted unsafe expected metadata")
			}
		})
	}
	t.Run("frozen-stat-values", func(t *testing.T) {
		f := newInstalledFixture(t)
		original := f.nodes[3].Initial.Sys().(*syscall.Stat_t)
		held, err := f.build()
		if err != nil {
			t.Fatal(err)
		}
		original.Uid++
		if err := held.verify(f.authority, installedNoDeadline); err != nil {
			t.Fatal("retained mutable Stat pointer", err)
		}
	})
}

// The guard injects changes at known operation boundaries; expected facts still
// come from the original fixture, never from the changed object or native run.
func TestBootstrapInstalledSetHandoff(t *testing.T) {
	for _, kind := range []string{"earlier-file", "replace-later-file", "rewrite-later-graph"} {
		t.Run(kind, func(t *testing.T) {
			first, second, foreign := newInstalledFixture(t), newInstalledFixture(t), newInstalledFixture(t)
			a, err := first.build()
			if err != nil {
				t.Fatal(err)
			}
			b, err := second.build()
			if err != nil {
				t.Fatal(err)
			}
			c, err := foreign.build()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			if err := a.verify(first.authority, func() error { calls++; return nil }); err != nil {
				t.Fatal(err)
			}
			boundary := calls + 1
			if kind != "earlier-file" {
				boundary = 1
			}
			files := []*bootstrapInstalledFile{a, b}
			count := 0
			guard := func() error {
				count++
				if count == boundary {
					target := first.file.Name()
					if kind != "earlier-file" {
						target = second.file.Name()
					}
					if err := os.Chmod(target, 0700); err != nil {
						return err
					}
					if kind == "replace-later-file" {
						files[1] = c
					}
					if kind == "rewrite-later-graph" {
						info, err := second.file.Stat()
						if err != nil {
							return err
						}
						facts, err := bootstrapInstalledStat(info)
						if err != nil {
							return err
						}
						for i := range b.entries {
							if b.entries[i].facts.mode.IsRegular() {
								b.entries[i].facts = facts
							}
						}
					}
				}
				return nil
			}
			if err := checkBootstrapInstalledFiles(files, first.authority, []bootstrapCompilerInput{first.input, second.input}, guard); err == nil {
				t.Fatal("accepted changed installed set", kind)
			}
		})
	}
}

func TestBootstrapInstalledRestoredMetadata(t *testing.T) {
	for _, name := range []string{".", "libexec/compiler"} {
		t.Run(name, func(t *testing.T) {
			fixture := newInstalledFixture(t)
			f, err := fixture.build()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(fixture.root, name)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, info.Mode().Perm()); err != nil {
				t.Fatal(err)
			}
			if err := f.verify(fixture.authority, installedNoDeadline); err == nil {
				t.Fatal("accepted restored metadata")
			}
		})
	}
}

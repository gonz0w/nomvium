// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	bootstrapELFStatic       = 1
	bootstrapELFDynamic      = 2
	bootstrapELFProgramsMax  = 128
	bootstrapELFLibrariesMax = 16
	bootstrapELFDynamicMax   = 256
	bootstrapELFStringsMax   = 1 << 20
)

type bootstrapELFLibrary struct {
	Name string
	File bootstrapCompilerInput
}

// Independently authenticated expected facts, supplied BEFORE any compiler runs.
// No profile is learned from the image being admitted. This private policy data
// is not a native ABI observation, installation proof, wire format or CLI input.
type bootstrapELFProfile struct {
	ABI                         [32]byte
	OSABI, ABIVersion           byte
	Type                        elf.Type
	Flags                       uint32
	Linkage                     int
	Loader                      bootstrapCompilerInput
	Libraries                   []bootstrapELFLibrary
	Tags                        []elf.DynTag
	DynamicFlags, DynamicFlags1 uint64
}

func bootstrapELFTagSupported(t elf.DynTag) bool {
	switch t {
	case elf.DT_NEEDED, elf.DT_PLTRELSZ, elf.DT_PLTGOT, elf.DT_HASH, elf.DT_STRTAB, elf.DT_SYMTAB,
		elf.DT_RELA, elf.DT_RELASZ, elf.DT_RELAENT, elf.DT_STRSZ, elf.DT_SYMENT, elf.DT_INIT, elf.DT_FINI,
		elf.DT_REL, elf.DT_RELSZ, elf.DT_RELENT, elf.DT_PLTREL, elf.DT_DEBUG, elf.DT_JMPREL,
		elf.DT_BIND_NOW, elf.DT_INIT_ARRAY, elf.DT_FINI_ARRAY, elf.DT_INIT_ARRAYSZ, elf.DT_FINI_ARRAYSZ,
		elf.DT_PREINIT_ARRAY, elf.DT_PREINIT_ARRAYSZ, elf.DT_FLAGS, elf.DT_FLAGS_1, elf.DT_GNU_HASH,
		elf.DT_RELACOUNT, elf.DT_RELCOUNT, elf.DT_VERSYM, elf.DT_VERDEF, elf.DT_VERDEFNUM,
		elf.DT_VERNEED, elf.DT_VERNEEDNUM:
		return true
	}
	// In particular, no RPATH/RUNPATH, SONAME, audit, config, auxiliary/filter
	// loading, text relocations or unknown platform tags are silently admitted.
	return false
}

func (p bootstrapELFProfile) snapshot() bootstrapELFProfile {
	// Preserve one excess item for rejection without copying an unbounded input.
	p.Libraries = slices.Clone(p.Libraries[:min(len(p.Libraries), bootstrapELFLibrariesMax+1)])
	p.Tags = slices.Clone(p.Tags[:min(len(p.Tags), bootstrapELFDynamicMax+1)])
	return p
}

func (p bootstrapELFProfile) identity() ([32]byte, error) {
	bad := func() ([32]byte, error) { return [32]byte{}, errors.New("invalid independently admitted ELF profile") }
	if p.ABI == ([32]byte{}) || p.Type != elf.ET_EXEC && p.Type != elf.ET_DYN || len(p.Libraries) > bootstrapELFLibrariesMax || len(p.Tags) > bootstrapELFDynamicMax {
		return bad()
	}
	if p.Linkage == bootstrapELFStatic {
		if p.Loader != (bootstrapCompilerInput{}) || len(p.Libraries) != 0 || len(p.Tags) != 0 || p.DynamicFlags != 0 || p.DynamicFlags1 != 0 {
			return bad()
		}
	} else if p.Linkage != bootstrapELFDynamic || !strings.HasPrefix(p.Loader.Path, "/") || !bootstrapDependencyPath(p.Loader.Path) || len(p.Loader.Path) >= 1024 || p.Loader.Bytes == 0 || p.Loader.SHA256 == ([32]byte{}) || len(p.Libraries) == 0 || len(p.Tags) == 0 {
		return bad()
	}
	h := sha256.New()
	fmt.Fprintf(h, "bootstrap-elf-profile\t1\n%x\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", p.ABI, p.OSABI, p.ABIVersion, p.Type, p.Flags, p.Linkage, p.DynamicFlags, p.DynamicFlags1)
	fmt.Fprintf(h, "%s\t%d\t%x\n", p.Loader.Path, p.Loader.Bytes, p.Loader.SHA256)
	seenNames, seenFiles := map[string]bool{}, map[string]bool{}
	seenFiles[p.Loader.Path] = true
	for _, lib := range p.Libraries {
		if !bootstrapDependencyPath(lib.Name) || strings.Contains(lib.Name, "/") || !strings.HasPrefix(lib.File.Path, "/") || !bootstrapDependencyPath(lib.File.Path) || lib.File.Bytes == 0 || lib.File.SHA256 == ([32]byte{}) || seenNames[lib.Name] || seenFiles[lib.File.Path] {
			return bad()
		}
		seenNames[lib.Name], seenFiles[lib.File.Path] = true, true
		fmt.Fprintf(h, "%s\t%s\t%d\t%x\n", lib.Name, lib.File.Path, lib.File.Bytes, lib.File.SHA256)
	}
	seenTags := map[elf.DynTag]bool{}
	needed := 0
	for _, tag := range p.Tags {
		if !bootstrapELFTagSupported(tag) || seenTags[tag] && tag != elf.DT_NEEDED {
			return bad()
		}
		seenTags[tag] = true
		if tag == elf.DT_NEEDED {
			needed++
		}
		fmt.Fprintf(h, "%d\n", tag)
	}
	if p.Linkage == bootstrapELFDynamic && (!seenTags[elf.DT_STRTAB] || !seenTags[elf.DT_STRSZ] || needed != len(p.Libraries) || p.DynamicFlags != 0 && !seenTags[elf.DT_FLAGS] || p.DynamicFlags1 != 0 && !seenTags[elf.DT_FLAGS_1]) {
		return bad()
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func bootstrapELFProfilesIdentity(profiles [3]bootstrapELFProfile) ([32]byte, error) {
	h := sha256.New()
	for i, p := range profiles {
		d, e := p.identity()
		if e != nil {
			return [32]byte{}, e
		}
		fmt.Fprintf(h, "%d\t%x\n", i, d)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// Expected loader/direct-library rows must be part of the SAME immutable input
// closure as the compiler sources. A separately hashed profile must not silently
// introduce different bytes at a previously admitted path. Native Check still
// authenticates the complete transitive runtime and actual held alias graph.
func (c bootstrapDependencyClosure) checkRuntimeProfiles(profiles [3]bootstrapELFProfile) error {
	for _, p := range profiles {
		if _, err := p.identity(); err != nil {
			return err
		}
		if p.Linkage == bootstrapELFStatic {
			continue
		}
		if c.files[p.Loader.Path] != p.Loader {
			return errors.New("ELF loader outside prior compiler input closure")
		}
		for _, lib := range p.Libraries {
			if c.files[lib.File.Path] != lib.File {
				return errors.New("ELF library outside prior compiler input closure")
			}
		}
	}
	return nil
}

// Program-header-only ELF64/LE/amd64 metadata policy. Never parses section tables,
// loads a library, executes the image or opens any path obtained from its bytes.
// Guarded bounded reads are cooperative; independent VM containment remains required.
func checkBootstrapELF(input io.ReaderAt, size int64, profile bootstrapELFProfile, guard func() error) error {
	if input == nil || size < 64 || size > 64<<20 || guard == nil {
		return errors.New("missing/bounded held ELF input")
	}
	if _, e := profile.identity(); e != nil {
		return e
	}
	read := func(off uint64, n uint64) ([]byte, error) {
		if off > uint64(size) || n > uint64(size)-off || n > bootstrapELFStringsMax {
			return nil, errors.New("ELF file range/read bound")
		}
		if e := guard(); e != nil {
			return nil, e
		}
		b := make([]byte, int(n))
		got, original := input.ReadAt(b, int64(off))
		after := guard()
		if original != nil || got != len(b) || after != nil {
			return nil, errors.Join(errors.New("incomplete held ELF read"), original, after)
		}

		return b, nil
	}
	decode := func(data []byte, v any) error { return binary.Read(bytes.NewReader(data), binary.LittleEndian, v) }
	data, e := read(0, 64)
	if e != nil {
		return e
	}
	var header elf.Header64
	if e := decode(data, &header); e != nil {
		return e
	}
	if !bytes.Equal(header.Ident[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}) || header.Ident[7] != profile.OSABI || header.Ident[8] != profile.ABIVersion || !bytes.Equal(header.Ident[9:], make([]byte, 7)) || elf.Type(header.Type) != profile.Type || elf.Machine(header.Machine) != elf.EM_X86_64 || header.Version != 1 || header.Flags != profile.Flags || header.Ehsize != 64 || header.Phentsize != 56 || header.Phnum == 0 || header.Phnum > bootstrapELFProgramsMax || header.Phoff < 64 || header.Entry == 0 {
		return errors.New("ELF target/header/profile mismatch")
	}
	data, e = read(header.Phoff, uint64(header.Phnum)*56)
	if e != nil {
		return e
	}
	var loads []elf.Prog64
	var interp, dynamic *elf.Prog64
	var previousEnd uint64
	entry := false
	for i := 0; i < int(header.Phnum); i++ {
		var p elf.Prog64
		if e := decode(data[i*56:(i+1)*56], &p); e != nil {
			return e
		}
		if p.Type == uint32(elf.PT_NULL) {
			continue
		}
		if p.Off > uint64(size) || p.Filesz > uint64(size)-p.Off || p.Memsz > ^uint64(0)-p.Vaddr {
			return errors.New("ELF segment range overflow")
		}
		switch elf.ProgType(p.Type) {
		case elf.PT_LOAD:
			if p.Filesz > p.Memsz || len(loads) > 0 && p.Vaddr < previousEnd || p.Align > 1 && (p.Align&(p.Align-1) != 0 || p.Vaddr%p.Align != p.Off%p.Align) {
				return errors.New("ELF load geometry/alias")
			}
			previousEnd = p.Vaddr + p.Memsz
			loads = append(loads, p)
			if p.Flags&uint32(elf.PF_X) != 0 && header.Entry >= p.Vaddr && header.Entry-p.Vaddr < p.Filesz {
				entry = true
			}
		case elf.PT_INTERP:
			if interp != nil || len(loads) != 0 || p.Filesz < 2 || p.Filesz > 1024 {
				return errors.New("ELF interpreter inventory")
			}
			copy := p
			interp = &copy
		case elf.PT_DYNAMIC:
			if dynamic != nil || p.Filesz < 16 || p.Filesz%16 != 0 || p.Filesz > (bootstrapELFDynamicMax+1)*16 {
				return errors.New("ELF dynamic inventory")
			}
			copy := p
			dynamic = &copy
		}
	}
	if !entry {
		return errors.New("ELF entry outside file-backed executable load")
	}
	if profile.Linkage == bootstrapELFStatic {
		if interp != nil || dynamic != nil {
			return errors.New("unexpected dynamic ELF image")
		}
		return guard()
	}
	if interp == nil || dynamic == nil {
		return errors.New("missing ELF loader/dynamic metadata")
	}
	data, e = read(interp.Off, interp.Filesz)
	if e != nil {
		return e
	}
	if !bytes.Equal(data, append([]byte(profile.Loader.Path), 0)) {
		return errors.New("ELF interpreter differs from admitted loader")
	}
	fileOffset := func(address, length uint64) (uint64, error) {
		for _, p := range loads {
			if p.Flags&uint32(elf.PF_R) != 0 && address >= p.Vaddr && address-p.Vaddr <= p.Filesz && length <= p.Filesz-(address-p.Vaddr) {
				return p.Off + (address - p.Vaddr), nil
			}
		}
		return 0, errors.New("ELF metadata outside readable file-backed load")
	}
	dynamicOff, e := fileOffset(dynamic.Vaddr, dynamic.Filesz)
	if e != nil || dynamicOff != dynamic.Off {
		return errors.Join(errors.New("ELF dynamic mapping mismatch"), e)
	}
	data, e = read(dynamic.Off, dynamic.Filesz)
	if e != nil {
		return e
	}
	var tags []elf.DynTag
	var needed []uint64
	var stringsAddress, stringsSize uint64
	terminated := false
	for i := 0; i < len(data); i += 16 {
		var d elf.Dyn64
		if e := decode(data[i:i+16], &d); e != nil {
			return e
		}
		if terminated || d.Tag == int64(elf.DT_NULL) {
			if d.Tag != 0 || d.Val != 0 {
				return errors.New("ELF data after dynamic terminator")
			}
			terminated = true
			continue
		}
		tag := elf.DynTag(d.Tag)
		tags = append(tags, tag)
		if !bootstrapELFTagSupported(tag) {
			return errors.New("unsupported ELF dynamic tag/loader route")
		}
		switch tag {
		case elf.DT_NEEDED:
			needed = append(needed, d.Val)
		case elf.DT_STRTAB:
			stringsAddress = d.Val
		case elf.DT_STRSZ:
			stringsSize = d.Val
		case elf.DT_FLAGS:
			if d.Val != profile.DynamicFlags {
				return errors.New("ELF dynamic flags drift")
			}
		case elf.DT_FLAGS_1:
			if d.Val != profile.DynamicFlags1 {
				return errors.New("ELF dynamic flags1 drift")
			}
		case elf.DT_BIND_NOW, elf.DT_DEBUG:
			if d.Val != 0 {
				return errors.New("ELF fixed dynamic value drift")
			}
		}
	}
	if !terminated || !slices.Equal(tags, profile.Tags) || len(needed) != len(profile.Libraries) || stringsSize == 0 || stringsSize > bootstrapELFStringsMax {
		return errors.New("ELF dynamic profile/string inventory mismatch")
	}
	stringsOff, e := fileOffset(stringsAddress, stringsSize)
	if e != nil {
		return e
	}
	data, e = read(stringsOff, stringsSize)
	if e != nil {
		return e
	}
	for i, offset := range needed {
		if offset >= uint64(len(data)) {
			return errors.New("ELF library string offset")
		}
		name, _, found := bytes.Cut(data[offset:], []byte{0})
		if !found || string(name) != profile.Libraries[i].Name {
			return errors.New("ELF library differs from admitted dependency")
		}
	}
	return guard()
}

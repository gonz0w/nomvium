// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"

	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Entirely synthetic profiles and image contents, never installed/native facts.
func bootstrapELFTestProfile(dynamic bool) bootstrapELFProfile {
	p := bootstrapELFProfile{ABI: sha256.Sum256([]byte("synthetic ELF ABI")), OSABI: 12, Type: elf.ET_EXEC, Linkage: bootstrapELFStatic}
	if dynamic {
		p.Type, p.Linkage = elf.ET_DYN, bootstrapELFDynamic
		p.Loader = bootstrapCompilerInput{Path: "/synthetic/ld.so", Bytes: 100, SHA256: sha256.Sum256([]byte("synthetic loader"))}
		p.Libraries = []bootstrapELFLibrary{{Name: "libfixture.so.1.0", File: bootstrapCompilerInput{Path: "/synthetic/libfixture.so.1.0", Bytes: 200, SHA256: sha256.Sum256([]byte("synthetic library"))}}}
		p.Tags = []elf.DynTag{elf.DT_NEEDED, elf.DT_STRTAB, elf.DT_STRSZ, elf.DT_FLAGS_1}
	}
	return p
}

func elfTestPut(data []byte, offset int, v any) {
	var b bytes.Buffer
	if e := binary.Write(&b, binary.LittleEndian, v); e != nil {
		panic(e)
	}
	copy(data[offset:], b.Bytes())
}
func elfTestHeader(data []byte, change func(*elf.Header64)) {
	var h elf.Header64
	if e := binary.Read(bytes.NewReader(data[:64]), binary.LittleEndian, &h); e != nil {
		panic(e)
	}
	change(&h)
	elfTestPut(data, 0, h)
}
func elfTestProgram(data []byte, index int, change func(*elf.Prog64)) {
	var p elf.Prog64
	if e := binary.Read(bytes.NewReader(data[64+index*56:]), binary.LittleEndian, &p); e != nil {
		panic(e)
	}
	change(&p)
	elfTestPut(data, 64+index*56, p)
}

func bootstrapELFTestImage(profile bootstrapELFProfile, payload []byte) []byte {
	data := make([]byte, 1024+len(payload))
	copy(data[1024:], payload)
	h := elf.Header64{Type: uint16(profile.Type), Machine: uint16(elf.EM_X86_64), Version: 1, Entry: 0x400300, Phoff: 64, Flags: profile.Flags, Ehsize: 64, Phentsize: 56, Phnum: 1}
	copy(h.Ident[:], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, profile.OSABI, profile.ABIVersion})
	load := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Vaddr: 0x400000, Filesz: uint64(len(data)), Memsz: uint64(len(data)), Align: 4096}
	if profile.Linkage == bootstrapELFDynamic {
		h.Phnum = 3
		elfTestPut(data, 64, elf.Prog64{Type: uint32(elf.PT_INTERP), Off: 256, Filesz: uint64(len(profile.Loader.Path) + 1)})
		elfTestPut(data, 120, load)
		elfTestPut(data, 176, elf.Prog64{Type: uint32(elf.PT_DYNAMIC), Off: 384, Vaddr: 0x400180, Filesz: 80, Memsz: 80})
		copy(data[256:], append([]byte(profile.Loader.Path), 0))
		table := []byte("\x00" + profile.Libraries[0].Name + "\x00")
		copy(data[512:], table)
		for i, d := range []elf.Dyn64{{Tag: int64(elf.DT_NEEDED), Val: 1}, {Tag: int64(elf.DT_STRTAB), Val: 0x400200}, {Tag: int64(elf.DT_STRSZ), Val: uint64(len(table))}, {Tag: int64(elf.DT_FLAGS_1), Val: profile.DynamicFlags1}, {}} {
			elfTestPut(data, 384+i*16, d)
		}
	} else {
		elfTestPut(data, 64, load)
	}
	elfTestPut(data, 0, h)
	return data
}

func TestBootstrapELFExpectedProfiles(t *testing.T) {
	for _, dynamic := range []bool{false, true} {
		p := bootstrapELFTestProfile(dynamic)
		data := bootstrapELFTestImage(p, []byte("opaque synthetic image\x00\xff"))
		if e := checkBootstrapELF(bytes.NewReader(data), int64(len(data)), p, func() error { return nil }); e != nil {
			t.Fatal(e)
		}
		// No allocation or read follows attacker-selected section-table fields.
		elfTestHeader(data, func(h *elf.Header64) {
			h.Shoff = math.MaxUint64
			h.Shnum = math.MaxUint16
			h.Shentsize = math.MaxUint16
		})
		if e := checkBootstrapELF(bytes.NewReader(data), int64(len(data)), p, func() error { return nil }); e != nil {
			t.Fatal("section-independent program metadata rejected", e)
		}
	}
}

func TestBootstrapELFRejectsTargetAndGeometryDrift(t *testing.T) {
	changes := map[string]func(*elf.Header64){
		"magic": func(h *elf.Header64) { h.Ident[0] = 0 }, "class": func(h *elf.Header64) { h.Ident[4] = 1 },
		"endian": func(h *elf.Header64) { h.Ident[5] = 2 }, "ident-version": func(h *elf.Header64) { h.Ident[6] = 0 },
		"osabi": func(h *elf.Header64) { h.Ident[7]++ }, "abi-version": func(h *elf.Header64) { h.Ident[8]++ },
		"reserved": func(h *elf.Header64) { h.Ident[9] = 1 }, "kind": func(h *elf.Header64) { h.Type = uint16(elf.ET_REL) },
		"machine": func(h *elf.Header64) { h.Machine = uint16(elf.EM_AARCH64) }, "version": func(h *elf.Header64) { h.Version = 0 },
		"flags": func(h *elf.Header64) { h.Flags++ }, "ehsize": func(h *elf.Header64) { h.Ehsize++ },
		"phentsize": func(h *elf.Header64) { h.Phentsize++ }, "empty-programs": func(h *elf.Header64) { h.Phnum = 0 },
		"program-cap": func(h *elf.Header64) { h.Phnum = bootstrapELFProgramsMax + 1 }, "extended-count": func(h *elf.Header64) { h.Phnum = math.MaxUint16 },
		"program-overflow": func(h *elf.Header64) { h.Phoff = math.MaxUint64 }, "program-in-header": func(h *elf.Header64) { h.Phoff = 0 },
		"zero-entry": func(h *elf.Header64) { h.Entry = 0 }, "unmapped-entry": func(h *elf.Header64) { h.Entry = 0x500000 },
	}
	p := bootstrapELFTestProfile(false)
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			data := bootstrapELFTestImage(p, nil)
			elfTestHeader(data, change)
			if checkBootstrapELF(bytes.NewReader(data), int64(len(data)), p, func() error { return nil }) == nil {
				t.Fatal("foreign/malformed header accepted")
			}
		})
	}
	for name, change := range map[string]func(*elf.Prog64){
		"file-overflow": func(p *elf.Prog64) { p.Off = math.MaxUint64 }, "file-length": func(p *elf.Prog64) { p.Filesz++ },
		"memory-overflow": func(p *elf.Prog64) { p.Memsz = math.MaxUint64 }, "file-larger-than-memory": func(p *elf.Prog64) { p.Memsz-- },
		"bad-alignment": func(p *elf.Prog64) { p.Align = 3 }, "incongruent-alignment": func(p *elf.Prog64) { p.Vaddr++ },
		"nonexecuting-entry": func(p *elf.Prog64) { p.Flags = uint32(elf.PF_R) }, "entry-in-bss": func(p *elf.Prog64) { p.Filesz = 512 },
	} {
		t.Run(name, func(t *testing.T) {
			data := bootstrapELFTestImage(p, nil)
			elfTestProgram(data, 0, change)
			if checkBootstrapELF(bytes.NewReader(data), int64(len(data)), p, func() error { return nil }) == nil {
				t.Fatal("invalid load geometry accepted")
			}
		})
	}
}

func TestBootstrapELFRejectsLoaderAndLibraryDrift(t *testing.T) {
	p := bootstrapELFTestProfile(true)
	cases := map[string]func([]byte){
		"loader": func(b []byte) { b[257] ^= 1 }, "loader-nul": func(b []byte) { b[256+len(p.Loader.Path)] = 'x' },
		"library": func(b []byte) { b[513] ^= 1 }, "library-nul": func(b []byte) { b[513+len(p.Libraries[0].Name)] = 'x' },
		"needed-offset":      func(b []byte) { elfTestPut(b, 384, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: math.MaxUint64}) },
		"search-path":        func(b []byte) { elfTestPut(b, 384, elf.Dyn64{Tag: int64(elf.DT_RUNPATH), Val: 1}) },
		"filter":             func(b []byte) { elfTestPut(b, 384, elf.Dyn64{Tag: int64(elf.DT_FILTER), Val: 1}) },
		"unknown-tag":        func(b []byte) { elfTestPut(b, 384, elf.Dyn64{Tag: math.MaxInt64, Val: 1}) },
		"flags":              func(b []byte) { elfTestPut(b, 432, elf.Dyn64{Tag: int64(elf.DT_FLAGS_1), Val: 1}) },
		"missing-terminator": func(b []byte) { elfTestPut(b, 448, elf.Dyn64{Tag: int64(elf.DT_DEBUG)}) },
		"data-after-terminator": func(b []byte) {
			elfTestProgram(b, 2, func(p *elf.Prog64) { p.Filesz += 16; p.Memsz += 16 })
			elfTestPut(b, 464, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: 1})
		},
		"strings-cap": func(b []byte) {
			elfTestPut(b, 416, elf.Dyn64{Tag: int64(elf.DT_STRSZ), Val: bootstrapELFStringsMax + 1})
		},
		"strings-unmapped":  func(b []byte) { elfTestPut(b, 400, elf.Dyn64{Tag: int64(elf.DT_STRTAB), Val: 0x500000}) },
		"dynamic-unmapped":  func(b []byte) { elfTestProgram(b, 2, func(p *elf.Prog64) { p.Vaddr++ }) },
		"dynamic-partial":   func(b []byte) { elfTestProgram(b, 2, func(p *elf.Prog64) { p.Filesz-- }) },
		"dynamic-cap":       func(b []byte) { elfTestProgram(b, 2, func(p *elf.Prog64) { p.Filesz = 4096 * 16 }) },
		"interp-after-load": func(b []byte) { a := bytes.Clone(b[64:120]); copy(b[64:120], b[120:176]); copy(b[120:176], a) },
		"duplicate-interp":  func(b []byte) { copy(b[176:232], b[64:120]) },
		"duplicate-dynamic": func(b []byte) { elfTestHeader(b, func(h *elf.Header64) { h.Phnum++ }); copy(b[232:288], b[176:232]) },
		"load-alias":        func(b []byte) { elfTestHeader(b, func(h *elf.Header64) { h.Phnum++ }); copy(b[232:288], b[120:176]) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			b := bootstrapELFTestImage(p, nil)
			change(b)
			if checkBootstrapELF(bytes.NewReader(b), int64(len(b)), p, func() error { return nil }) == nil {
				t.Fatal("unadmitted loader/dependency metadata accepted")
			}
		})
	}
	data := bootstrapELFTestImage(p, nil)
	static := bootstrapELFTestProfile(false)
	static.Type = p.Type
	if checkBootstrapELF(bytes.NewReader(data), int64(len(data)), static, func() error { return nil }) == nil {
		t.Fatal("dynamic image accepted under static profile")
	}
}

type elfTestReader func([]byte, int64) (int, error)

func (r elfTestReader) ReadAt(b []byte, o int64) (int, error) { return r(b, o) }

func TestBootstrapELFReadAndGuardFailures(t *testing.T) {
	p := bootstrapELFTestProfile(true)
	b := bootstrapELFTestImage(p, nil)
	for _, mode := range []string{"nil-input", "nil-guard", "oversized", "short", "io-error", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			var input io.ReaderAt = bytes.NewReader(b)
			size := int64(len(b))
			calls := 0
			sentinel := errors.New("original read/reservation failure")
			guard := func() error {
				calls++
				if mode == "cancelled" {
					return sentinel
				}
				return nil
			}
			switch mode {
			case "nil-input":
				input = nil
			case "nil-guard":
				guard = nil
			case "oversized":
				size = (64 << 20) + 1
			case "short":
				input = elfTestReader(func(out []byte, off int64) (int, error) {
					n, _ := bytes.NewReader(b).ReadAt(out, off)
					return n - 1, nil
				})
			case "io-error":
				input = elfTestReader(func([]byte, int64) (int, error) { return 0, sentinel })
			}
			e := checkBootstrapELF(input, size, p, guard)
			if e == nil || (mode == "io-error" || mode == "cancelled") && !errors.Is(e, sentinel) {
				t.Fatal("read/guard failure lost", e)
			}
			if (mode == "nil-input" || mode == "nil-guard" || mode == "oversized") && calls != 0 {
				t.Fatal("invalid input performed read guard")
			}
		})
	}
}

func TestBootstrapELFProfileBinding(t *testing.T) {
	for _, field := range []string{"missing-abi", "linkage", "type", "loader-digest", "library-digest", "library-name", "unsupported-tag"} {
		p := bootstrapELFTestProfile(true)
		switch field {
		case "missing-abi":
			p.ABI = [32]byte{}
		case "linkage":
			p.Linkage = 0
		case "type":
			p.Type = elf.ET_REL
		case "loader-digest":
			p.Loader.SHA256 = [32]byte{}
		case "library-digest":
			p.Libraries[0].File.SHA256 = [32]byte{}
		case "library-name":
			p.Libraries[0].Name = "../foreign.so"
		case "unsupported-tag":
			p.Tags[0] = elf.DT_AUDIT
		}
		if _, e := p.identity(); e == nil {
			t.Fatal("invalid expected profile", field)
		}
	}
	m := newAdmissionModel(t)
	m.ops.ImageProfiles[0].Flags++
	r, e := m.run(context.Background())
	if e == nil || r.PolicyAccepted || len(m.called) != 0 {
		t.Fatal("changed image profile reached stage")
	}
}

func TestBootstrapAdmissionRejectsForeignImages(t *testing.T) {
	for _, stage := range bootstrapStages() {
		if !stage.compile() {
			continue
		}
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			m := newAdmissionModel(t)
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage == stage {
					path := m.a[m.artifact-1].path
					b, e := os.ReadFile(path)
					if e != nil {
						return e
					}
					elfTestHeader(b, func(h *elf.Header64) { h.Machine = uint16(elf.EM_AARCH64) })
					return os.WriteFile(path, b, 0700)
				}
				return nil
			}
			r, e := m.run(context.Background())
			admissionStoppedAt(t, m, r, e, stage, true)
			if r.Items[stage-1].Artifact != ([32]byte{}) {
				t.Fatal("foreign artifact received accepted digest")
			}
		})
	}
}

func TestBootstrapELFProfileSnapshotsAndBounds(t *testing.T) {
	p := bootstrapELFTestProfile(true)
	for _, oversized := range []string{"libraries", "tags"} {
		bad := p.snapshot()
		if oversized == "libraries" {
			bad.Libraries = make([]bootstrapELFLibrary, bootstrapELFLibrariesMax+1000)
		} else {
			bad.Tags = make([]elf.DynTag, bootstrapELFDynamicMax+1000)
		}
		copy := bad.snapshot()
		if len(copy.Libraries) > bootstrapELFLibrariesMax+1 || len(copy.Tags) > bootstrapELFDynamicMax+1 {
			t.Fatal("unbounded profile snapshot")
		}
		if _, e := copy.identity(); e == nil {
			t.Fatal("excess profile items hidden")
		}
	}
	m := newAdmissionModel(t)
	m.ops.ImageProfiles[0] = p.snapshot()
	m.ops.CompilerInputs = append(m.ops.CompilerInputs, p.Loader, p.Libraries[0].File)
	closure, closureError := newBootstrapDependencyClosure(m.ops.CompilerInputs)
	if closureError != nil {
		t.Fatal(closureError)
	}
	m.b.CompilerInputs = closure.identity
	m.rebindSources(t)

	var e error
	m.b.ImageProfiles, e = bootstrapELFProfilesIdentity(m.ops.ImageProfiles)
	if e != nil {
		t.Fatal(e)
	}
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapAuthenticate {
			m.ops.ImageProfiles[0].Tags[0] = elf.DT_AUDIT
			m.ops.ImageProfiles[0].Libraries[0].Name = "changed.so"
		}
		if q.Stage == bootstrapBuildSupervisor || q.Stage == bootstrapReplaySupervisor {
			return os.WriteFile(m.a[m.artifact-1].path, bootstrapELFTestImage(p, []byte("identical image")), 0700)
		}
		return nil
	}
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted {
		t.Fatal("callback mutation altered captured image profile", e)
	}
}

func TestBootstrapAdmissionImageDriftDuringMetadata(t *testing.T) {
	for _, mode := range []string{"mtime", "bytes-with-restored-mtime", "preparation-deadline"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			hold := m.ops.Hold
			armed := false
			calls := 0
			m.ops.Hold = func(ctx context.Context, q bootstrapStageRequest) (*os.File, error) {
				f, e := hold(ctx, q)
				if q.Stage == bootstrapBuildSupervisor && e == nil {
					armed = true
				}
				return f, e
			}
			m.ops.Now = func() time.Time {
				if armed {
					calls++
					if calls == 6 {
						info := m.a[0].initial
						switch mode {
						case "mtime":
							if e := os.Chtimes(m.a[0].path, info.ModTime(), info.ModTime().Add(time.Second)); e != nil {
								t.Fatal(e)
							}
						case "bytes-with-restored-mtime":
							f, e := os.OpenFile(m.a[0].path, os.O_WRONLY, 0)
							if e != nil {
								t.Fatal(e)
							}
							_, e = f.WriteAt([]byte{0x80}, info.Size()-1)
							e = errors.Join(e, f.Close())
							if e != nil {
								t.Fatal(e)
							}
							if e := os.Chtimes(m.a[0].path, info.ModTime(), info.ModTime()); e != nil {
								t.Fatal(e)
							}
						case "preparation-deadline":
							m.now = m.now.Add(120 * time.Second)
						}
					}
				}
				return m.now
			}
			r, e := m.run(context.Background())
			admissionStoppedAt(t, m, r, e, bootstrapBuildSupervisor, true)
			if r.Items[2].Artifact != ([32]byte{}) {
				t.Fatal("changed or late image received admitted digest")
			}
			if mode == "preparation-deadline" && r.PreparationUsed < 120*time.Second {
				t.Fatal("metadata latency omitted from preparation ledger")
			}
		})
	}
}

// Own an actual pinned-Go host cross-build, but NEVER execute the target image.
// This validates ELF interoperability only; all profile authority is synthetic.
func TestBootstrapELFRejectsUnadmittedOpenBSDGoCrossBuild(t *testing.T) {
	repo, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	path := filepath.Join(root, "openbsd-image")
	cmd := exec.Command(filepath.Join(repo, ".tools/go/bin/go"), "build", "-trimpath", "-o", path, "./tools/go-smoke")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOOS=openbsd", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOPROXY=off")
	h := runTraceHelper(cmd, filepath.Join(root, "cross-build.log"), 30*time.Second)
	if h.Error != "" || h.Exit != 0 || !h.Reaped || !h.GroupAbsent || len(h.Stderr) != 0 || len(h.Stdout) != 0 || !metadataProducerAbsent(h.PID) {
		t.Fatalf("owned host cross-build/cleanup: %+v", h)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if e := checkBootstrapELF(f, info.Size(), bootstrapELFTestProfile(false), func() error { return nil }); e == nil || !strings.Contains(e.Error(), "unexpected dynamic ELF image") {
		t.Fatal("actual cross-build must retain its unadmitted dynamic-loader rejection", e)
	}
}

func FuzzBootstrapELF(f *testing.F) {
	for _, dynamic := range []bool{false, true} {
		f.Add(bootstrapELFTestImage(bootstrapELFTestProfile(dynamic), nil), dynamic)
	}
	f.Add([]byte("not ELF"), false)
	f.Fuzz(func(t *testing.T, b []byte, dynamic bool) {
		if len(b) > bootstrapELFStringsMax {
			return
		}
		original := bytes.Clone(b)
		calls := 0
		_ = checkBootstrapELF(bytes.NewReader(b), int64(len(b)), bootstrapELFTestProfile(dynamic), func() error {
			calls++
			if calls > 11 {
				t.Fatal("unbounded metadata reads")
			}
			return nil
		})
		if !bytes.Equal(b, original) {
			t.Fatal("ELF original mutated")
		}
	})
}

func TestBootstrapAdmissionRuntimeClosureBeforeStages(t *testing.T) {
	for _, kind := range []string{"loader-missing", "library-missing", "loader-size", "library-digest"} {
		t.Run(kind, func(t *testing.T) {
			m := newAdmissionModel(t)
			p := bootstrapELFTestProfile(true)
			m.ops.ImageProfiles[0] = p
			var err error
			m.b.ImageProfiles, err = bootstrapELFProfilesIdentity(m.ops.ImageProfiles)
			if err != nil {
				t.Fatal(err)
			}
			extra := []bootstrapCompilerInput{p.Loader, p.Libraries[0].File}
			switch kind {
			case "loader-missing":
				extra = extra[1:]
			case "library-missing":
				extra = extra[:1]
			case "loader-size":
				extra[0].Bytes++
			case "library-digest":
				extra[1].SHA256[0] ^= 1
			}
			m.ops.CompilerInputs = append(m.ops.CompilerInputs, extra...)
			closure, err := newBootstrapDependencyClosure(m.ops.CompilerInputs)
			if err != nil {
				t.Fatal(err)
			}
			m.b.CompilerInputs = closure.identity
			m.rebindSources(t)
			r, err := m.run(context.Background())
			if err == nil || r.PolicyAccepted || len(m.called) != 0 {
				t.Fatal("runtime mismatch reached a stage", r, err)
			}
		})
	}
}

type bootstrapFailingELFRead func([]byte, int64) (int, error)

func (f bootstrapFailingELFRead) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

func TestBootstrapELFFailedReadRetainsDeadline(t *testing.T) {
	original := errors.New("original ELF read failed")
	read := false
	reader := bootstrapFailingELFRead(func(p []byte, off int64) (int, error) { read = true; return 0, original })
	err := checkBootstrapELF(reader, 4096, bootstrapELFTestProfile(false), func() error {
		if read {
			return context.DeadlineExceeded
		}
		return nil
	})
	if !errors.Is(err, original) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("lost read/deadline", err)
	}
}

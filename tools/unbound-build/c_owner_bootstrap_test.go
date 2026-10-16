// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Actual independent host outer owner, inherited FD11/12 and held file checks.
// All native provenance, inner history, clocks, profile and ABI facts are models.
func coBootstrapSpec(t *testing.T) cOwnerCompletionSpec { return coBootstrapSpecJob(t, 1) }
func coBootstrapSpecJob(t *testing.T, job int) cOwnerCompletionSpec {
	t.Helper()
	s := coCompletionSpec(t, "v2-normal")
	imageBytes, copyError := os.ReadFile(s.Outer.Launch.Path)
	if copyError != nil {
		t.Fatal(copyError)
	}
	imagePath := filepath.Join(s.Outer.Launch.Dir, "supervisor")
	if err := os.WriteFile(imagePath, imageBytes, 0700); err != nil {
		t.Fatal(err)
	}
	s.Outer.Launch.Path = imagePath
	s.Outer.Launch.Args[0] = imagePath
	h := &cOwnerBootstrapHandoff{SourceFile: s.Binding.Input}
	s.Binding.Input = sha256.Sum256([]byte("synthetic complete source/include/composition closure"))
	s.Binding.Version = 2
	s.Binding.ExecEnd = 1001000000
	if job == 11 {
		s.Binding.ExecEnd = 30001000000
	}
	c := capsuleTestCommand(job)
	s.Binding.Job = job
	s.Binding.Kind = cOwnerKind(job)
	s.Binding.UID = *c.ChildEUID
	s.Binding.Vector, _ = cOwnerVectorDigest(job)
	s.Outer.Launch.Args[len(s.Outer.Launch.Args)-2] = hex.EncodeToString(s.Binding.Vector[:])
	c.Parent = os.Getpid()
	c.Image = s.Outer.Expected
	c.Source = s.Binding.Input
	c.Vector = s.Binding.Vector
	c.Ordinal = s.Binding.Ordinal
	c.ExecEnd = s.Binding.ExecEnd
	c.StageEnd = c.ExecEnd + 10000000000
	h.Expected = c
	data, err := c.marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Outer.Launch.Dir, "capsule")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	h.CapsuleFile, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.CapsuleFile.Close() })
	h.ImageFile, err = os.Open(s.Outer.Launch.Path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.ImageFile.Close() })
	s.Bootstrap = h
	s.Outer.Launch.Args[len(s.Outer.Launch.Args)-1] = hex.EncodeToString(s.Binding.Input[:])
	return s
}

func TestCOwnerBootstrapActualSealedHandoff(t *testing.T) {
	s := coBootstrapSpec(t)
	canonical, err := s.Bootstrap.Expected.marshal()
	if err != nil {
		t.Fatal(err)
	}
	reserves := 0
	s.ReserveBytes = func(n int64) error {
		reserves++
		if n != cOwnerHistoryMax+1+4*((64<<10)+1)+2*(bootstrapCapsuleMax+1) {
			return errors.New("capsule failure-prefix reservation missing")
		}
		return nil
	}
	var runner completionRunner
	out, err := runner.runCOwner(context.Background(), s)
	if err != nil {
		t.Fatalf("sealed handoff %+v: %v", out, err)
	}
	if reserves != 1 || !bytes.Equal(out.Capsule, canonical) || !out.Outer.Outer.Reaped || !out.Outer.Outer.Absent || out.Outer.Outer.OwnershipLost || out.Outer.Outer.Resumed || !metadataProducerAbsent(out.Outer.Outer.PID) {
		t.Fatal("lost controls/independent cleanup", out)
	}
	for _, file := range []*os.File{s.Bootstrap.CapsuleFile, s.Bootstrap.ImageFile} {
		offset, e := file.Seek(0, 1)
		flags, fe := bootstrapDescriptorFlags(file)
		if e != nil || fe != nil || offset != 0 || flags != syscall.FD_CLOEXEC {
			t.Fatal("caller control ownership/offset/flags changed", offset, flags, e, fe)
		}
	}
}

func TestCOwnerBootstrapRejectsBeforeChild(t *testing.T) {
	cases := map[string]func(*testing.T, *cOwnerCompletionSpec){
		"missing":            func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap = nil },
		"missing-capsule":    func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.CapsuleFile = nil },
		"missing-image":      func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.ImageFile = nil },
		"source-file-digest": func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.SourceFile[0] ^= 1 },
		"source-closure":     func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Source[0] ^= 1 },
		"parent":             func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Parent++ },
		"ordinal":            func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Ordinal++ },
		"job":                func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Job = 2 },
		"uid":                func(t *testing.T, s *cOwnerCompletionSpec) { u := uint32(99); s.Bootstrap.Expected.ChildEUID = &u },
		"phase":              func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Phase = "ADMITTED" },
		"deadline":           func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.ExecEnd-- },
		"image-binding":      func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Image[0] ^= 1 },
		"vector":             func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Vector[0] ^= 1 },
		"input-authority":    func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Inputs = [32]byte{} },
		"namespace":          func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.Namespace = [32]byte{} },
		"ABI":                func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.ABI = [32]byte{} },
		"VM":                 func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.Expected.VM = [32]byte{} },
		"v1-with-controls":   func(t *testing.T, s *cOwnerCompletionSpec) { s.Binding.Version = 0; s.Binding.ExecEnd = 0 },
		"writable-capsule": func(t *testing.T, s *cOwnerCompletionSpec) {
			f, e := os.OpenFile(filepath.Join(s.Outer.Launch.Dir, "capsule"), os.O_RDWR, 0)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { _ = f.Close() })
			s.Bootstrap.CapsuleFile = f
		},
		"closed-image": func(t *testing.T, s *cOwnerCompletionSpec) {
			if e := s.Bootstrap.ImageFile.Close(); e != nil {
				t.Fatal(e)
			}
		},
		"foreign-descriptor": func(t *testing.T, s *cOwnerCompletionSpec) { s.Bootstrap.CapsuleFile = s.Files[0] },
		"capsule-hardlink": func(t *testing.T, s *cOwnerCompletionSpec) {
			if e := os.Link(filepath.Join(s.Outer.Launch.Dir, "capsule"), filepath.Join(s.Outer.Launch.Dir, "extra")); e != nil {
				t.Fatal(e)
			}
		},
		"capsule-symlink": func(t *testing.T, s *cOwnerCompletionSpec) {
			p := filepath.Join(s.Outer.Launch.Dir, "capsule")
			if e := os.Rename(p, p+"-old"); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink("capsule-old", p); e != nil {
				t.Fatal(e)
			}
		},
		"extra-transport": func(t *testing.T, s *cOwnerCompletionSpec) {
			s.Outer.bootstrapFiles = &[2]*os.File{s.Files[0], s.Files[1]}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := coBootstrapSpec(t)
			mutate(t, &s)
			var runner completionRunner
			out, err := runner.runCOwner(context.Background(), s)
			if err == nil || out.Outer.Outer.PID != 0 {
				t.Fatal("invalid handoff launched", out, err)
			}
		})
	}
}

func TestCOwnerBootstrapOriginalFailuresAndMutation(t *testing.T) {
	for _, mode := range []string{"malformed", "oversized", "guard-expired", "late-drift", "late-append", "late-restored-mtime", "callback-mutates-expectations"} {
		t.Run(mode, func(t *testing.T) {
			s := coBootstrapSpec(t)
			expected, _ := s.Bootstrap.Expected.marshal()
			original := bytes.Clone(expected)
			if mode == "malformed" {
				original[0] = 'X'
			}
			if mode == "oversized" {
				original = bytes.Repeat([]byte{'x'}, bootstrapCapsuleMax+99)
			}
			if mode == "malformed" || mode == "oversized" {
				if e := os.WriteFile(filepath.Join(s.Outer.Launch.Dir, "capsule"), original, 0600); e != nil {
					t.Fatal(e)
				}
			}
			expired := errors.New("original caller preparation deadline")
			ordinary := s.Outer.Launch.Guard
			if mode == "guard-expired" {
				s.Outer.Launch.Guard = func(string) error { return expired }
			}
			if mode == "late-drift" || mode == "late-append" || mode == "late-restored-mtime" {
				initialInfo, e := s.Bootstrap.CapsuleFile.Stat()
				if e != nil {
					t.Fatal(e)
				}
				s.Outer.Launch.Guard = func(stage string) error {
					if stage == "C-history-checked" {
						data := bytes.Repeat([]byte{'x'}, len(expected))
						if mode == "late-append" {
							data = append(bytes.Clone(expected), 'x')
						}
						path := filepath.Join(s.Outer.Launch.Dir, "capsule")
						if e := os.WriteFile(path, data, 0600); e != nil {
							return e
						}
						if mode == "late-restored-mtime" {
							return os.Chtimes(path, initialInfo.ModTime(), initialInfo.ModTime())
						}
						return nil
					}
					return ordinary(stage)
				}
			}
			if mode == "callback-mutates-expectations" {
				s.Provenance = func(int) error {
					s.Bootstrap.Expected.Parent = 1
					*s.Bootstrap.Expected.ChildEUID = 99
					s.Bootstrap.SourceFile = [32]byte{}
					return nil
				}
			}
			var runner completionRunner
			out, err := runner.runCOwner(context.Background(), s)
			if mode == "callback-mutates-expectations" {
				if err != nil {
					t.Fatal("mutable expected backing changed sealed invocation", err)
				}
				return
			}
			if err == nil {
				t.Fatal("failed controls accepted")
			}
			if mode == "guard-expired" {
				if !errors.Is(err, expired) || out.Outer.Outer.PID != 0 {
					t.Fatal("lost original deadline", out, err)
				}
				return
			}
			if !bytes.Equal(out.Capsule, original[:min(len(original), bootstrapCapsuleMax+1)]) {
				t.Fatal("original capsule failure lost")
			}
			if out.CapsuleTruncated != (mode == "oversized") {
				t.Fatal("capsule prefix truncation not explicit", out.CapsuleTruncated)
			}
			if mode == "late-restored-mtime" && !bytes.Equal(out.CapsuleLastRead, bytes.Repeat([]byte{'x'}, len(expected))) {
				t.Fatal("failed same-size bytes replaced original observation")
			}
			if mode == "late-drift" || mode == "late-append" {
				if !bytes.Equal(out.CapsuleLastRead, expected) {
					t.Fatal("metadata failure replaced the earlier last read")
				}
			}
			if mode == "late-drift" || mode == "late-append" || mode == "late-restored-mtime" {
				if !out.Outer.Outer.Reaped || !out.Outer.Outer.Absent || !metadataProducerAbsent(out.Outer.Outer.PID) {
					t.Fatal("drift stranded outer owner", out)
				}
			} else if out.Outer.Outer.PID != 0 {
				t.Fatal("bad capsule launched")
			}
		})
	}
}

func TestCOwnerControlBytesBoundedOriginals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capsule")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Seek(3, 0); err != nil {
		t.Fatal(err)
	}
	original := errors.New("original VM cancellation")
	for _, mode := range []string{"complete", "short", "before", "after", "zero", "huge-cap"} {
		t.Run(mode, func(t *testing.T) {
			size, cap := int64(8), int64(bootstrapCapsuleMax)
			switch mode {
			case "short":
				size++
			case "zero":
				size = 0
			case "huge-cap":
				cap = 1 << 40
			}
			calls := 0
			data, err := cOwnerControlBytes(file, size, cap, func() error {
				calls++
				if mode == "before" && calls == 1 || mode == "after" && calls == 2 {
					return original
				}
				return nil
			})
			switch mode {
			case "complete":
				if err != nil || string(data) != "original" || calls != 2 {
					t.Fatal(data, err, calls)
				}
			case "short":
				if err == nil || string(data) != "original" || calls != 2 {
					t.Fatal(data, err, calls)
				}
			case "before":
				if !errors.Is(err, original) || len(data) != 0 || calls != 1 {
					t.Fatal(data, err, calls)
				}
			case "after":
				if !errors.Is(err, original) || string(data) != "original" || calls != 2 {
					t.Fatal(data, err, calls)
				}
			default:
				if err == nil || len(data) != 0 || calls != 0 {
					t.Fatal(data, err, calls)
				}
			}
			offset, err := file.Seek(0, 1)
			if err != nil || offset != 3 {
				t.Fatal("shared offset changed", offset, err)
			}
		})
	}
}

func TestCOwnerBootstrapDistinctChildUID(t *testing.T) {
	for _, mode := range []string{"v2-normal", "v2-root-uid", "root-expectation"} {
		t.Run(mode, func(t *testing.T) {
			s := coBootstrapSpecJob(t, 8)
			if mode != "root-expectation" {
				s.Outer.Launch.Args[4] = mode
			} else {
				s.Binding.UID = 0
			}
			var runner completionRunner
			out, err := runner.runCOwner(context.Background(), s)
			if (err == nil) != (mode == "v2-normal") {
				t.Fatal("distinct expected UID/root fallback", out, err)
			}
			if mode == "root-expectation" {
				if out.Outer.Outer.PID != 0 {
					t.Fatal("root expectation launched")
				}
				return
			}
			if !out.Outer.Outer.Reaped || !out.Outer.Outer.Absent || !metadataProducerAbsent(out.Outer.Outer.PID) {
				t.Fatal("UID rejection stranded owner", out)
			}
			for _, file := range s.Files {
				info, e := file.Stat()
				if e != nil {
					t.Fatal(e)
				}
				if info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
					t.Fatal("parent file authority used child's synthetic EUID")
				}
			}
		})
	}
}

func TestCOwnerV2BindingUIDPolicy(t *testing.T) {
	for job := 1; job <= 12; job++ {
		for _, uid := range []uint32{0, 77} {
			b := coTestBinding()
			b.Version = 2
			b.ExecEnd = 1001000000
			b.Job = job
			b.Kind = cOwnerKind(job)
			b.UID = uid
			if b.valid() != (job == 8 && uid != 0 || job != 8 && uid == 0) {
				t.Fatal("v2 expected child UID policy", job, uid)
			}
		}
	}
}

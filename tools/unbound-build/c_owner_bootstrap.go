// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Fixed COMMAND transport only. Expected facts come from the trusted native
// producer, not from parsing CapsuleFile. Native authentication/ABI/profile/clock
// and permit producers remain unwired. Host tests supply synthetic expectations.
// SourceFile identifies supervisor.c bytes; Expected.Source/Binding.Input bind
// the COMPLETE independently admitted source/include/composition closure.
type cOwnerBootstrapHandoff struct {
	Expected               bootstrapCapsule
	CapsuleFile, ImageFile *os.File // Caller-owned read-only CLOEXEC FD11/12.
	SourceFile             [32]byte
}

func (h *cOwnerBootstrapHandoff) snapshot() *cOwnerBootstrapHandoff {
	if h == nil {
		return nil
	}
	out := *h
	if h.Expected.ChildEUID != nil {
		uid := *h.Expected.ChildEUID
		out.Expected.ChildEUID = &uid
	}
	return &out
}

func (h *cOwnerBootstrapHandoff) commandBinding(s cOwnerCompletionSpec) ([]byte, error) {
	if h == nil || h.CapsuleFile == nil || h.ImageFile == nil || h.SourceFile == ([32]byte{}) || s.Binding.Version != 2 {
		return nil, errors.New("missing sealed C bootstrap handoff")
	}
	c := h.Expected
	b := s.Binding
	canonical, err := c.marshal()
	if err != nil || c.Role != "COMMAND" || c.Parent != os.Getpid() || c.Job != b.Job || c.Ordinal != b.Ordinal || c.ChildEUID == nil || *c.ChildEUID != b.UID ||
		c.ExecEnd != b.ExecEnd || c.Image != s.Outer.Expected || c.Source != b.Input || c.Vector != b.Vector {
		return nil, errors.Join(errors.New("sealed C capsule independent binding"), err)
	}
	return canonical, nil
}

type cOwnerBootstrapControls struct {
	capsule     bootstrapRoute
	image       bootstrapArtifact
	lastCapsule []byte
	expected    []byte
	imageDigest [32]byte
	guard       func() error
}

// Read fixed held control bytes, with no shared-offset movement or alias opening.
// Preserve a bounded original even on short read/error; never fabricate a record.
func cOwnerControlBytes(file *os.File, size, cap int64, guard func() error) ([]byte, error) {
	if file == nil || guard == nil || size <= 0 || size > cap || cap > bootstrapCapsuleMax+1 {
		return nil, errors.New("C control byte bounds/guard")
	}
	if err := guard(); err != nil {
		return nil, err
	}
	data := make([]byte, int(size))
	n, original := file.ReadAt(data, 0)
	after := guard()
	if n != len(data) || original != nil || after != nil {
		return data[:n], errors.Join(errors.New("incomplete held C control read"), original, after)
	}
	return data, nil
}

// Hash the held image with original per-read guards. An independent VM owner
// still contains blocked filesystem calls; no timeout goroutine or new clock.
func (c *cOwnerBootstrapControls) verifyImage() error {
	digest, err := c.image.digest(uint32(os.Geteuid()), c.guard)
	if err != nil {
		return err
	}
	if digest != c.imageDigest {
		return errors.New("C bootstrap image digest drift")
	}
	return c.guard()
}

func (c *cOwnerBootstrapControls) capsuleMetadata() error {
	return c.capsule.verify(uint32(os.Geteuid()), false, c.guard)
}

func (c *cOwnerBootstrapControls) verify() error {
	if err := c.guard(); err != nil {
		return err
	}
	if err := c.capsuleMetadata(); err != nil {
		return err
	}
	data, err := cOwnerControlBytes(c.capsule.file, int64(len(c.expected)), bootstrapCapsuleMax, c.guard)
	c.lastCapsule = bytes.Clone(data)
	if err != nil || !bytes.Equal(data, c.expected) {
		return errors.Join(errors.New("held C capsule bytes drift"), err)
	}
	if err := c.capsuleMetadata(); err != nil {
		return err
	}
	return c.verifyImage()
}

// Expectations are frozen before provenance/reservation callbacks can mutate the
// caller's backing struct. Every control is distinct from stdio/root/inner files;
// FD12 deliberately identifies the actual outer executable's inode and bytes.
func openCOwnerBootstrapControls(s cOwnerCompletionSpec, expected []byte, guard func() error) (*cOwnerBootstrapControls, []byte, error) {
	h := s.Bootstrap
	c := &cOwnerBootstrapControls{expected: bytes.Clone(expected), imageDigest: s.Outer.Expected, guard: guard}
	if h == nil || h.CapsuleFile == nil || h.ImageFile == nil || len(expected) == 0 || len(expected) > bootstrapCapsuleMax || guard == nil {
		return nil, nil, errors.New("missing bounded C controls")
	}
	if err := guard(); err != nil {
		return nil, nil, err
	}
	var capsuleInfo, imageInfo os.FileInfo
	e1 := bootstrapInputOperation(guard, func() (err error) { capsuleInfo, err = h.CapsuleFile.Stat(); return })
	e2 := bootstrapInputOperation(guard, func() (err error) { imageInfo, err = h.ImageFile.Stat(); return })
	if e1 != nil || e2 != nil {
		return nil, nil, errors.Join(e1, e2)
	}
	c.capsule = bootstrapRoute{file: h.CapsuleFile, path: filepath.Join(s.Outer.Launch.Dir, "capsule"), initial: capsuleInfo, access: syscall.O_RDONLY, cap: bootstrapCapsuleMax}
	c.image = bootstrapArtifact{file: h.ImageFile, path: s.Outer.Launch.Path, initial: imageInfo}
	// Retain a bounded original from the caller-held regular descriptor even when
	// its bytes are malformed/oversized; this read confers no authority.
	if !capsuleInfo.Mode().IsRegular() || capsuleInfo.Size() <= 0 {
		return nil, nil, errors.New("C capsule regular/size")
	}
	// Validate route/owner/access before retaining any bytes. A wrong descriptor
	// must not turn unrelated held contents into exported failure diagnostics.
	var canonical string
	routeError := bootstrapInputOperation(guard, func() (err error) { canonical, err = filepath.EvalSymlinks(c.capsule.path); return })
	if routeError != nil || canonical != c.capsule.path {
		return nil, nil, errors.Join(errors.New("noncanonical C capsule route"), routeError)
	}
	c.capsule.cap = capsuleInfo.Size()
	if err := c.capsule.verify(uint32(os.Geteuid()), false, guard); err != nil {
		return nil, nil, err
	}
	c.capsule.cap = int64(len(expected))
	original, readError := cOwnerControlBytes(h.CapsuleFile, min(capsuleInfo.Size(), int64(bootstrapCapsuleMax+1)), bootstrapCapsuleMax+1, guard)
	if readError != nil {
		return nil, original, readError
	}
	if capsuleInfo.Size() != int64(len(expected)) || !bytes.Equal(original, expected) {
		return nil, original, errors.New("C capsule differs from prior expected bytes")
	}
	// Only after bounded original retention and prior expected-byte comparison do
	// later checks use the immutable capsule digest; malformed originals stay kept.
	digest := sha256.Sum256(expected)
	c.capsule.digest = &digest
	// Compare every other held route. A descriptor number alone cannot prevent
	// two separately opened descriptors from aliasing one inode.
	other := append([]*os.File(nil), s.Outer.Launch.Files[:]...)
	other = append(other, s.Files[:]...)
	for _, file := range other {
		if file == nil {
			return nil, original, errors.New("missing C handoff route")
		}
		var info os.FileInfo
		err := bootstrapInputOperation(guard, func() (err error) { info, err = file.Stat(); return })
		if err != nil {
			return nil, original, err
		}
		if os.SameFile(capsuleInfo, info) || os.SameFile(imageInfo, info) {
			return nil, original, errors.New("C controls alias another handoff file")
		}
	}
	if os.SameFile(capsuleInfo, imageInfo) {
		return nil, original, errors.New("aliased C capsule/image")
	}
	if err := c.verify(); err != nil {
		return nil, original, err
	}
	return c, original, nil
}

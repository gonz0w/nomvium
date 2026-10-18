// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
)

type AuditMediaReport struct {
	SourceLineage      *SourceLineageReport `json:"source_lineage,omitempty"`
	SHA256             string               `json:"sha256"`
	AuditImageSHA256   string               `json:"audit_image_sha256"`
	Files              int                  `json:"files"`
	InstalledObjects   int                  `json:"installed_objects"`
	DirectRegularFiles int                  `json:"direct_regular_files"`
}

// WriteConstructionAuditMedia adds the complete 79-asset public bundle and a
// source-bound host cross-build to the fixed patch CD. This is diagnostic input
// media, never native executable/factory admission or a caller-selected guest job.
func (b *Bundle) WriteConstructionAuditMedia(output, auditPath string, check func() error) (result AuditMediaReport, err error) {
	if e := b.CheckRoutes(check); e != nil {
		return result, e
	}
	files, e := b.patchMediaFiles()
	if e != nil {
		return result, e
	}
	seen := map[string]bool{}
	for _, f := range files {
		seen[f.name] = true
	}
	var assets []string
	for name := range b.assets {
		assets = append(assets, name)
	}
	slices.Sort(assets)
	for _, name := range assets {
		if !seen[name] {
			a := b.assets[name]
			files = append(files, mediaFile{name, a.file, a.pin.Bytes, a.digest})
		}
	}
	image, e := os.OpenFile(auditPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return result, e
	}
	defer func() {
		err = errors.Join(err, image.Close(), check())
		if err != nil {
			result = AuditMediaReport{}
		}
	}()
	before, e := image.Stat()
	if e != nil {
		return result, e
	}
	meta, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Size() < 64 || before.Size() > 32<<20 || meta.Uid != b.uid || meta.Nlink != 1 || before.Mode()&022 != 0 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return result, errors.New("audit cross-build file profile")
	}
	var header [64]byte
	if e := check(); e != nil {
		return result, e
	}
	n, e := readAndCheck(io.NewSectionReader(image, 0, int64(len(header))), header[:], check)
	if e != nil || n != len(header) {
		return result, errors.Join(errors.New("audit cross-build header read"), e)
	}
	// Fixed header shape rejects accidental host/foreign builds. It is not ELF
	// admission or proof of source/kernel/Go/native runtime authority.
	if !bytes.Equal(header[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}) || header[7] != 12 || binary.LittleEndian.Uint16(header[16:]) != 2 || binary.LittleEndian.Uint16(header[18:]) != 62 {
		return result, errors.New("audit cross-build requires OpenBSD amd64 ELF header")
	}
	digest, size, e := digestWithCheck(io.NewSectionReader(image, 0, before.Size()+1), 32<<20, check)
	if e != nil || size != before.Size() {
		return result, errors.Join(errors.New("audit cross-build length"), e)
	}
	files = append(files, mediaFile{"audit.bin", image, size, digest})
	for name, data := range map[string][]byte{
		"assets.lst":   []byte(strings.Join(assets, "\n") + "\n"),
		"audit.sha256": []byte(fmt.Sprintf("%x\n", digest)),
	} {
		files = append(files, mediaFile{name, bytes.NewReader(data), int64(len(data)), sha256.Sum256(data)})
	}
	slices.SortFunc(files, func(a, b mediaFile) int { return strings.Compare(a.name, b.name) })
	var names []string
	for _, f := range files {
		names = append(names, f.name)
	}
	if len(names) != 85 {
		return result, errors.New("fixed audit media inventory")
	}
	layout, e := namedMediaLayout(files, names)
	if e != nil {
		return result, e
	}
	// Complete index work before output publication; no later inventory pass
	// should separate final media readback from its cross-build observation.
	inventory, e := b.InstalledInventory(check)
	if e != nil {
		return result, e
	}
	hash, e := b.writeMediaLayout(output, layout, check)
	if e != nil {
		return result, e
	}
	after, e := image.Stat()
	route, routeErr := os.Lstat(auditPath)
	var driftErr error
	if e != nil || routeErr != nil || !sameMetadata(before, after) || !sameMetadata(after, route) {
		driftErr = errors.New("audit cross-build drift")
	}
	if e := errors.Join(driftErr, e, routeErr, check()); e != nil {
		return result, e
	}
	direct := 0
	for name, o := range inventory.objects {
		if o.Kind == tar.TypeReg && !generatedConstructionPath(name) {
			direct++
		}
	}
	return AuditMediaReport{SHA256: hash, AuditImageSHA256: fmt.Sprintf("%x", digest), Files: len(names), InstalledObjects: inventory.ObjectsCount(), DirectRegularFiles: direct}, check()
}

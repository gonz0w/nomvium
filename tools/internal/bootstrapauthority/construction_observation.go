// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ConstructionObservation is an inert read-only diagnostic, never a native
// factory or generation permit. Direct comparisons do not approve the three
// generated candidates, their writers, running kernel, entry or compiler use.
type ConstructionObservation struct {
	DirectInputsCompared bool                   `json:"direct_inputs_compared"`
	RegularFilesCompared int                    `json:"regular_files_compared"`
	Generated            []GeneratedObservation `json:"generated_unqualified"`
	WriterApproved       bool                   `json:"writer_approved"`
	NativeAdmission      bool                   `json:"native_admission"`
}
type GeneratedObservation struct {
	Path           string `json:"path"`
	SignedAsset    string `json:"signed_asset"`
	SignedBytes    int64  `json:"signed_bytes"`
	SignedSHA256   string `json:"signed_sha256"`
	ObservedBytes  int64  `json:"observed_bytes"`
	ObservedSHA256 string `json:"observed_sha256"`
	UID            uint32 `json:"uid"`
	GID            uint32 `json:"gid"`
	Mode           uint32 `json:"mode"`
	Links          uint64 `json:"links"`
	// Even equality does not establish generation or running-image authority.
	MatchesSignedBytes bool `json:"matches_signed_bytes"`
}

func generatedConstructionPath(name string) bool {
	switch name {
	case "usr/libexec/ld.so", "usr/lib/libc.so.103.0", "usr/lib/libcrypto.so.57.2":
		return true
	}
	return false
}

func (i Inventory) ObserveConstructionInputs(root *os.Root, check func() error) (ConstructionObservation, error) {
	result := ConstructionObservation{}
	// This is a fixed base/comp research profile, not caller-supplied exclusions.
	for _, name := range []string{"usr/libexec/ld.so", "usr/lib/libc.so.103.0", "usr/lib/libcrypto.so.57.2"} {
		o, ok := i.objects[name]
		if !ok || o.Kind != tar.TypeReg {
			return result, errors.New("missing fixed generated candidate inventory")
		}
	}
	for _, name := range []string{"etc/rc", "usr/share/relink/usr/libexec/ld.so.a", "usr/share/relink/usr/lib/libc.so.103.0.a", "usr/share/relink/usr/lib/libcrypto.so.57.2.a"} {
		o, ok := i.objects[name]
		if !ok || o.Kind != tar.TypeReg {
			return result, errors.New("missing fixed generation input inventory")
		}
	}
	if e := i.checkInstalled(root, check, &result); e != nil {
		return result, e
	}
	if len(result.Generated) != 3 {
		return result, errors.New("incomplete generated candidate observations")
	}
	result.DirectInputsCompared = true
	return result, nil
}
func observeGenerated(root *os.Root, name string, object Object, before os.FileInfo, check func() error) (GeneratedObservation, error) {
	var result GeneratedObservation
	meta, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > 64<<20 || meta.Nlink != 1 {
		return result, fmt.Errorf("%s: generated candidate shape", name)
	}
	// The common loop already requires the signed root/bin owner and exact mode.
	// Size/content are observed separately and are explicitly not authenticated.
	f, e := openInstalledRoute(root, name, before)
	if e != nil {
		return result, e
	}
	digest, n, readErr := digestWithCheck(f, 64<<20, check)
	after, statErr := f.Stat()
	closeErr := f.Close()
	route, routeErr := root.Lstat(name)
	if e = errors.Join(readErr, statErr, closeErr, routeErr); e != nil {
		return result, e
	}
	if n != before.Size() || !sameMetadata(before, after) || !sameMetadata(after, route) {
		return result, fmt.Errorf("%s: generated candidate route/content drift", name)
	}
	result = GeneratedObservation{Path: name, SignedAsset: object.Asset, SignedBytes: object.Bytes,
		SignedSHA256: fmt.Sprintf("%x", object.SHA256), ObservedBytes: n, ObservedSHA256: fmt.Sprintf("%x", digest),
		UID: meta.Uid, GID: meta.Gid, Mode: uint32(before.Mode().Perm()), Links: uint64(meta.Nlink),
		MatchesSignedBytes: n == object.Bytes && digest == object.SHA256}
	return result, check()
}

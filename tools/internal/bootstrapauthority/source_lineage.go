// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Fixed release-source review inputs. This is a selected source lineage, not
// a complete build dependency graph, compiled ABI or running-kernel proof.
var reviewedSourceFiles = []string{
	"include/sha2.h", "lib/libc/hash/Makefile.inc", "lib/libc/hash/SHA256Init.3", "lib/libc/hash/sha2.c",
	"gnu/usr.bin/clang/clang/Makefile", "gnu/usr.bin/clang/lld/Makefile",
	"sys/kern/kern_event.c", "sys/kern/kern_exec.c", "sys/kern/kern_exit.c", "sys/kern/kern_prot.c", "sys/kern/kern_sysctl.c",
	"sys/sys/event.h", "sys/sys/proc.h", "sys/sys/siginfo.h", "sys/sys/sysctl.h", "sys/sys/types.h", "sys/sys/ucred.h", "sys/sys/wait.h",
}

type sourceFile struct {
	data  []byte
	asset string
	base  [32]byte
}
type SourceLineageReport struct {
	Files                 int               `json:"files"`
	Patches               int               `json:"patches"`
	Hunks                 int               `json:"hunks"`
	Bytes                 int64             `json:"bytes"`
	SHA256                string            `json:"sha256"`
	Excluded              []string          `json:"excluded"`
	Reviewed              map[string]string `json:"reviewed"`
	NativeAdmission       bool              `json:"native_admission"`
	SignedHeadersCompared int               `json:"signed_headers_compared"`
}

func sourceArchive(name string) string {
	if strings.HasPrefix(name, "sys/") {
		return "sys.tar.gz"
	}
	return "src.tar.gz"
}

// VerifyBundleSources adds inert source reconstruction to complete bundle
// authentication. Legacy VerifyBundle and strict installed comparison retain
// their original behavior. No source bytes are extracted, compiled or executed.
func VerifyBundleSources(directory string, baseKey, patchKey []byte, check func() error) (*Bundle, BundleReport, error) {
	pins, e := PinnedInputs()
	if e != nil {
		return nil, BundleReport{}, e
	}
	return verifyBundleProfile(directory, baseKey, patchKey, check, pins, true)
}

func (b *Bundle) sourcePlan(key []byte, check func() error) (map[string]bool, error) {
	selected := map[string]bool{}
	for _, name := range reviewedSourceFiles {
		selected[name] = true
	}
	names := make([]string, 0)
	for name := range b.assets {
		if strings.HasSuffix(name, ".patch.sig") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		data, e := b.small(name, check)
		if e != nil {
			return nil, e
		}
		body, e := VerifySignify(key, data)
		if e != nil {
			return nil, e
		}
		deltas, e := parseSourcePatch(body, check)
		if e != nil {
			return nil, fmt.Errorf("%s: %w", name, e)
		}
		// The three X-server patches are authenticated/parsed, but xenocara
		// isn't installed or present in the two reviewed source archives.
		xserver := name == "001_xserver.patch.sig" || name == "020_xserver.patch.sig" || name == "032_xserver.patch.sig"
		for _, d := range deltas {
			xroute := strings.HasPrefix(d.name, "xserver/") || strings.HasPrefix(d.name, "lib/libXfont2/")
			if xroute != xserver {
				return nil, errors.New("source patch family disagreement")
			}
			if !xserver {
				selected[d.name] = true
			}
		}
		if xserver {
			b.sourceExcluded = append(b.sourceExcluded, name)
			continue
		}
		b.sourcePatches = append(b.sourcePatches, sourcePatch{asset: name, deltas: deltas})
	}
	if len(b.sourcePatches) != 31 || len(b.sourceExcluded) != 3 || len(selected) > 1024 {
		return nil, errors.New("source patch selection bound/inventory")
	}
	return selected, check()
}

func scanSources(input io.Reader, asset string, selected map[string]bool, check func() error) (map[string]sourceFile, error) {
	files := map[string]sourceFile{}
	z, e := gzip.NewReader(bufio.NewReaderSize(input, 128<<10))
	if e != nil {
		return nil, e
	}
	defer z.Close()
	expanded := &checkedReader{r: z, check: check, max: 2 << 30}
	t := tar.NewReader(expanded)
	seen := map[string]bool{}
	members, retained := 0, int64(0)
	for {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		if e = check(); e != nil {
			return nil, e
		}
		members++
		if members > 200000 || h.Size < 0 || h.Size > 512<<20 {
			return nil, errors.New("source archive member/size bound")
		}
		name, e := archiveName(h.Name)
		if e != nil {
			return nil, e
		}
		if name == "" {
			if h.Typeflag != tar.TypeDir {
				return nil, errors.New("source archive root type")
			}
			continue
		}
		if seen[name] {
			return nil, errors.New("duplicate source archive route")
		}
		seen[name] = true
		if !selected[name] {
			continue
		}
		if sourceArchive(name) != asset || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA || h.Size < 1 || h.Size > sourceFileMax || h.Mode&022 != 0 {
			return nil, fmt.Errorf("%s: source archive selection type/profile", name)
		}
		retained += h.Size
		if retained > sourceTotalMax {
			return nil, errors.New("selected source byte bound")
		}
		// The already bounded tar size permits one exact allocation. ReadFull
		// still rejects truncation; Next checks padding/headers and the complete
		// gzip stream/hash is drained and authenticated before publication.
		data := make([]byte, h.Size)
		n, e := io.ReadFull(t, data)
		if e != nil || int64(n) != h.Size {
			return nil, errors.Join(errors.New("selected source read"), e)
		}
		files[name] = sourceFile{data: data, asset: asset, base: sha256.Sum256(data)}
	}
	if _, e = io.Copy(io.Discard, expanded); e != nil {
		return nil, e
	}
	for name := range selected {
		if sourceArchive(name) == asset {
			if _, ok := files[name]; !ok {
				return nil, fmt.Errorf("%s: selected source absent", name)
			}
		}
	}
	return files, check()
}

func (b *Bundle) reconstructSources(check func() error) (SourceLineageReport, error) {
	result := SourceLineageReport{Excluded: slices.Clone(b.sourceExcluded), Reviewed: map[string]string{}}
	if e := b.CheckRoutes(check); e != nil {
		return result, e
	}
	if len(b.sources) == 0 || len(b.sourcePatches) != 31 {
		return result, errors.New("incomplete source lineage")
	}
	files := make(map[string]sourceFile, len(b.sources))
	for name, f := range b.sources {
		files[name] = f
	}
	chains := map[string][]string{}
	for _, p := range b.sourcePatches {
		for _, d := range p.deltas {
			f, ok := files[d.name]
			if !ok {
				return result, errors.New("unowned source delta")
			}
			data, e := applySourceDelta(f.data, d, check)
			if e != nil {
				return result, fmt.Errorf("%s: %w", p.asset, e)
			}
			f.data = data
			files[d.name] = f
			chains[d.name] = append(chains[d.name], p.asset)
			result.Hunks += len(d.hunks)
		}
		result.Patches++
	}
	// Versioned, ordered, unambiguous transcript binds source archive pins,
	// every before/after digest and each signed patch applied to each route.
	h := sha256.New()
	fmt.Fprintln(h, "NOMVIUM-SOURCE-LINEAGE-1")
	for _, asset := range []string{"src.tar.gz", "sys.tar.gz"} {
		fmt.Fprintf(h, "archive\t%s\t%x\n", asset, b.assets[asset].digest)
	}
	for _, p := range b.sourcePatches {
		fmt.Fprintf(h, "patch\t%s\t%x\n", p.asset, b.assets[p.asset].digest)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if e := check(); e != nil {
			return result, e
		}
		f := files[name]
		digest := fmt.Sprintf("%x", sha256.Sum256(f.data))
		fmt.Fprintf(h, "file\t%s\t%s\t%x\t%d\t%s\t%s\n", name, f.asset, f.base, len(f.data), digest, strings.Join(chains[name], ","))
		result.Files++
		result.Bytes += int64(len(f.data))
		if result.Bytes > sourceTotalMax {
			return result, errors.New("reconstructed source aggregate bound")
		}
	}
	for _, name := range reviewedSourceFiles {
		f, ok := files[name]
		if !ok {
			return result, errors.New("reviewed source missing")
		}
		result.Reviewed[name] = fmt.Sprintf("%x", sha256.Sum256(f.data))
	}
	// Corroborate eight source headers against independently authenticated
	// binary-set headers. Actual installed bytes are checked later by the
	// selected installed audit; this alone is not installed/runtime agreement.
	index, e := b.InstalledInventory(check)
	if e != nil {
		return result, e
	}
	for _, name := range reviewedSourceFiles {
		target := ""
		if name == "include/sha2.h" {
			target = "usr/include/sha2.h"
		}
		if strings.HasPrefix(name, "sys/sys/") {
			target = "usr/include/" + strings.TrimPrefix(name, "sys/")
		}
		if target == "" {
			continue
		}
		f := files[name]
		o, ok := index.Lookup(target)
		if !ok || o.Kind != tar.TypeReg || o.Bytes != int64(len(f.data)) || o.SHA256 != sha256.Sum256(f.data) {
			return result, fmt.Errorf("%s: signed source/binary header disagreement", name)
		}
		result.SignedHeadersCompared++
	}
	result.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	return result, b.CheckRoutes(check)
}

// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

//go:embed inputs.json
var pinBytes []byte

type Asset struct {
	URL    string `json:"url"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type Key struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Pins struct {
	Release      string           `json:"release"`
	Architecture string           `json:"architecture"`
	Reviewed     string           `json:"reviewed"`
	Scope        string           `json:"scope"`
	Keys         map[string]Key   `json:"keys"`
	Assets       map[string]Asset `json:"assets"`
}

func PinnedInputs() (Pins, error) {
	var p Pins
	d := json.NewDecoder(strings.NewReader(string(pinBytes)))
	d.DisallowUnknownFields()
	if e := d.Decode(&p); e != nil {
		return p, e
	}
	if p.Release != "7.9" || p.Architecture != "amd64" || len(p.Keys) != 2 || len(p.Assets) != 76 {
		return p, errors.New("invalid frozen authority inventory")
	}
	for name, a := range p.Assets {
		if filepath.Base(name) != name || strings.ContainsAny(name, "\\\t\r\n ") || a.Bytes < 1 || a.Bytes > 512<<20 || len(a.SHA256) != 64 {
			return p, errors.New("invalid authority asset pin")
		}
		h, e := hex.DecodeString(a.SHA256)
		if e != nil || hex.EncodeToString(h) != a.SHA256 {
			return p, errors.New("invalid authority asset digest")
		}
	}
	return p, nil // Fresh decoded maps; callers cannot change the embedded pins.
}

type heldAsset struct {
	file    *os.File
	initial os.FileInfo
	pin     Asset
	digest  [32]byte
}

// Bundle authenticates fixed public asset bytes/signatures. It does not establish
// installed object/kernel agreement, native profiles, clock/permit or fork authority.
// Every held asset remains owned by this object until Close; no descriptors leak
// through an exported accessor or become caller-selected native executables.
type Bundle struct {
	root    *os.Root
	path    string
	initial os.FileInfo
	uid     uint32
	assets  map[string]heldAsset
	closed  bool
}
type BundleReport struct {
	Assets            int               `json:"assets"`
	Bytes             int64             `json:"bytes"`
	SourcePatches     int               `json:"source_patches"`
	BinaryPatches     int               `json:"binary_patches"`
	SignatureVerified bool              `json:"signature_verified"`
	NativeAdmission   bool              `json:"native_admission"`
	Digests           map[string]string `json:"digests"`
}

func digestWithCheck(r io.Reader, cap int64, check func() error) ([32]byte, int64, error) {
	var result [32]byte
	h := sha256.New()
	buffer := make([]byte, 128<<10)
	var n int64
	for {
		if e := check(); e != nil {
			return result, n, e
		}
		count, e := r.Read(buffer)
		if count < 0 || count > len(buffer) {
			return result, n, errors.New("invalid authority read")
		}
		n += int64(count)
		if n > cap {
			return result, n, errors.New("authority byte bound")
		}
		_, _ = h.Write(buffer[:count])
		if e == io.EOF {
			break
		}
		if e != nil {
			return result, n, e
		}
		if count == 0 {
			return result, n, io.ErrNoProgress
		}
	}
	if e := check(); e != nil {
		return result, n, e
	}
	copy(result[:], h.Sum(nil))
	return result, n, nil
}
func sameMetadata(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime() == b.ModTime()
}
func privateFile(st os.FileInfo, uid uint32) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && st.Mode().IsRegular() && st.Mode().Perm() == 0600 && s.Uid == uid && s.Nlink == 1
}
func (b *Bundle) Close() error {
	if b == nil || b.closed {
		return nil
	}
	b.closed = true
	var e error
	for _, a := range b.assets {
		e = errors.Join(e, a.file.Close())
	}
	if b.root != nil {
		e = errors.Join(e, b.root.Close())
	}
	return e
}
func (b *Bundle) CheckRoutes(check func() error) error {
	if b == nil || b.closed || b.root == nil || b.assets == nil || check == nil {
		return errors.New("closed/unowned authority bundle")
	}
	if e := check(); e != nil {
		return e
	}
	heldRoot, rootErr := b.root.Stat(".")
	path, e := os.Lstat(b.path)
	if rootErr != nil || !os.SameFile(heldRoot, b.initial) || e != nil || !os.SameFile(path, b.initial) || path.Mode() != os.ModeDir|0700 {
		return errors.New("authority namespace drift")
	}
	for name, a := range b.assets {
		if e := check(); e != nil {
			return e
		}
		held, e := a.file.Stat()
		if e != nil {
			return e
		}
		path, e := b.root.Lstat(name)
		if e != nil || !privateFile(held, b.uid) || !sameMetadata(held, a.initial) || !sameMetadata(path, held) {
			return errors.New("authority held asset/route drift")
		}
	}
	return check()
}
func (b *Bundle) RecheckBytes(check func() error) error {
	if e := b.CheckRoutes(check); e != nil {
		return e
	}
	for _, a := range b.assets {
		h, n, e := digestWithCheck(io.NewSectionReader(a.file, 0, a.pin.Bytes+1), a.pin.Bytes, check)
		if e != nil || n != a.pin.Bytes || h != a.digest {
			return errors.Join(errors.New("authority asset bytes changed"), e)
		}
	}
	return b.CheckRoutes(check)
}
func (b *Bundle) small(name string, check func() error) ([]byte, error) {
	a, ok := b.assets[name]
	if !ok || a.pin.Bytes > bootstrapSignedMax {
		return nil, errors.New("authority signed input selection")
	}
	if e := check(); e != nil {
		return nil, e
	}
	data, e := io.ReadAll(io.NewSectionReader(a.file, 0, a.pin.Bytes+1))
	if e != nil || int64(len(data)) != a.pin.Bytes {
		return nil, errors.Join(errors.New("authority signed input length"), e)
	}
	if sha256.Sum256(data) != a.digest {
		return nil, errors.New("authority signed bytes changed")
	}
	return data, check()
}
func VerifyBundle(directory string, baseKey, patchKey []byte, check func() error) (*Bundle, BundleReport, error) {
	pins, e := PinnedInputs()
	if e != nil {
		return nil, BundleReport{}, e
	}
	return verifyBundle(directory, baseKey, patchKey, check, pins)
}
func verifyBundle(directory string, baseKey, patchKey []byte, check func() error, pins Pins) (result *Bundle, report BundleReport, err error) {
	report.Digests = map[string]string{}
	if check == nil {
		return nil, report, errors.New("missing authority deadline guard")
	}
	if e := check(); e != nil {
		return nil, report, e
	}
	var e error
	for name, key := range map[string][]byte{"base": baseKey, "syspatch": patchKey} {
		if fmt.Sprintf("%x", sha256.Sum256(key)) != pins.Keys[name].SHA256 {
			return nil, report, errors.New("unadmitted installed release key")
		}
	}
	canonical, e := filepath.EvalSymlinks(directory)
	if e != nil || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || canonical != directory {
		return nil, report, errors.New("noncanonical authority namespace")
	}
	b := &Bundle{path: directory, uid: uint32(os.Geteuid()), assets: map[string]heldAsset{}}
	defer func() {
		if err != nil {
			err = errors.Join(err, b.Close())
		}
	}()
	b.root, e = os.OpenRoot(directory)
	if e != nil {
		return nil, report, e
	}
	b.initial, e = os.Lstat(directory)
	if e != nil {
		return nil, report, e
	}
	meta, ok := b.initial.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != b.uid || b.initial.Mode() != os.ModeDir|0700 {
		return nil, report, errors.New("authority namespace profile")
	}
	entries, e := b.root.Open(".")
	if e != nil {
		return nil, report, e
	}
	names, e := entries.Readdirnames(78)
	closeErr := entries.Close()
	if e != nil && e != io.EOF || closeErr != nil {
		return nil, report, errors.Join(e, closeErr)
	}
	if len(names) != len(pins.Assets) {
		return nil, report, errors.New("authority input inventory")
	}
	slices.Sort(names)
	for _, name := range names {
		if e := check(); e != nil {
			return nil, report, e
		}
		pin, ok := pins.Assets[name]
		if !ok {
			return nil, report, errors.New("unknown authority input")
		}
		initial, e := b.root.Lstat(name)
		if e != nil || !privateFile(initial, b.uid) || initial.Size() != pin.Bytes {
			return nil, report, errors.New("authority input profile/size")
		}
		f, e := b.root.Open(name)
		if e != nil {
			return nil, report, e
		}
		a := heldAsset{file: f, initial: initial, pin: pin}
		b.assets[name] = a
		held, e := f.Stat()
		if e != nil || !sameMetadata(initial, held) {
			return nil, report, errors.New("authority open race")
		}
		h, n, e := digestWithCheck(io.NewSectionReader(f, 0, pin.Bytes+1), pin.Bytes, check)
		if e != nil || n != pin.Bytes || fmt.Sprintf("%x", h) != pin.SHA256 {
			return nil, report, errors.Join(errors.New("authority pinned input bytes"), e)
		}
		a.digest = h
		b.assets[name] = a
		report.Assets++
		report.Bytes += n
		report.Digests[name] = pin.SHA256
	}
	for _, family := range []struct{ name, key string }{{"release-manifest.sig", "base"}, {"source-manifest.sig", "base"}, {"syspatch-manifest.sig", "syspatch"}} {
		data, e := b.small(family.name, check)
		if e != nil {
			return nil, report, e
		}
		key := baseKey
		if family.key == "syspatch" {
			key = patchKey
		}
		body, e := VerifySignify(key, data)
		if e != nil {
			return nil, report, e
		}
		manifest, e := Checksums(body)
		if e != nil {
			return nil, report, e
		}
		needed := []string{"base79.tgz", "comp79.tgz", "bsd.mp"}
		if family.name == "source-manifest.sig" {
			needed = []string{"src.tar.gz", "sys.tar.gz"}
		}
		if family.name == "syspatch-manifest.sig" {
			needed = nil
			for name := range pins.Assets {
				if strings.HasPrefix(name, "syspatch79-") {
					needed = append(needed, name)
				}
			}
			if len(manifest) != 34 || len(needed) != 34 {
				return nil, report, errors.New("signed syspatch inventory")
			}
			report.BinaryPatches = len(needed)
		}
		for _, name := range needed {
			if fmt.Sprintf("%x", manifest[name]) != pins.Assets[name].SHA256 {
				return nil, report, errors.New("signed manifest asset mismatch")
			}
		}
	}
	for name := range pins.Assets {
		if strings.HasSuffix(name, ".patch.sig") {
			data, e := b.small(name, check)
			if e != nil {
				return nil, report, e
			}
			body, e := VerifySignify(baseKey, data)
			if e != nil || len(body) == 0 {
				return nil, report, errors.Join(errors.New("signed source patch"), e)
			}
			report.SourcePatches++
		}
	}
	if report.SourcePatches != 34 {
		return nil, report, errors.New("signed source patch inventory")
	}
	if e := b.CheckRoutes(check); e != nil {
		return nil, report, e
	}
	report.SignatureVerified = true
	return b, report, nil
}

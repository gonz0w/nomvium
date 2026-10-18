// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"context"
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
	"sync"
	"syscall"
	"time"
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
	if p.Release != "7.9" || p.Architecture != "amd64" || len(p.Keys) != 2 || len(p.Assets) != 79 {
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
	root           *os.Root
	path           string
	initial        os.FileInfo
	uid            uint32
	assets         map[string]heldAsset
	indexes        map[string]Inventory
	closed         bool
	sources        map[string]sourceFile
	sourcePatches  []sourcePatch
	sourceExcluded []string
}
type BundleReport struct {
	Work              []AssetWork          `json:"work,omitempty"`
	SourceLineage     *SourceLineageReport `json:"source_lineage,omitempty"`
	Assets            int                  `json:"assets"`
	Bytes             int64                `json:"bytes"`
	SourcePatches     int                  `json:"source_patches"`
	BinaryPatches     int                  `json:"binary_patches"`
	SignatureVerified bool                 `json:"signature_verified"`
	NativeAdmission   bool                 `json:"native_admission"`
	Digests           map[string]string    `json:"digests"`
}

// AssetWork is bounded diagnostic work accounting. It grants no authority and
// never changes a deadline, asset pin, complete flag or native admission result.
type AssetWork struct {
	Asset           string `json:"asset"`
	ElapsedNS       int64  `json:"elapsed_ns"`
	Bytes           int64  `json:"bytes"`
	CompressedReads int    `json:"compressed_reads,omitempty"`
	Error           string `json:"error,omitempty"`
}

func digestWithCheck(r io.Reader, cap int64, check func() error) ([32]byte, int64, error) {
	var result [32]byte
	if cap < 0 || check == nil {
		return result, 0, errors.New("invalid authority hash bound/guard")
	}
	// Thousands of tiny signed headers must not each allocate a 128-KiB
	// scratch buffer. Keep the same ceiling and read at most cap+1 for small
	// objects, preserving EOF/overrun/no-progress/deadline checks.
	size := int64(128 << 10)
	if cap < size {
		size = cap + 1
	}
	buffer := make([]byte, size)
	return digestWithBuffer(r, cap, check, buffer)
}

// The scratch belongs to one serial scanner/comparison, never a global pool or
// shared reader. Every invocation starts a new hash and performs the same full
// EOF, byte, progress and deadline checks. No bytes/digest are cached.
func digestWithBuffer(r io.Reader, cap int64, check func() error, buffer []byte) ([32]byte, int64, error) {
	var result [32]byte
	if cap < 0 || check == nil || len(buffer) == 0 || len(buffer) > 128<<10 {
		return result, 0, errors.New("invalid authority hash scratch/bound/guard")
	}
	if cap < int64(len(buffer)) {
		buffer = buffer[:cap+1]
	}
	h := sha256.New()
	var n int64
	for {
		if e := check(); e != nil {
			return result, n, e
		}
		count, e := readAndCheck(r, buffer, check)
		n += int64(count)
		if n > cap {
			return result, n, errors.Join(errors.New("authority byte bound"), e)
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

// The caller checks before the operation. Check again immediately after each
// actual bounded read, including failed/short reads, without hiding its error.
// Plain EOF must remain plain EOF when no failure accompanies it: archive drains
// use that distinction to finish rather than suppress a joined deadline failure.
func readAndCheck(r io.Reader, p []byte, check func() error) (int, error) {
	n, readErr := r.Read(p)
	guardErr := check()
	if n < 0 || n > len(p) {
		return 0, errors.Join(errors.New("invalid authority read count"), readErr, guardErr)
	}
	if n == 0 && readErr == nil && len(p) > 0 {
		readErr = io.ErrNoProgress
	}
	if guardErr != nil {
		return n, errors.Join(readErr, guardErr)
	}
	return n, readErr
}
func sameMetadata(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || a.ModTime() != b.ModTime() {
		return false
	}
	left, leftOK := a.Sys().(*syscall.Stat_t)
	right, rightOK := b.Sys().(*syscall.Stat_t)
	return leftOK && rightOK && left != nil && right != nil && left.Uid == right.Uid && left.Gid == right.Gid && left.Nlink == right.Nlink && sameChangeTime(left, right)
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
	if e := b.checkNamespace(check); e != nil {
		return e
	}
	entries, e := b.root.Open(".")
	if e != nil {
		return errors.Join(e, check())
	}
	names, readErr := entries.Readdirnames(len(b.assets) + 1)
	closeErr := entries.Close()
	if readErr == io.EOF {
		readErr = nil
	}
	var censusErr error
	if len(names) != len(b.assets) {
		censusErr = errors.New("authority namespace inventory drift")
	}
	for _, name := range names {
		if _, ok := b.assets[name]; !ok {
			censusErr = errors.Join(censusErr, errors.New("authority namespace member drift"))
			break
		}
	}
	if e := errors.Join(censusErr, readErr, closeErr, check()); e != nil {
		return e
	}
	// Stable order makes the observation sequence reproducible; map iteration is not an
	// independent authority or an excuse to replace original file metadata.
	slices.Sort(names)
	for _, name := range names {
		a := b.assets[name]
		if e := check(); e != nil {
			return e
		}
		held, heldErr := a.file.Stat()
		path, pathErr := b.root.Lstat(name)
		var drift error
		if heldErr != nil || pathErr != nil || !privateFile(held, b.uid) || !sameMetadata(held, a.initial) || !sameMetadata(path, held) {
			drift = fmt.Errorf("%s: authority held asset/route drift", name)
		}
		if e := errors.Join(drift, heldErr, pathErr, check()); e != nil {
			return e
		}
	}
	return b.checkNamespace(check)
}

// Compare both directory routes to the original authentication observation.
// Checking only the inode and current 0700 mode misses restored access changes,
// transient namespace writes and changes during the asset pass. This remains
// observational, bounded by metadata resolution and the original check context.
func (b *Bundle) checkNamespace(check func() error) error {
	if e := check(); e != nil {
		return e
	}
	held, heldErr := b.root.Stat(".")
	route, routeErr := os.Lstat(b.path)
	var drift error
	if heldErr != nil || routeErr != nil || !sameMetadata(b.initial, held) || !sameMetadata(b.initial, route) {
		drift = errors.New("authority namespace drift")
	}
	return errors.Join(drift, heldErr, routeErr, check())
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
	return verifyBundleProfile(directory, baseKey, patchKey, check, pins, false)
}
func verifyBundleProfile(directory string, baseKey, patchKey []byte, check func() error, pins Pins, sources bool) (result *Bundle, report BundleReport, err error) {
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
	b := &Bundle{path: directory, uid: uint32(os.Geteuid()), assets: map[string]heldAsset{}, indexes: map[string]Inventory{}}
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
	names, e := entries.Readdirnames(len(pins.Assets) + 1)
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
		f, e := b.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return nil, report, e
		}
		a := heldAsset{file: f, initial: initial, pin: pin}
		b.assets[name] = a
		held, e := f.Stat()
		if e != nil || !sameMetadata(initial, held) {
			return nil, report, errors.New("authority open race")
		}
		expected, e := hex.DecodeString(pin.SHA256)
		if e != nil || len(expected) != 32 {
			return nil, report, errors.New("invalid fixed asset digest")
		}
		copy(a.digest[:], expected)
		b.assets[name] = a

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
		needed := []string{"base79.tgz", "comp79.tgz", "bsd.mp", "bsd", "miniroot79.img", "INSTALL.amd64"}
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
	var selected map[string]bool
	if sources {
		selected, e = b.sourcePlan(baseKey, check)
		if e != nil {
			return nil, report, e
		}
		b.sources = map[string]sourceFile{}
	}
	if e := b.verifyAssets(check, &report, selected); e != nil {
		return nil, report, e
	}
	if sources {
		lineage, e := b.reconstructSources(check)
		report.SourceLineage = &lineage
		if e != nil {
			return nil, report, e
		}
	}
	if e := b.CheckRoutes(check); e != nil {
		return nil, report, e
	}
	report.SignatureVerified = true
	return b, report, nil
}

// Exactly two joined readers overlap independent regular-file work. Signed
// manifests/source bodies are checked first; archive interpretation is inert and
// remains private until its complete compressed hash, framing and inventory pass.
// No compiler/observer process, new window or unowned timeout goroutine exists.
func (b *Bundle) verifyAssets(check func() error, report *BundleReport, sources map[string]bool) error {
	type job struct {
		name  string
		asset heldAsset
	}
	type receipt struct {
		name    string
		digest  [32]byte
		bytes   int64
		index   *Inventory
		sources map[string]sourceFile
		err     error
		work    AssetWork
	}
	abort, cancel := context.WithCancel(context.Background())
	defer cancel()
	var guard sync.Mutex
	checked := func() error {
		if e := abort.Err(); e != nil {
			return e
		}
		guard.Lock()
		defer guard.Unlock()
		return check()
	}
	names := make([]string, 0, len(b.assets))
	for name := range b.assets {
		names = append(names, name)
	}
	slices.Sort(names)
	jobs := make(chan job, len(names))
	results := make(chan receipt, 2)
	for _, name := range names {
		jobs <- job{name, b.assets[name]}
	}
	close(jobs)
	var workers sync.WaitGroup
	for n := 0; n < 2; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := range jobs {
				if abort.Err() != nil {
					return
				}
				started := time.Now()
				r := receipt{name: j.name, work: AssetWork{Asset: j.name}}
				if j.name == "base79.tgz" || j.name == "comp79.tgz" || strings.HasPrefix(j.name, "syspatch79-") {
					compressed := sha256.New()
					input := &checkedReader{r: io.NewSectionReader(j.asset.file, 0, j.asset.pin.Bytes+1), check: checked, max: j.asset.pin.Bytes}
					index, e := scanInstalled(io.TeeReader(input, compressed), j.name, checked)
					r.err = e
					r.bytes = input.total
					r.work.CompressedReads = input.reads
					copy(r.digest[:], compressed.Sum(nil))
					if e == nil {
						r.index = &index
					}
				} else if sources != nil && (j.name == "src.tar.gz" || j.name == "sys.tar.gz") {
					compressed := sha256.New()
					input := &checkedReader{r: io.NewSectionReader(j.asset.file, 0, j.asset.pin.Bytes+1), check: checked, max: j.asset.pin.Bytes}
					r.sources, r.err = scanSources(io.TeeReader(input, compressed), j.name, sources, checked)
					r.bytes = input.total
					r.work.CompressedReads = input.reads
					copy(r.digest[:], compressed.Sum(nil))
				} else {
					r.digest, r.bytes, r.err = digestWithCheck(io.NewSectionReader(j.asset.file, 0, j.asset.pin.Bytes+1), j.asset.pin.Bytes, checked)
				}
				if r.err == nil && (r.bytes != j.asset.pin.Bytes || r.digest != j.asset.digest) {
					r.err = errors.New("authority pinned input bytes")
				}
				r.work.ElapsedNS = time.Since(started).Nanoseconds()
				r.work.Bytes = r.bytes
				if r.err != nil {
					r.work.Error = r.err.Error()
				}
				results <- r
			}
		}()
	}
	go func() { workers.Wait(); close(results) }()
	var failure error
	retained := 0
	for r := range results {
		if sources != nil {
			report.Work = append(report.Work, r.work)
		}
		if r.err != nil {
			failure = errors.Join(failure, fmt.Errorf("%s: %w", r.name, r.err))
			cancel()
			continue
		}
		if r.index != nil {
			retained += r.index.ObjectsCount()
			if retained > 20000 {
				failure = errors.Join(failure, errors.New("aggregate installed object bound"))
				cancel()
				continue
			}
			b.indexes[r.name] = *r.index
		}
		for name, file := range r.sources {
			if _, exists := b.sources[name]; exists {
				failure = errors.Join(failure, errors.New("duplicate source family"))
				cancel()
				continue
			}
			b.sources[name] = file
		}
		report.Assets++
		report.Bytes += r.bytes
		report.Digests[r.name] = b.assets[r.name].pin.SHA256
	}
	slices.SortFunc(report.Work, func(a, b AssetWork) int { return strings.Compare(a.Asset, b.Asset) })
	if failure != nil {
		return errors.Join(failure, check())
	}
	if report.Assets != len(b.assets) {
		return errors.New("incomplete authority asset inventory")
	}
	return check()
}

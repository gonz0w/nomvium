// SPDX-License-Identifier: BSD-3-Clause
// Native-only source preparation fixture. It never runs retrieved source programs.
package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const maxFile = 16 << 20
const maxSelected = 32 << 20
const maxExpanded = 2 << 30
const maxEntries = 150000

var paxTime = regexp.MustCompile(`^-?[0-9]+(?:\.[0-9]+)?$`)
var roots = []string{"usr.sbin/unbound", "sbin/unwind/libunbound"}

type asset struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type pins struct {
	Assets      map[string]asset `json:"assets"`
	Preparation struct {
		ReleaseFiles int    `json:"release_files"`
		ReleaseBytes int64  `json:"release_bytes"`
		ReleaseSHA   string `json:"release_tree_sha256"`
		PatchedFiles int    `json:"patched_files"`
		PatchedBytes int64  `json:"patched_bytes"`
		PatchedSHA   string `json:"patched_tree_sha256"`
		ModeSHA      string `json:"mode_sha256"`
		PatchSHA     string `json:"patch_body_sha256"`
		PatchFiles   int    `json:"patch_files"`
	} `json:"preparation"`
	PatchedUnbound struct {
		Files int    `json:"regular_files"`
		Bytes int64  `json:"regular_bytes"`
		SHA   string `json:"tree_sha256"`
	} `json:"patched_unbound"`
}
type snapshot struct {
	Files         int    `json:"files"`
	Bytes         int64  `json:"bytes"`
	SHA256        string `json:"sha256"`
	ModeSHA256    string `json:"mode_sha256"`
	UnboundSHA256 string `json:"unbound_sha256"`
	UnboundFiles  int    `json:"unbound_files"`
	UnboundBytes  int64  `json:"unbound_bytes"`
}

func selected(name string) bool {
	for _, r := range roots {
		if name == r || strings.HasPrefix(name, r+"/") {
			return true
		}
	}
	return false
}
func safeName(name string) error {
	if name == "" || len(name) > 1024 || !utf8.ValidString(name) || path.IsAbs(name) || path.Clean(name) != name || name == "." || strings.Contains(name, "\\") {
		return errors.New("unsafe member name")
	}
	for _, s := range strings.Split(name, "/") {
		if s == ".." {
			return errors.New("traversal")
		}
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return errors.New("control in member name")
		}
	}
	return nil
}
func parents(r *os.Root, name string) error {
	p := path.Dir(name)
	if p == "." {
		return nil
	}
	var current string
	for _, part := range strings.Split(p, "/") {
		if current == "" {
			current = part
		} else {
			current += "/" + part
		}
		st, err := r.Lstat(current)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe target ancestor")
		}
	}
	return nil
}
func checksum(file string) (int64, string, error) {
	st, err := os.Lstat(file)
	if err != nil {
		return 0, "", err
	}
	if !st.Mode().IsRegular() {
		return 0, "", errors.New("not regular")
	}
	f, err := os.Open(file)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 512<<20+1))
	if n > 512<<20 {
		return 0, "", errors.New("asset size bound")
	}
	return n, hex.EncodeToString(h.Sum(nil)), err
}
func verifyAsset(file string, a asset) error {
	n, h, e := checksum(file)
	if e != nil {
		return e
	}
	if n != a.Bytes || h != a.SHA256 {
		return errors.New("asset identity mismatch")
	}
	return nil
}

// The destination must be absent. Partial output stays private for failure diagnosis.
type budgets struct {
	file, selected, expanded int64
	entries                  int
}

func extract(input io.Reader, destination string) error {
	return extractWithin(input, destination, budgets{maxFile, maxSelected, maxExpanded, maxEntries})
}
func extractWithin(input io.Reader, destination string, limit budgets) error {
	if err := os.Mkdir(destination, 0700); err != nil {
		return err
	}
	r, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer r.Close()
	gz, err := gzip.NewReader(input)
	if err != nil {
		return err
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: limit.expanded + 1}
	tr := tar.NewReader(limited)
	seen := map[string]bool{}
	var total int64
	count := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		count++
		if count > limit.entries {
			return errors.New("member bound")
		}
		name := h.Name
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if err := safeName(name); err != nil {
			return err
		}
		if !selected(name) {
			continue
		}
		if seen[name] {
			return errors.New("duplicate selected member")
		}
		seen[name] = true
		if h.Uid != 0 && h.Uid != 123 || h.Gid != 0 || h.Linkname != "" {
			return fmt.Errorf("unreviewed ownership/link/extended metadata: %s uid=%d gid=%d link=%q pax=%v", name, h.Uid, h.Gid, h.Linkname, h.PAXRecords)
		}
		// Release pax timestamp metadata is ignored, never restored. Extended paths,
		// size/ownership overrides and sparse-file metadata are not permitted.
		for key, value := range h.PAXRecords {
			if (key != "atime" && key != "mtime") || len(value) > 64 || !paxTime.MatchString(value) {
				return errors.New("unreviewed pax metadata")
			}
		}
		// Reviewed BSD archive stores POSIX type bits alongside permission bits.
		mode := h.Mode
		perm := os.FileMode(mode & 0777)
		if h.Typeflag == tar.TypeDir {
			if mode != 0755 && mode != 040755 || h.Size != 0 {
				return errors.New("unsafe directory mode/size")
			}
			if err := r.MkdirAll(name, 0755); err != nil {
				return err
			}
			if err := parents(r, name); err != nil {
				return err
			}
			f, err := r.Open(name)
			if err != nil {
				return err
			}
			err = f.Chmod(0755)
			f.Close()
			if err != nil {
				return err
			}
			continue
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return errors.New("special selected member")
		}
		if mode != 0644 && mode != 0755 && mode != 0100644 && mode != 0100755 {
			return errors.New("unsafe file mode")
		}
		if h.Size < 0 || h.Size > limit.file || total+h.Size > limit.selected {
			return errors.New("selected size bound")
		}
		total += h.Size
		if err := r.MkdirAll(path.Dir(name), 0755); err != nil {
			return err
		}
		if err := parents(r, name); err != nil {
			return err
		}
		f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			return err
		}
		n, e := io.CopyN(f, tr, h.Size)
		if e == nil && n == h.Size {
			e = f.Chmod(perm)
		}
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	// Finish the gzip checksum and reject hidden trailing tar data.
	buf := make([]byte, 32768)
	for {
		n, e := limited.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return errors.New("nonzero trailing archive data")
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
	}
	if limited.N <= 0 {
		return errors.New("decompression bound")
	}
	return nil
}

func inventory(directory string) (snapshot, error) {
	var out snapshot
	st, e := os.Lstat(directory)
	if e != nil {
		return out, e
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return out, errors.New("unsafe tree root")
	}
	r, e := os.OpenRoot(directory)
	if e != nil {
		return out, e
	}
	defer r.Close()
	var names []string
	var modeRows []string
	hashes := map[string]string{}
	e = fs.WalkDir(r.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if err := safeName(name); err != nil {
			return err
		}
		st, err := r.Lstat(name)
		if err != nil {
			return err
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Gid != uint32(os.Getegid()) {
			return errors.New("tree ownership drift")
		}
		if st.IsDir() {
			if !selected(name) && name != "usr.sbin" && name != "sbin" && name != "sbin/unwind" {
				return errors.New("unexpected directory")
			}
			if selected(name) {
				if st.Mode().Perm() != 0755 {
					return errors.New("directory mode drift")
				}
				modeRows = append(modeRows, fmt.Sprintf("%s\td\t%04o\n", name, st.Mode().Perm()))
			}
			return nil
		}
		if !selected(name) || !st.Mode().IsRegular() || st.Mode().Perm() != 0644 && st.Mode().Perm() != 0755 || st.Size() > maxFile {
			return errors.New("unexpected tree member/type/mode")
		}
		if err := parents(r, name); err != nil {
			return err
		}
		f, err := r.Open(name)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, maxFile+1))
		f.Close()
		if err != nil {
			return err
		}
		if n != st.Size() || n > maxFile {
			return errors.New("changed file size")
		}
		out.Files++
		out.Bytes += n
		if out.Files > 1500 || out.Bytes > maxSelected {
			return errors.New("tree size bound")
		}
		names = append(names, name)
		hashes[name] = hex.EncodeToString(h.Sum(nil))
		modeRows = append(modeRows, fmt.Sprintf("%s\tf\t%04o\n", name, st.Mode().Perm()))
		if strings.HasPrefix(name, "usr.sbin/unbound/") {
			out.UnboundFiles++
			out.UnboundBytes += n
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	sort.Strings(names)
	sort.Strings(modeRows)
	all, ub := sha256.New(), sha256.New()
	for _, name := range names {
		fmt.Fprintf(all, "%s\t%s\n", name, hashes[name])
		if strings.HasPrefix(name, "usr.sbin/unbound/") {
			fmt.Fprintf(ub, "%s\t%s\n", strings.TrimPrefix(name, "usr.sbin/unbound/"), hashes[name])
		}
	}
	out.SHA256 = hex.EncodeToString(all.Sum(nil))
	out.UnboundSHA256 = hex.EncodeToString(ub.Sum(nil))
	m := sha256.Sum256([]byte(strings.Join(modeRows, "")))
	out.ModeSHA256 = hex.EncodeToString(m[:])
	return out, nil
}

func validatePatch(data []byte, directory string, expected int) error {
	if len(data) > 4<<20 {
		return errors.New("patch size bound")
	}
	r, e := os.OpenRoot(directory)
	if e != nil {
		return e
	}
	defer r.Close()
	scan := bufio.NewScanner(strings.NewReader(string(data)))
	scan.Buffer(make([]byte, 4096), 65536)
	seen := map[string]bool{}
	current := ""
	headers := 0
	for scan.Scan() {
		line := scan.Text()
		if strings.HasPrefix(line, "Index: ") {
			if current != "" && headers != 2 {
				return errors.New("missing patch headers")
			}
			name := strings.TrimPrefix(line, "Index: ")
			if safeName(name) != nil || !selected(name) || seen[name] {
				return errors.New("invalid/duplicate patch target")
			}
			if err := parents(r, name); err != nil {
				return err
			}
			st, err := r.Lstat(name)
			if err != nil || !st.Mode().IsRegular() {
				return errors.New("absent/special patch target")
			}
			seen[name] = true
			current = name
			headers = 0
		} else if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ") {
			want := "--- "
			if headers == 1 {
				want = "+++ "
			}
			fields := strings.SplitN(strings.TrimPrefix(line, want), "\t", 2)
			if headers >= 2 || !strings.HasPrefix(line, want) || current == "" || fields[0] != current {
				return errors.New("mismatched patch header")
			}
			headers++
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if len(seen) != expected || headers != 2 {
		return errors.New("patch target count/headers")
	}
	return nil
}
func checkSnapshot(s snapshot, p pins, stage string) error {
	files, bytes, digest := p.Preparation.ReleaseFiles, p.Preparation.ReleaseBytes, p.Preparation.ReleaseSHA
	if stage == "patched" {
		files, bytes, digest = p.Preparation.PatchedFiles, p.Preparation.PatchedBytes, p.Preparation.PatchedSHA
	} else if stage != "release" {
		return errors.New("unknown tree stage")
	}
	if s.Files != files || s.Bytes != bytes || s.SHA256 != digest || s.ModeSHA256 != p.Preparation.ModeSHA {
		return errors.New("tree identity mismatch")
	}
	if stage == "patched" && (s.UnboundSHA256 != p.PatchedUnbound.SHA || s.UnboundFiles != p.PatchedUnbound.Files || s.UnboundBytes != p.PatchedUnbound.Bytes) {
		return errors.New("Unbound subtree mismatch")
	}
	return nil
}
func readSmallFile(name string, limit int64) ([]byte, error) {
	st, e := os.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("input type/size bound")
	}
	f, e := os.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit || int64(len(b)) != st.Size() {
		return nil, errors.New("input size changed")
	}
	return b, nil
}
func run(args []string) error {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" {
		return errors.New("native OpenBSD amd64 fixture only")
	}
	if len(args) != 4 {
		return errors.New("usage: unbound-source extract|patch-check|verify INPUT_OR_TREE DEST_OR_STAGE PINS")
	}
	raw, e := readSmallFile(args[3], 16384)
	if e != nil {
		return e
	}
	if len(raw) > 16384 {
		return errors.New("pins bound")
	}
	var p pins
	if e = json.Unmarshal(raw, &p); e != nil {
		return e
	}
	switch args[0] {
	case "extract":
		a, ok := p.Assets["src.tar.gz"]
		if !ok {
			return errors.New("missing source pin")
		}
		if e = verifyAsset(args[1], a); e != nil {
			return e
		}
		f, e := os.Open(args[1])
		if e != nil {
			return e
		}
		defer f.Close()
		if e = extract(f, args[2]); e != nil {
			return e
		}
		s, e := inventory(args[2])
		if e != nil {
			return e
		}
		if e = checkSnapshot(s, p, "release"); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(s)
	case "patch-check":
		raw, e := readSmallFile(args[1], 4<<20)
		if e != nil {
			return e
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != p.Preparation.PatchSHA {
			return errors.New("patch body mismatch")
		}
		if e = validatePatch(raw, args[2], p.Preparation.PatchFiles); e != nil {
			return e
		}
		fmt.Println("256 existing patch targets verified")
		return nil
	case "verify":
		s, e := inventory(args[1])
		if e != nil {
			return e
		}
		if e = checkSnapshot(s, p, args[2]); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(s)
	default:
		return errors.New("unknown source command")
	}
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

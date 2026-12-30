// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package filtering

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

// Deliberately project metadata: a successful read may update atime. No atime,
// ABI padding or caller-supplied stat representation supplies file identity.
type offlineFacts struct {
	dev                                  int32
	ino                                  uint64
	uid, gid, mode                       uint32
	links                                uint32
	size, mtime, mtimeNS, ctime, ctimeNS int64
	flags, generation                    uint32
}

func (f offlineFacts) sameNode(g offlineFacts) bool {
	return f.dev == g.dev && f.ino == g.ino && f.uid == g.uid && f.gid == g.gid && f.mode == g.mode && f.links == g.links && f.flags == g.flags && f.generation == g.generation
}

func (f offlineFacts) sameDirectory(g offlineFacts) bool {
	// Creating our output directory may increase its parent's link count.
	f.links, g.links = 0, 0
	return f.sameNode(g)
}

func offlineLstat(path string) (offlineFacts, error) {
	var s syscall.Stat_t
	err := syscall.Lstat(path, &s)
	return offlineStat(&s), err
}

func offlineFstat(fd int) (offlineFacts, error) {
	var s syscall.Stat_t
	err := syscall.Fstat(fd, &s)
	return offlineStat(&s), err
}

func offlineDirectory(f offlineFacts, uid int) bool {
	return (f.uid == 0 || f.uid == uint32(uid)) && f.mode&syscall.S_IFMT == syscall.S_IFDIR && f.mode&0o7022 == 0 && f.links > 0
}

func offlineInput(f offlineFacts, uid int, limit int64) bool {
	return (f.uid == 0 || f.uid == uint32(uid)) && f.mode&syscall.S_IFMT == syscall.S_IFREG && f.mode&0o7022 == 0 && f.links == 1 && f.size >= 0 && f.size <= limit
}

func offlinePaths(input, output string) bool {
	for _, path := range []string{input, output} {
		if len(path) < 2 || len(path) > 4096 || strings.ContainsAny(path, "\x00\r\n") ||
			!filepath.IsAbs(path) || filepath.Clean(path) != path {
			return false
		}
	}
	return input != output && !strings.HasPrefix(input, output+"/") && !strings.HasPrefix(output, input+"/")
}

func offlineAncestors(path string, uid int) error {
	for {
		f, err := offlineLstat(path)
		if err != nil || !offlineDirectory(f, uid) {
			return ErrInput
		}
		if path == "/" {
			return nil
		}
		path = filepath.Dir(path)
	}
}

type offlineFile struct {
	path                                      string
	fd                                        int
	facts                                     offlineFacts
	limit                                     int64
	directory, output, sealed, closeAttempted bool
}
type offlineSeedJob struct {
	uid, gid  int
	files     []*offlineFile
	uncertain bool
}

// Retain the actual one-shot invocation and every close attempt, including on
// failure. This is local data ownership, never a native resolver capability.
type offlineSeedOwner struct {
	job atomic.Pointer[offlineSeedJob]
}

func (j *offlineSeedJob) open(path string, directory, output bool, limit int64) (*offlineFile, error) {
	f := &offlineFile{path: path, fd: -1, directory: directory, output: output, limit: limit}
	j.files = append(j.files, f)
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	var before offlineFacts
	var err error
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	if output {
		flags = syscall.O_RDWR | syscall.O_CREAT | syscall.O_EXCL | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	} else {
		before, err = offlineLstat(path)
		if err != nil ||
			directory && !offlineDirectory(before, j.uid) ||
			!directory && !offlineInput(before, j.uid, limit) {
			return f, ErrInput
		}
	}
	fd, err := syscall.Open(path, flags, 0o600)
	if err != nil {
		return f, ErrInput
	}
	f.fd = fd
	if f.fd < 3 {
		return f, ErrInput
	}
	f.facts, err = offlineFstat(f.fd)
	if err != nil {
		return f, err
	}
	if output {
		if f.facts.uid != uint32(j.uid) || f.facts.mode&0o177777 != syscall.S_IFREG|0o600 || f.facts.links != 1 || f.facts.size != 0 {
			return f, ErrInput
		}
	} else if f.facts != before {
		return f, ErrInput
	}
	if err = j.named(f); err != nil {
		return f, err
	}
	return f, nil
}

func (j *offlineSeedJob) named(f *offlineFile) error {
	if j.uncertain || f == nil || f.fd < 3 || f.closeAttempted {
		return ErrInput
	}
	h, err := offlineFstat(f.fd)
	n, ne := offlineLstat(f.path)
	if err != nil || ne != nil || h != n {
		return ErrInput
	}
	if f.directory {
		if !offlineDirectory(h, j.uid) || !h.sameDirectory(f.facts) {
			return ErrInput
		}
	} else if !h.sameNode(f.facts) {
		return ErrInput
	}
	if !f.directory && (!f.output || f.sealed) && h != f.facts {
		return ErrInput
	}
	return nil
}

func (j *offlineSeedJob) guard() error {
	if j.uncertain || syscall.Getuid() != j.uid || syscall.Geteuid() != j.uid || syscall.Getgid() != j.gid || syscall.Getegid() != j.gid {
		return ErrInput
	}
	for _, f := range j.files {
		if f.directory && offlineAncestors(f.path, j.uid) != nil {
			return ErrInput
		}
		if j.named(f) != nil {
			return ErrInput
		}
	}
	return nil
}

func (j *offlineSeedJob) close() error {
	for _, f := range j.files {
		if f.fd < 0 || f.closeAttempted {
			continue
		}
		f.closeAttempted = true
		if syscall.Close(f.fd) != nil {
			j.uncertain = true
		}
	}
	if j.uncertain {
		return ErrInput
	}
	return nil
}

type offlineReader struct{ file *offlineFile }

func (r offlineReader) ReadAt(b []byte, offset int64) (int, error) {
	if r.file == nil || r.file.fd < 3 || r.file.closeAttempted || offset < 0 {
		return 0, ErrInput
	}
	n, err := syscall.Pread(r.file.fd, b, offset)
	if n < 0 || n > len(b) {
		return 0, ErrInput
	}
	if err == nil && n < len(b) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func offlineRead(f *offlineFile) io.Reader {
	return io.NewSectionReader(offlineReader{f}, 0, f.facts.size)
}

type offlineWriter struct {
	job    *offlineSeedJob
	file   *offlineFile
	offset int64
}

func (w *offlineWriter) Write(b []byte) (int, error) {
	if w.job.uncertain || !w.file.output || w.file.fd < 3 || w.file.closeAttempted || w.file.sealed || w.offset+int64(len(b)) > w.file.limit {
		return 0, ErrLimit
	}
	n, err := syscall.Pwrite(w.file.fd, b, w.offset)
	if n < 0 {
		n = 0
	}
	if err != nil || n != len(b) {
		w.job.uncertain = true
		if err == nil {
			err = io.ErrShortWrite
		}
		return n, err
	}
	w.offset += int64(n)
	return n, nil
}

func (j *offlineSeedJob) seal(f *offlineFile, want Artifact) error {
	if j.named(f) != nil || !f.output || f.sealed || want.Bytes < 0 || want.Bytes > f.limit {
		return ErrInput
	}
	h, err := offlineFstat(f.fd)
	if err != nil || h.size != want.Bytes {
		return ErrInput
	}
	f.facts = h
	if syscall.Fsync(f.fd) != nil {
		j.uncertain = true
		return ErrInput
	}
	got, err := offlineDigest(offlineRead(f))
	if err != nil || got != want {
		j.uncertain = true
		return ErrInput
	}
	f.sealed = true
	return j.named(f)
}

func (j *offlineSeedJob) syncDirectories(dirs ...*offlineFile) error {
	for _, f := range dirs {
		if j.named(f) != nil || !f.directory || syscall.Fsync(f.fd) != nil {
			j.uncertain = true
			return ErrInput
		}
	}
	return j.guard()
}

// RunOfflineSeed is reachable only by explicit direct nonroot local-data mode.
// No native qualification, installed worker or current authority is created. All
// paths below are data paths; the actual root placer remains a separate owner.
func (owner *offlineSeedOwner) run(inputDirectory, outputDirectory string) (result error) {
	uid, gid := syscall.Getuid(), syscall.Getgid()
	if uid <= 0 || gid <= 0 || uid != syscall.Geteuid() || gid != syscall.Getegid() || !offlinePaths(inputDirectory, outputDirectory) {
		return ErrInput
	}
	j := &offlineSeedJob{uid: uid, gid: gid}
	if !owner.job.CompareAndSwap(nil, j) {
		return ErrInput
	}
	defer func() {
		if j.close() != nil {
			result = ErrInput
		}
	}()
	parent := filepath.Dir(outputDirectory)
	if offlineAncestors(inputDirectory, uid) != nil || offlineAncestors(parent, uid) != nil {
		return ErrInput
	}
	if _, err := j.open(inputDirectory, true, false, 0); err != nil {
		return err
	}
	outputParent, err := j.open(parent, true, false, 0)
	if err != nil {
		return err
	}
	planFile, err := j.open(filepath.Join(inputDirectory, "seed.plan"), false, false, workerFrameLimit)
	if err != nil || planFile.facts.size < 1 {
		return ErrInput
	}
	raw, err := io.ReadAll(offlineRead(planFile))
	if err != nil || int64(len(raw)) != planFile.facts.size {
		return ErrInput
	}
	p, err := parseOfflineSeedPlan(raw)
	if err != nil {
		return err
	}
	manual, err := j.open(filepath.Join(inputDirectory, "manual"), false, false, MaxArtifactBytes)
	if err != nil {
		return err
	}
	inputs := make([]Input, len(p.Compiler.Sources))
	sourceFiles := make([]*offlineFile, len(inputs))
	var total int64
	for i, source := range p.Compiler.Sources {
		f, err := j.open(filepath.Join(inputDirectory, "source-"+strconv.Itoa(i)), false, false, MaxSourceBytes)
		if err != nil || f.facts.size < 1 {
			return ErrInput
		}
		total += f.facts.size
		if total > MaxInputBytes {
			return ErrLimit
		}
		inputs[i] = Input{source, offlineRead(f)}
		sourceFiles[i] = f
	}
	if j.guard() != nil || syscall.Mkdir(outputDirectory, 0o700) != nil {
		return ErrInput
	}
	outputDir, err := j.open(outputDirectory, true, false, 0)
	if err != nil || outputDir.facts.uid != uint32(uid) || outputDir.facts.mode&0o7777 != 0o700 {
		return ErrInput
	}
	var runFiles [MaxSources]*offlineFile
	var endpoints [MaxSources]io.Writer
	for i := range runFiles {
		runFiles[i], err = j.open(filepath.Join(outputDirectory, "run-"+strconv.Itoa(i)), false, true, MaxRunBytes)
		if err != nil {
			return err
		}
		endpoints[i] = &offlineWriter{job: j, file: runFiles[i]}
	}
	m, err := Prepare(inputs, endpoints)
	if err != nil || j.guard() != nil {
		return ErrInput
	}
	for i, f := range sourceFiles {
		if m.Sources[i].Bytes != f.facts.size {
			return ErrInput
		}
	}
	runs := make([]io.Reader, len(m.Runs))
	for i, f := range runFiles {
		want := Artifact{0, hex.EncodeToString(sha256.New().Sum(nil))}
		if i < len(m.Runs) {
			want = Artifact{m.Runs[i].Bytes, m.Runs[i].SHA256}
		}
		if j.seal(f, want) != nil {
			return ErrInput
		}
		if i < len(runs) {
			runs[i] = offlineRead(f)
		}
	}
	catalog, err := j.open(filepath.Join(outputDirectory, "seed.catalog"), false, true, MaxArtifactBytes)
	if err != nil {
		return err
	}
	manualOutput, err := j.open(filepath.Join(outputDirectory, "seed.manual"), false, true, MaxArtifactBytes)
	if err != nil {
		return err
	}
	manualHash := sha256.New()
	manualWriter := &offlineWriter{job: j, file: manualOutput}
	manualReader := io.TeeReader(offlineRead(manual), io.MultiWriter(manualWriter, manualHash))
	c, err := compileSeed(p, m, runs, manualReader, &offlineWriter{job: j, file: catalog}, io.Discard)
	if err != nil || j.guard() != nil {
		return ErrInput
	}
	manualArtifact := Artifact{manualWriter.offset, hex.EncodeToString(manualHash.Sum(nil))}
	if manualArtifact.Bytes != manual.facts.size || j.seal(catalog, c.Catalog) != nil ||
		j.seal(manualOutput, manualArtifact) != nil || j.syncDirectories(outputDir, outputParent) != nil {
		return ErrInput
	}
	declaration, err := offlineDeclaration(p, m, c, manualArtifact)
	if err != nil {
		return err
	}
	last, err := j.open(filepath.Join(outputDirectory, "filter.seed"), false, true, workerFrameLimit)
	if err != nil {
		return err
	}
	if j.guard() != nil {
		return ErrInput
	}
	if _, err = (&offlineWriter{job: j, file: last}).Write(declaration); err != nil {
		return err
	}
	want, err := offlineDigest(bytes.NewReader(declaration))
	if err != nil || j.seal(last, want) != nil || j.syncDirectories(outputDir, outputParent) != nil {
		return ErrInput
	}
	return nil
}

// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

// This deliberately tiny ISO-9660/Rock Ridge writer emits one fixed flat tree.
// It parses no supplied filesystem, extracts no archive and grants no execution.
import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const sector = 2048

// InstallerResponse is public fixed configuration, never a command/credential API.
// The disabled password, absent keys, absent NIC and disabled sshd are deliberate.
const InstallerResponse = `System hostname = nomvium-input
Password for root account = *************
Public ssh key for root account = none
Start sshd(8) by default = no
Do you expect to run the X Window System = no
Change the default console to com0 = yes
Which speed should com0 use = 115200
Setup a user = no
Allow root ssh login = no
What timezone are you in = UTC
Which disk is the root disk = sd0
Encrypt the root disk = no
Use (W)hole disk MBR, whole disk (G)PT = whole
Use (A)uto layout, (E)dit auto layout, or create (C)ustom layout = auto
Which disk do you wish to initialize = done
Location of sets = cd0
Pathname to the sets = /
Set name(s) = done
Location of sets = done
`

type mediaFile struct {
	name  string
	input io.ReaderAt
	size  int64
	hash  [32]byte
}
type mediaLayout struct {
	prefix []byte
	files  []mediaFile
	starts []int64
	size   int64
}

func both16(b []byte, n uint16) {
	binary.LittleEndian.PutUint16(b, n)
	binary.BigEndian.PutUint16(b[2:], n)
}
func both32(b []byte, n uint32) {
	binary.LittleEndian.PutUint32(b, n)
	binary.BigEndian.PutUint32(b[4:], n)
}
func blocks(n int64) int64 { return (n + sector - 1) / sector }
func record(name []byte, start, size uint32, directory bool, extra []byte) []byte {
	n := 33 + len(name)
	if n%2 != 0 {
		n++
	}
	total := n + len(extra)
	if total%2 != 0 {
		total++
	}
	b := make([]byte, total)
	b[0] = byte(len(b))
	both32(b[2:], start)
	both32(b[10:], size)
	copy(b[18:25], []byte{126, 1, 1, 0, 0, 0, 0})
	if directory {
		b[25] = 2
	}
	both16(b[28:], 1)
	b[32] = byte(len(name))
	copy(b[33:], name)
	copy(b[n:], extra)
	return b
}
func posix(directory bool) []byte {
	b := make([]byte, 44)
	copy(b, []byte{'P', 'X', 44, 1})
	mode, links := uint32(0100444), uint32(1)
	if directory {
		mode, links = 0040555, 2
	}
	both32(b[4:], mode)
	both32(b[12:], links)
	return b
}
func newMediaLayout(files []mediaFile) (mediaLayout, error) {
	return namedMediaLayout(files, []string{"base79.tgz", "bsd", "bsd.mp", "comp79.tgz", "INSTALL.amd64", "install.conf", "SHA256.sig"})
}
func packedRecord(root, entry []byte) []byte {
	if tail := len(root) % sector; tail != 0 && tail+len(entry) > sector {
		root = append(root, make([]byte, sector-tail)...)
	}
	return append(root, entry...)
}
func rootRecords(files []mediaFile, starts []int64, size uint32) []byte {
	susp := append([]byte{'S', 'P', 7, 1, 0xbe, 0xef, 0}, []byte{'E', 'R', 18, 1, 10, 0, 0, 1}...)
	susp = append(susp, []byte("RRIP_1991A")...)
	root := packedRecord(nil, record([]byte{0}, 20, size, true, append(susp, posix(true)...)))
	root = packedRecord(root, record([]byte{1}, 20, size, true, posix(true)))
	for i, f := range files {
		nm := append([]byte{'N', 'M', byte(5 + len(f.name)), 1, 0}, []byte(f.name)...)
		root = packedRecord(root, record([]byte(strings.ToUpper(f.name)+";1"), uint32(starts[i]/sector), uint32(f.size), false, append(posix(false), nm...)))
	}
	return root
}

// All callers supply closed, code-owned name lists; no filesystem names/offsets
// from supplied media determine the layout. Directory records never cross sectors.
func namedMediaLayout(files []mediaFile, names []string) (mediaLayout, error) {
	var l mediaLayout
	if len(files) != len(names) || len(files) < 1 || len(files) > 96 {
		return l, errors.New("fixed media inventory")
	}
	seen := map[string]bool{}
	for _, name := range names {
		if len(name) < 1 || len(name) > 64 || name == "." || name == ".." || seen[name] {
			return l, errors.New("media name bound/duplicate")
		}
		for _, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
				return l, errors.New("media name character")
			}
		}
		seen[name] = true
	}
	for i, f := range files {
		if f.name != names[i] || f.size < 1 || f.size > 512<<20 || f.input == nil {
			return l, errors.New("media source bound")
		}
	}
	rootSize := blocks(int64(len(rootRecords(files, make([]int64, len(files)), 0)))) * sector
	if rootSize > 16*sector {
		return l, errors.New("media directory bound")
	}
	l.files = files
	l.prefix = make([]byte, 20*sector+rootSize)
	l.size = int64(len(l.prefix))
	for i, f := range files {
		if f.name != names[i] || f.size < 1 || f.size > 512<<20 || f.input == nil {
			return mediaLayout{}, errors.New("installer media name/size")
		}
		l.starts = append(l.starts, l.size)
		l.size += blocks(f.size) * sector
		if l.size > 2<<30 {
			return mediaLayout{}, errors.New("media total byte bound")
		}
	}
	p := l.prefix[16*sector : 17*sector]
	p[0] = 1
	copy(p[1:], "CD001")
	p[6] = 1
	for _, span := range [][2]int{{8, 40}, {40, 72}, {190, 813}} {
		for i := span[0]; i < span[1]; i++ {
			p[i] = ' '
		}
	}
	copy(p[8:], "NOMVIUM")
	copy(p[40:], "NOMVIUM_INPUTS")
	both32(p[80:], uint32(l.size/sector))
	both16(p[120:], 1)
	both16(p[124:], 1)
	both16(p[128:], sector)
	both32(p[132:], 10)
	binary.LittleEndian.PutUint32(p[140:], 18)
	binary.BigEndian.PutUint32(p[148:], 19)
	copy(p[156:], record([]byte{0}, 20, uint32(rootSize), true, nil))
	p[881] = 1
	for _, off := range []int{813, 830, 847, 864} {
		copy(p[off:], "2026010100000000")
		p[off+16] = 0
	}
	term := l.prefix[17*sector : 18*sector]
	term[0] = 255
	copy(term[1:], "CD001")
	term[6] = 1
	for i, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		path := l.prefix[(18+i)*sector:]
		path[0] = 1
		order.PutUint32(path[2:], 20)
		order.PutUint16(path[6:], 1)
	}
	root := rootRecords(files, l.starts, uint32(rootSize))
	copy(l.prefix[20*sector:], root)
	return l, nil
}

func checkedCopy(dst io.Writer, src io.Reader, n int64, check func() error) error {
	if dst == nil || src == nil || check == nil || n < 0 || n > 2<<30 {
		return errors.New("invalid media copy bound/guard")
	}
	buf := make([]byte, min(n, 128<<10))
	for n > 0 {
		if e := check(); e != nil {
			return e
		}
		take := min(int64(len(buf)), n)
		count, e := readAndCheck(src, buf[:take], check)
		if e == io.EOF && int64(count) < n {
			return io.ErrUnexpectedEOF
		}
		if e != nil && e != io.EOF {
			return e
		}
		written, writeErr := dst.Write(buf[:count])
		var shapeErr error
		if written != count {
			shapeErr = io.ErrShortWrite
		}
		if e := errors.Join(writeErr, shapeErr, check()); e != nil {
			return e
		}
		n -= int64(count)
	}
	return check()
}
func (l mediaLayout) write(w io.Writer, check func() error) error {
	if e := checkedCopy(w, bytes.NewReader(l.prefix), int64(len(l.prefix)), check); e != nil {
		return e
	}
	for _, f := range l.files {
		h := sha256.New()
		if e := checkedCopy(io.MultiWriter(w, h), io.NewSectionReader(f.input, 0, f.size), f.size, check); e != nil {
			return e
		}
		if !bytes.Equal(h.Sum(nil), f.hash[:]) {
			return errors.New("held media source content drift")
		}
		pad := make([]byte, blocks(f.size)*sector-f.size)
		if e := checkedCopy(w, bytes.NewReader(pad), int64(len(pad)), check); e != nil {
			return e
		}
	}
	return check()
}

// compare validates every emitted byte, including metadata, offsets and padding;
// it does not parse untrusted offsets or allocate from supplied media metadata.
func (l mediaLayout) compare(r io.ReaderAt, size int64, check func() error) error {
	if size != l.size {
		return errors.New("installer media length")
	}
	want := sha256.New()
	if e := l.write(want, check); e != nil {
		return e
	}
	got := sha256.New()
	if e := checkedCopy(got, io.NewSectionReader(r, 0, size), size, check); e != nil {
		return e
	}
	if !bytes.Equal(want.Sum(nil), got.Sum(nil)) {
		return errors.New("installer media readback mismatch")
	}
	return nil
}

// WriteInstallerMedia creates a private exclusive image after complete signed
// bundle authentication. Its fixed contents are public release bytes + the fixed
// response. It owns and closes its output; errors never yield a sealed receipt.
func (b *Bundle) WriteInstallerMedia(output string, check func() error) (digest string, err error) {
	if e := b.CheckRoutes(check); e != nil {
		return "", e
	}
	files := make([]mediaFile, 0, 7)
	for _, name := range []string{"base79.tgz", "bsd", "bsd.mp", "comp79.tgz", "INSTALL.amd64", "install.conf", "SHA256.sig"} {
		if name == "install.conf" {
			data := []byte(InstallerResponse)
			files = append(files, mediaFile{name, bytes.NewReader(data), int64(len(data)), sha256.Sum256(data)})
			continue
		}
		source := name
		if name == "SHA256.sig" {
			source = "release-manifest.sig"
		}
		a, ok := b.assets[source]
		if !ok {
			return "", errors.New("missing signed installer input")
		}
		files = append(files, mediaFile{name, a.file, a.pin.Bytes, a.digest})
	}
	return b.writeMedia(output, files, false, check)
}
func (b *Bundle) writeMedia(output string, files []mediaFile, patch bool, check func() error) (digest string, err error) {
	var layout mediaLayout
	var e error
	if patch {
		names := patchMediaNames()
		layout, e = namedMediaLayout(files, names)
	} else {
		layout, e = newMediaLayout(files)
	}
	if e != nil {
		return "", e
	}
	return b.writeMediaLayout(output, layout, check)
}
func (b *Bundle) writeMediaLayout(output string, layout mediaLayout, check func() error) (digest string, err error) {
	if check == nil {
		return "", errors.New("missing media deadline guard")
	}
	if e := check(); e != nil {
		return "", e
	}
	f, e := os.OpenFile(output, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return "", e
	}
	defer func() {
		err = errors.Join(err, f.Close(), check())
		if err != nil {
			digest = ""
		}
	}()
	initial, e := f.Stat()
	if e != nil || !privateFile(initial, b.uid) {
		return "", errors.Join(errors.New("installer output profile"), e)
	}
	if e = layout.write(f, check); e != nil {
		return "", e
	}
	if e = f.Sync(); e != nil {
		return "", e
	}
	held, e := f.Stat()
	if e != nil {
		return "", e
	}
	route, e := os.Lstat(output)
	if e != nil || !sameMetadata(held, route) || !os.SameFile(initial, held) || !privateFile(held, b.uid) {
		return "", errors.Join(errors.New("installer output route/profile"), e)
	}
	if e = layout.compare(f, held.Size(), check); e != nil {
		return "", e
	}
	if e = b.CheckRoutes(check); e != nil {
		return "", e
	}
	h := sha256.New()
	if e = checkedCopy(h, io.NewSectionReader(f, 0, held.Size()), held.Size(), check); e != nil {
		return "", e
	}
	if e := b.checkMediaOutput(f, held, output, check); e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// WriteInstallerBoot copies only the fixed authenticated raw installer, never a
// caller-selected guest image. The private output remains data, not admission.
func (b *Bundle) WriteInstallerBoot(output string, check func() error) (digest string, err error) {
	if e := b.CheckRoutes(check); e != nil {
		return "", e
	}
	a, ok := b.assets["miniroot79.img"]
	if !ok {
		return "", errors.New("missing installer boot input")
	}
	f, e := os.OpenFile(output, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return "", e
	}
	defer func() {
		err = errors.Join(err, f.Close(), check())
		if err != nil {
			digest = ""
		}
	}()
	initial, e := f.Stat()
	if e != nil || !privateFile(initial, b.uid) {
		return "", errors.Join(errors.New("boot output profile"), e)
	}
	h := sha256.New()
	if e = checkedCopy(io.MultiWriter(f, h), io.NewSectionReader(a.file, 0, a.pin.Bytes), a.pin.Bytes, check); e != nil {
		return "", e
	}
	if !bytes.Equal(h.Sum(nil), a.digest[:]) {
		return "", errors.New("installer boot source drift")
	}
	if e = f.Sync(); e != nil {
		return "", e
	}
	held, e := f.Stat()
	if e != nil {
		return "", e
	}
	route, e := os.Lstat(output)
	if e != nil || !sameMetadata(held, route) || !os.SameFile(initial, held) || !privateFile(held, b.uid) || held.Size() != a.pin.Bytes {
		return "", errors.Join(errors.New("boot output route/profile"), e)
	}
	observed, n, e := digestWithCheck(io.NewSectionReader(f, 0, a.pin.Bytes+1), a.pin.Bytes, check)
	if e != nil || observed != a.digest || n != a.pin.Bytes {
		return "", errors.Join(errors.New("installer boot readback"), e)
	}
	if e := b.checkMediaOutput(f, held, output, check); e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", observed), nil
}

// Close media readback against its original held output and the authenticated
// sources. This runs after the last content read; it never learns new source or
// output expectations. The owner still closes the descriptor and clears a digest
// if close fails. It supplies no atomic filesystem or native launch authority.
func (b *Bundle) checkMediaOutput(f *os.File, expected os.FileInfo, output string, check func() error) error {
	if b == nil || f == nil || expected == nil || check == nil {
		return errors.New("missing media completion observation/guard")
	}
	if e := check(); e != nil {
		return e
	}
	held, heldErr := f.Stat()
	route, routeErr := os.Lstat(output)
	var drift error
	if heldErr != nil || routeErr != nil || !sameMetadata(expected, held) || !sameMetadata(expected, route) || !privateFile(held, b.uid) {
		drift = errors.New("media final output drift")
	}
	if e := errors.Join(drift, heldErr, routeErr, check()); e != nil {
		return e
	}
	return b.CheckRoutes(check)
}

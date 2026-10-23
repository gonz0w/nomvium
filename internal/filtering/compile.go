// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"strings"
)

// Policy is supplied by the trusted P enrollment/current-owner path. A parsed
// Policy or source Manifest does not establish that authority or any lifetime.
type Policy struct {
	Sources                           []Source
	ProtectedSuffixes, ProtectedNames []string
}
type Artifact struct {
	Bytes  int64
	SHA256 string
}
type Candidate struct {
	Generation   uint32
	Records      uint64
	Catalog, RPZ Artifact
}

func (p Policy) valid() bool {
	if len(p.Sources) < 1 || len(p.Sources) > MaxSources || len(p.ProtectedSuffixes) > 256 || len(p.ProtectedNames) > 256 {
		return false
	}
	for i, s := range p.Sources {
		if !validSource(s) {
			return false
		}
		for _, t := range p.Sources[:i] {
			if s.ID == t.ID {
				return false
			}
		}
	}
	for _, list := range [][]string{p.ProtectedSuffixes, p.ProtectedNames} {
		for _, s := range list {
			if n, e := dnsName(s, 1); e != nil || s != n {
				return false
			}
		}
	}
	return true
}
func (p Policy) protected(n string) bool {
	for _, s := range []string{"localhost.", "local.", "arpa."} {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	for _, s := range p.ProtectedSuffixes {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	for _, s := range p.ProtectedNames {
		if n == s {
			return true
		}
	}
	return false
}

type runReader struct {
	lines            *lines
	receipt          RunReceipt
	prior, row, name string
	source           uint8
	rows             uint64
	sources          int
}

func (r *runReader) next() (bool, error) {
	line, ok, err := r.lines.next()
	if err != nil {
		return false, err
	}
	if !ok {
		if r.rows != r.receipt.Rows || r.lines.bytes != r.receipt.Bytes || r.lines.digest() != r.receipt.SHA256 {
			return false, ErrInput
		}
		return false, nil
	}
	name, index, found := strings.Cut(line, "\t")
	n, e := Name(name)
	if !r.lines.canonicalLine || !found || e != nil || n != name || len(index) != 1 || index[0] < '0' || int(index[0]-'0') >= r.sources || r.prior != "" && line <= r.prior {
		return false, ErrInput
	}
	r.prior = line
	r.row = line
	r.name = name
	r.source = 1 << uint(index[0]-'0')
	r.rows++
	if r.rows > MaxInputBytes {
		return false, ErrLimit
	}
	return true, nil
}

type runHeap []*runReader

func (h runHeap) Len() int           { return len(h) }
func (h runHeap) Less(i, j int) bool { return h[i].row < h[j].row }
func (h runHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *runHeap) Push(v any)        { *h = append(*h, v.(*runReader)) }
func (h *runHeap) Pop() any          { old := *h; v := old[len(old)-1]; *h = old[:len(old)-1]; return v }

type manualReader struct {
	lines               *lines
	prior, name, action string
	count               uint64
}

func (m *manualReader) next() (bool, error) {
	line, ok, err := m.lines.next()
	if err != nil || !ok {
		m.name = ""
		return ok, err
	}
	name, action, found := strings.Cut(line, "\t")
	n, e := Name(name)
	if !m.lines.canonicalLine || !found || e != nil || n != name || action != "block" && action != "except" || m.prior != "" && name <= m.prior {
		return false, ErrInput
	}
	m.name = name
	m.action = action
	m.prior = name
	m.count++
	if m.count > MaxRecords {
		return false, ErrLimit
	}
	return true, nil
}

type artifactWriter struct {
	writer io.Writer
	sum    hash.Hash
	size   int64
}

func newArtifact(w io.Writer) *artifactWriter { return &artifactWriter{writer: w, sum: sha256.New()} }
func (w *artifactWriter) put(s string) error {
	if w.size+int64(len(s)) > MaxArtifactBytes {
		return ErrLimit
	}
	n, err := io.WriteString(w.writer, s)
	if err != nil {
		return err
	}
	if n != len(s) {
		return io.ErrShortWrite
	}
	w.size += int64(n)
	_, _ = io.WriteString(w.sum, s)
	return nil
}
func (w *artifactWriter) artifact() Artifact {
	return Artifact{w.size, hex.EncodeToString(w.sum.Sum(nil))}
}

// Compile runs in P after actual F retirement. It validates every supplied run
// and independently merges the ACTUAL trusted manual stream, not an F-claimed
// override revision. Outputs are unpublished staging on failure. No native call,
// process admission, freshness/HTTPS or durable publication is implied.
func Compile(p Policy, m Manifest, runs []io.Reader, manual io.Reader, catalog, rpz io.Writer, generation uint32) (Candidate, error) {
	var empty Candidate
	if !p.valid() || generation == 0 || manual == nil || catalog == nil || rpz == nil || len(m.Sources) != len(p.Sources) || len(runs) < 1 || len(runs) > MaxSources || len(m.Runs) != len(runs) {
		return empty, ErrInput
	}
	var raw int64
	var names uint64
	for i, s := range m.Sources {
		b, e := hex.DecodeString(s.SHA256)
		if s.Source != p.Sources[i] || s.Bytes < 1 || s.Bytes > MaxSourceBytes || e != nil || len(b) != 32 || hex.EncodeToString(b) != s.SHA256 || s.Names < 1 || s.Names > MaxInputBytes {
			return empty, ErrInput
		}
		raw += s.Bytes
		names += s.Names
	}
	if raw > MaxInputBytes || names > MaxInputBytes {
		return empty, ErrLimit
	}
	var h runHeap
	var runBytes int64
	var runRows uint64
	for i, input := range runs {
		r := m.Runs[i]
		if input == nil || r.Bytes < 1 || r.Bytes > MaxRunBytes || r.Rows < 1 || r.Rows > MaxInputBytes {
			return empty, ErrInput
		}
		runBytes += r.Bytes
		runRows += r.Rows
		rr := &runReader{lines: newLines(input, MaxRunBytes), receipt: r, sources: len(p.Sources)}
		ok, err := rr.next()
		if err != nil {
			return empty, err
		}
		if !ok {
			return empty, ErrInput
		}
		heap.Push(&h, rr)
	}
	if runBytes > MaxInputBytes || runRows > names {
		return empty, ErrLimit
	}
	mr := &manualReader{lines: newLines(manual, MaxArtifactBytes)}
	if _, err := mr.next(); err != nil {
		return empty, err
	}
	cw, rw := newArtifact(catalog), newArtifact(rpz)
	if err := rw.put(fmt.Sprintf("$ORIGIN nomvium-rpz.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( %d 60 60 86400 60 )\n@ IN NS localhost.\n", generation)); err != nil {
		return empty, err
	}
	count := uint64(0)
	for h.Len() > 0 || mr.name != "" {
		name := mr.name
		if h.Len() > 0 && (name == "" || h[0].name < name) {
			name = h[0].name
		}
		mask := uint8(0)
		for h.Len() > 0 && h[0].name == name {
			r := heap.Pop(&h).(*runReader)
			mask |= r.source
			ok, err := r.next()
			if err != nil {
				return empty, err
			}
			if ok {
				heap.Push(&h, r)
			}
		}
		manualBlock, except := false, false
		if mr.name == name {
			manualBlock = mr.action == "block"
			except = mr.action == "except"
			if _, err := mr.next(); err != nil {
				return empty, err
			}
		}
		if except || p.protected(name) || mask == 0 && !manualBlock {
			continue
		}
		// A relative QNAME trigger is suffixed by the RPZ zone. Reject a
		// domain that cannot fit DNS's owner limit; never emit an invalid zone
		// or silently drop an otherwise accepted block.
		if len(name)+len("nomvium-rpz.") > 254 {
			return empty, ErrInput
		}
		count++
		if count > MaxRecords {
			return empty, ErrLimit
		}
		flag := "feed"
		if manualBlock {
			flag = "manual"
		}
		if err := cw.put(fmt.Sprintf("%s\t%02x\t%s\n", name, mask, flag)); err != nil {
			return empty, err
		}
		// No final dot on a relative RPZ QNAME owner; CNAME root is local NXDOMAIN.
		if err := rw.put(strings.TrimSuffix(name, ".") + " CNAME .\n"); err != nil {
			return empty, err
		}
	}
	return Candidate{generation, count, cw.artifact(), rw.artifact()}, nil
}

// ResolverFragment is fixed policy source, not an installed configuration or
// proof that auth_zone_reload/flush_zone settle existing worker/cache state.
const ResolverFragment = "server:\n    module-config: \"respip validator iterator\"\n    serve-expired: no\nrpz:\n    name: \"nomvium-rpz.\"\n    zonefile: \"/var/unbound/nomvium/filter.rpz\"\n    rpz-log: no\n"

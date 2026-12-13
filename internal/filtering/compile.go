// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"strconv"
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

// CatalogHeader distinguishes complete retained feed state from the old
// effective-only catalog. The latter cannot safely undo a manual exception.
const CatalogHeader = "NVFILTER2\n"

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
	source           int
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
	r.source = int(index[0] - '0')
	r.rows++
	if r.rows > r.receipt.Rows {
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

// ValidateReceipts checks the ordered declarations shared by the compiler
// and durable state. It cannot attest the original HTTPS response.
func (p Policy) ValidateReceipts(receipts []Receipt) error {
	if !p.valid() || len(receipts) != len(p.Sources) {
		return ErrInput
	}
	var raw int64
	for i, s := range receipts {
		if s.Source != p.Sources[i] || s.Bytes < 1 || s.Bytes > MaxSourceBytes || !receiptDigest(s.SHA256) || s.Names < 1 {
			return ErrInput
		}
		nameBytes := feedNameBudget(s.Source.Format, s.Bytes)
		if nameBytes < 0 || s.Names > uint64(nameBytes/minFeedNameBytes) {
			return ErrInput
		}
		raw += s.Bytes
	}
	if raw > MaxInputBytes {
		return ErrLimit
	}
	return nil
}

func receiptDigest(s string) bool {
	// Durable publication reserves all-zero digests for missing evidence.
	return canonicalDigest(s) && s != strings.Repeat("0", sha256.Size*2)
}

// ValidateManifest checks feed declarations only. The original run files
// still require independent length, content, ordering and digest checks.
func (p Policy) ValidateManifest(m Manifest) error {
	if err := p.ValidateReceipts(m.Sources); err != nil {
		return err
	}
	if len(m.Runs) < 1 || len(m.Runs) > MaxSources {
		return ErrInput
	}
	var names uint64
	for _, s := range m.Sources {
		names += s.Names
	}
	// Validate the entire declaration before opening the streams. A run is
	// a de-duplicated sort chunk and cannot exceed the producer's chunk bound.
	var runBytes int64
	var runRows uint64
	for _, r := range m.Runs {
		if r.Bytes < 1 || r.Bytes > MaxRunBytes || r.Rows < 1 || !receiptDigest(r.SHA256) {
			return ErrInput
		}
		if r.Rows > chunkRecords {
			return ErrLimit
		}
		// Each row is an absolute name, tab, one source digit and LF.
		const minRowBytes = int64(len("a.b.\t0\n"))
		const maxRowBytes = int64(254 + len("\t0\n"))
		if r.Bytes < int64(r.Rows)*minRowBytes || r.Bytes > int64(r.Rows)*maxRowBytes {
			return ErrInput
		}
		runBytes += r.Bytes
		runRows += r.Rows
	}
	if runBytes > MaxInputBytes || runRows > names {
		return ErrLimit
	}
	if runRows < uint64(len(p.Sources)) {
		return ErrInput
	}
	return nil
}

// Compile runs in P after actual F retirement. It validates every supplied run
// and independently merges the ACTUAL trusted manual stream, not an F-claimed
// override revision. Outputs are unpublished staging on failure. No native call,
// process admission, freshness/HTTPS or durable publication is implied.
func Compile(p Policy, m Manifest, runs []io.Reader, manual io.Reader, catalog, rpz io.Writer, generation uint32) (Candidate, error) {
	var empty Candidate
	if generation == 0 || manual == nil || catalog == nil || rpz == nil || len(m.Runs) != len(runs) {
		return empty, ErrInput
	}
	if err := p.ValidateManifest(m); err != nil {
		return empty, err
	}
	for _, input := range runs {
		if input == nil {
			return empty, ErrInput
		}
	}
	feeds := runFeeds{sourceCount: len(p.Sources)}
	for i, s := range m.Sources {
		feeds.budgets[i] = sourceRunBudget{
			names:      s.Names,
			extraBytes: feedNameBudget(s.Source.Format, s.Bytes) - int64(s.Names)*minFeedNameBytes,
		}
	}

	for i, input := range runs {
		r := m.Runs[i]
		rr := &runReader{lines: newLines(input, r.Bytes), receipt: r, sources: len(p.Sources)}
		ok, err := rr.next()
		if err != nil {
			return empty, err
		}
		if !ok {
			return empty, ErrInput
		}
		heap.Push(&feeds.heap, rr)
	}
	return compile(p, &feeds, manual, catalog, rpz, generation)
}

type feedStream interface{ next() (string, uint8, error) }

type sourceRunBudget struct {
	names      uint64
	extraBytes int64
}

type runFeeds struct {
	heap        runHeap
	budgets     [MaxSources]sourceRunBudget
	sourceCount int
	seen        uint8
}

func (f *runFeeds) next() (string, uint8, error) {
	if f.heap.Len() == 0 {
		if f.seen != uint8((1<<f.sourceCount)-1) {
			return "", 0, ErrInput
		}
		return "", 0, nil
	}
	name, mask := f.heap[0].name, uint8(0)
	for f.heap.Len() > 0 && f.heap[0].name == name {
		r := heap.Pop(&f.heap).(*runReader)
		// Charge each run row to its source before merging provenance.
		// The canonical final dot stands in for the raw field separator.
		// Unobserved names removed by deduplication retain the base charge.
		budget := &f.budgets[r.source]
		extraBytes := int64(len(name)) - minFeedNameBytes
		if budget.names == 0 || extraBytes > budget.extraBytes {
			return "", 0, ErrInput
		}
		budget.names--
		budget.extraBytes -= extraBytes
		mask |= 1 << r.source
		ok, e := r.next()
		if e != nil {
			return "", 0, e
		}
		if ok {
			heap.Push(&f.heap, r)
		}
	}
	f.seen |= mask
	return name, mask, nil
}

type retainedFeeds struct {
	lines   *lines
	want    Artifact
	sources int
	prior   string
	rows    uint64
	seen    uint8
}

func (f *retainedFeeds) next() (string, uint8, error) {
	for {
		line, ok, e := f.lines.next()
		if e != nil {
			return "", 0, e
		}
		if !ok {
			if f.lines.bytes != f.want.Bytes || f.lines.digest() != f.want.SHA256 ||
				f.seen != uint8((1<<f.sources)-1) {
				return "", 0, ErrInput
			}
			return "", 0, nil
		}
		fields := strings.Split(line, "\t")
		if !f.lines.canonicalLine || len(fields) != 3 {
			return "", 0, ErrInput
		}
		name, err := Name(fields[0])
		mask, me := strconv.ParseUint(fields[1], 16, 8)
		flag := fields[2]
		if err != nil || name != fields[0] || name <= f.prior || me != nil || fmt.Sprintf("%02x", mask) != fields[1] || mask >= 1<<f.sources || flag != "feed" && flag != "manual" && flag != "except" && flag != "protected" || mask == 0 && flag == "feed" {
			return "", 0, ErrInput
		}
		f.prior = name
		f.rows++
		if f.rows > MaxRecords {
			return "", 0, ErrLimit
		}
		// Prior manual-only rows are not feed input. Current manual rules are
		// independently read again, so removal cannot preserve a stale block.
		if mask != 0 {
			f.seen |= uint8(mask)
			return name, uint8(mask), nil
		}
	}
}

// CompileRetained recompiles the actual acknowledged catalog with a new trusted
// manual snapshot. expected must come from the held current owner; hashes and
// parsed bytes supply no caller, freshness or publication authority. This never
// fetches feeds and never accepts legacy effective-only catalogs.
func CompileRetained(p Policy, expected Artifact, current, manual io.Reader, catalog, rpz io.Writer, generation uint32) (Candidate, error) {
	if !p.valid() || generation == 0 || current == nil || manual == nil || catalog == nil || rpz == nil || expected.Bytes < int64(len(CatalogHeader)) || expected.Bytes > MaxArtifactBytes || !canonicalDigest(expected.SHA256) {
		return Candidate{}, ErrInput
	}
	f := &retainedFeeds{lines: newLines(current, expected.Bytes), want: expected, sources: len(p.Sources)}
	header, ok, e := f.lines.next()
	if e != nil {
		return Candidate{}, e
	}
	if !ok || !f.lines.canonicalLine || header+"\n" != CatalogHeader {
		return Candidate{}, ErrInput
	}
	return compile(p, f, manual, catalog, rpz, generation)
}

func compile(p Policy, feeds feedStream, manual io.Reader, catalog, rpz io.Writer, generation uint32) (Candidate, error) {
	var empty Candidate
	mr := &manualReader{lines: newLines(manual, MaxArtifactBytes)}
	if _, err := mr.next(); err != nil {
		return empty, err
	}
	cw, rw := newArtifact(catalog), newArtifact(rpz)
	if err := cw.put(CatalogHeader); err != nil {
		return empty, err
	}
	if err := rw.put(fmt.Sprintf("$ORIGIN nomvium-rpz.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( %d 60 60 86400 60 )\n@ IN NS localhost.\n", generation)); err != nil {
		return empty, err
	}
	count, rows := uint64(0), uint64(0)
	feedName, feedMask, e := feeds.next()
	if e != nil {
		return empty, e
	}
	for feedName != "" || mr.name != "" {
		name := mr.name
		if feedName != "" && (name == "" || feedName < name) {
			name = feedName
		}
		mask := uint8(0)
		if feedName == name {
			mask = feedMask
			feedName, feedMask, e = feeds.next()
			if e != nil {
				return empty, e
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
		flag := "feed"
		if manualBlock {
			flag = "manual"
		}
		if except {
			flag = "except"
		}
		if p.protected(name) {
			flag = "protected"
		}
		rows++
		if rows > MaxRecords {
			return empty, ErrLimit
		}
		if err := cw.put(fmt.Sprintf("%s\t%02x\t%s\n", name, mask, flag)); err != nil {
			return empty, err
		}
		if flag == "except" || flag == "protected" {
			continue
		}
		// A relative QNAME trigger is suffixed by the RPZ zone. Reject a
		// domain that cannot fit DNS's owner limit; never emit an invalid zone
		// or silently drop an otherwise accepted block.
		if len(name)+len("nomvium-rpz.") > 254 {
			return empty, ErrInput
		}
		owner := strings.TrimSuffix(name, ".")
		// Stock RPZ reserves these final labels for non-QNAME trigger types.
		// Refuse the whole candidate rather than reinterpret or silently lose
		// an accepted exact block. Earlier labels with these names are ordinary.
		switch owner[strings.LastIndexByte(owner, '.')+1:] {
		case "rpz-ip", "rpz-client-ip", "rpz-nsip", "rpz-nsdname":
			return empty, ErrInput
		}
		count++
		if count > MaxRecords {
			return empty, ErrLimit
		}
		// No final dot on a relative RPZ QNAME owner; CNAME root is local NXDOMAIN.
		if err := rw.put(owner + " CNAME .\n"); err != nil {
			return empty, err
		}
	}
	return Candidate{generation, count, cw.artifact(), rw.artifact()}, nil
}

// ResolverFragment is fixed policy source, not an installed configuration or
// proof that auth_zone_reload/flush_zone settle existing worker/cache state.
const ResolverFragment = "server:\n    module-config: \"respip validator iterator\"\n    serve-expired: no\nrpz:\n    name: \"nomvium-rpz.\"\n    zonefile: \"/var/unbound/nomvium/filter.rpz\"\n    rpz-log: no\n"

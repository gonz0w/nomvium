// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bufio"
	"cmp"
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
)

// Policy is supplied by the trusted P enrollment/current-owner path. A parsed
// Policy or source Manifest does not establish that authority or any lifetime.
type Policy struct {
	Sources                           []Source
	ProtectedSuffixes, ProtectedNames []string
	RPZSlot                           string `json:",omitempty"`
}
type Artifact struct {
	Bytes  int64
	SHA256 string
}
type Candidate struct {
	Generation   uint32
	Records      uint64
	Catalog, RPZ Artifact
	Slot         string `json:"slot,omitempty"`
}

// CatalogHeader distinguishes complete retained feed state from the old
// effective-only catalog. The latter cannot safely undo a manual exception.
const CatalogHeader = "NVFILTER2\n"

func (p Policy) valid() bool {
	if p.RPZSlot != "" {
		if _, _, ok := StockSlot(p.RPZSlot); !ok {
			return false
		}
	}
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

// Build once per compilation from the validated root policy. Never add
// feed or manual names, or share the index with another policy revision.
type protectionIndex struct {
	exact, suffix map[string]bool
}

func (p Policy) protections() protectionIndex {
	index := protectionIndex{
		exact:  make(map[string]bool, len(p.ProtectedNames)),
		suffix: make(map[string]bool, len(p.ProtectedSuffixes)+3),
	}
	for _, n := range p.ProtectedNames {
		index.exact[n] = true
	}
	for _, s := range []string{"localhost.", "local.", "arpa."} {
		index.suffix[s] = true
	}
	for _, s := range p.ProtectedSuffixes {
		index.suffix[s] = true
	}
	return index
}

func (index protectionIndex) protected(name string) bool {
	if index.exact[name] {
		return true
	}
	// Check the apex first, then only whole-label suffixes of the
	// canonical absolute name. An exact entry never covers children.
	for name != "" {
		if index.suffix[name] {
			return true
		}
		_, name, _ = strings.Cut(name, ".")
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
	shortest         [MaxSources]int64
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
	size := int64(len(line) + 1) // Include LF in the original sort cost.
	if n := r.shortest[r.source]; n == 0 || size < n {
		r.shortest[r.source] = size
	}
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
	writer *bufio.Writer
	sum    hash.Hash
	size   int64
}

// Keep one block per active output. Hash only after the destination has
// accepted the entire block. The caller retains file sync and close.
func newArtifact(w io.Writer) *artifactWriter {
	sum := sha256.New()
	return &artifactWriter{writer: bufio.NewWriterSize(io.MultiWriter(w, sum), fileBlockBytes), sum: sum}
}

// Keep the initial catalog and RPZ writes as separate failure and
// cancellation checkpoints before processing the merged rows.
func (w *artifactWriter) header(s string) error {
	if err := w.put(s); err != nil {
		return err
	}
	return w.writer.Flush()
}

// Check the whole row before a field can trigger a block flush.
func (w *artifactWriter) put(parts ...string) error {
	size := w.size
	for _, s := range parts {
		size += int64(len(s))
		if size > MaxArtifactBytes {
			return ErrLimit
		}
	}
	for _, s := range parts {
		n, err := w.writer.WriteString(s)
		if err != nil {
			return err
		}
		if n != len(s) {
			return io.ErrShortWrite
		}
	}
	w.size = size
	return nil
}

func (w *artifactWriter) finish() (Artifact, error) {
	if err := w.writer.Flush(); err != nil {
		return Artifact{}, err
	}
	return Artifact{w.size, hex.EncodeToString(w.sum.Sum(nil))}, nil
}

// ValidateReceipts checks the ordered declarations shared by the compiler
// and durable state. It cannot attest the original HTTPS response.
func (p Policy) ValidateReceipts(receipts []Receipt) error {
	if !p.valid() || len(receipts) != len(p.Sources) {
		return ErrInput
	}
	var raw int64
	var names uint64
	for i, s := range receipts {
		if s.Source != p.Sources[i] || s.Bytes < 1 || s.Bytes > MaxSourceBytes || !receiptDigest(s.SHA256) || s.Names < 1 {
			return ErrInput
		}
		// Bound the unsigned count before converting it for byte arithmetic.
		if s.Names > uint64((s.Bytes+1)/minFeedNameBytes) || s.Bytes < minDeclaredBytes(s.Source.Format, int64(s.Names)) {
			return ErrInput
		}
		raw += s.Bytes
		names += s.Names
	}
	if raw > MaxInputBytes || names > MaxSources*chunkRecords {
		return ErrLimit
	}
	return nil
}

func receiptDigest(s string) bool {
	// Durable publication reserves all-zero digests for missing evidence.
	return canonicalDigest(s) && s != strings.Repeat("0", sha256.Size*2)
}

// A compacted row still occupied one slot in the original sort chunk.
// Each omitted copy also needed a slot and its complete encoded row.
// Call only after checking the receipt bounds and a positive row size.
func (r RunReceipt) duplicateCapacity(rowBytes int64) uint64 {
	return min(chunkRecords-r.Rows, uint64((MaxRunBytes-r.Bytes)/rowBytes))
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
	var extraBytes int64
	for _, s := range m.Sources {
		names += s.Names
		extraBytes += s.Bytes - minDeclaredBytes(s.Source.Format, int64(s.Names))
	}
	// Validate the entire declaration before opening the streams. A run is
	// a de-duplicated sort chunk and cannot exceed the producer's chunk bound.
	var runBytes int64
	var runRows, spare uint64
	for _, r := range m.Runs {
		if r.Bytes < 1 || r.Bytes > MaxRunBytes || r.Rows < 1 || !receiptDigest(r.SHA256) {
			return ErrInput
		}
		if r.Rows > chunkRecords {
			return ErrLimit
		}
		// Each row is an absolute name, tab, one source digit and LF.
		const maxRowBytes = 254 + runRowSuffix
		if r.Bytes < int64(r.Rows)*minRunRowBytes || r.Bytes > int64(r.Rows)*maxRowBytes {
			return ErrInput
		}
		runBytes += r.Bytes
		runRows += r.Rows
		// Even if every other row is maximal, the shortest row must
		// account for the remaining bytes. A one-row run is exact.
		shortest := max(minRunRowBytes, r.Bytes-int64(r.Rows-1)*maxRowBytes)
		spare += r.duplicateCapacity(shortest)
	}
	if runBytes > MaxInputBytes || runRows > names {
		return ErrLimit
	}
	// The minimum source sizes already reserve one shortest field for
	// every name, including omitted copies. Each additional byte in a
	// compacted name must still have come from the raw input.
	if runRows < uint64(len(p.Sources)) || names > runRows+spare || runBytes-int64(runRows)*minRunRowBytes > extraBytes {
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
	feeds := runFeeds{budgets: newSourceBudgets(m.Sources)}

	for i, input := range runs {
		r := m.Runs[i]
		rr := &runReader{lines: newLines(input, r.Bytes, fileBlockBytes), receipt: r, sources: len(p.Sources)}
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

type sourceBudget struct {
	format   string
	total    int64
	names    uint64
	bytes    int64
	shortest int64
	used     int64
}

type sourceBudgets []sourceBudget

// Call only after ValidateReceipts bounds the source count and sizes.
func newSourceBudgets(receipts []Receipt) sourceBudgets {
	budgets := make(sourceBudgets, len(receipts))
	for i, s := range receipts {
		budgets[i] = sourceBudget{format: s.Source.Format, total: int64(s.Names), names: s.Names, bytes: s.Bytes}
	}
	return budgets
}

func (b *sourceBudget) charge(name string) bool {
	// Hosts preamble aliases never produce a row. Check each source
	// independently, even when a domain list also supplies this name.
	if b.names == 0 || b.format == "hosts" && reservedHost(name) {
		return false
	}
	// The canonical final dot stands in for a raw field separator.
	size := int64(len(name))
	b.names--
	b.used += size
	if b.shortest == 0 || size < b.shortest {
		b.shortest = size
	}
	// A shorter field can still arrive. Reserve only the grammar
	// minimum for unseen names until we have checked the whole stream.
	payload := b.used + int64(b.names)*minFeedNameBytes
	return minFeedBytes(b.format, b.total, payload, minFeedNameBytes) <= b.bytes
}

// At EOF even omitted copies must fit on lines with their own sinks.
func (b sourceBudget) fits(duplicateBytes int64) bool {
	return minFeedBytes(b.format, b.total, b.used+duplicateBytes, b.shortest) <= b.bytes
}

func (budgets sourceBudgets) complete() bool {
	// Every source must occur. Any names lost to deduplication must be
	// copies of names we actually saw. Only EOF establishes the shortest.
	var encoded int64
	for _, b := range budgets {
		duplicates := int64(b.names) * b.shortest
		if b.shortest == 0 || !b.fits(duplicates) {
			return false
		}
		// Retained catalogs have no run boundaries. Even the cheapest
		// possible duplicates must fit the combined sort byte allowance.
		encoded += b.used + duplicates + b.total*runRowSuffix
	}
	return encoded <= MaxSources*MaxRunBytes
}

type runFeeds struct {
	heap     runHeap
	budgets  sourceBudgets
	finished []verifiedRun
}

type verifiedRun struct {
	receipt  RunReceipt
	shortest [MaxSources]int64
}

// Only a run containing this source could have removed its duplicates.
// Fill the cheapest eligible slots first, giving this source all the space
// for now. Even this optimistic cost must fit its raw byte allowance.
func (f *runFeeds) duplicateBytes(source int, names uint64) (int64, bool) {
	slices.SortFunc(f.finished, func(a, b verifiedRun) int {
		return cmp.Compare(a.shortest[source], b.shortest[source])
	})
	var cost int64
	for _, r := range f.finished {
		size := r.shortest[source]
		if size == 0 {
			continue
		}
		count := min(names, r.receipt.duplicateCapacity(size))
		cost += int64(count) * size
		names -= count
	}
	return cost, names == 0
}

func (f *runFeeds) duplicatesFit() bool {
	var active int
	var costs [MaxSources]int64
	for i, b := range f.budgets {
		if b.names == 0 {
			continue
		}
		cost, ok := f.duplicateBytes(i, b.names)
		// The canonical final dot covers the raw separator. Only the
		// tab, source digit and LF are exclusive to the encoded row.
		if !ok || !b.fits(cost-int64(b.names)*runRowSuffix) {
			return false
		}
		costs[i] = cost
		active |= 1 << i
	}
	// Check every nonempty group of claimants (at most 255). Count each
	// eligible run once per group. Its shortest eligible row bounds the
	// count, while the separate byte check accounts for mixed row lengths.
	for group := active; group != 0; group = (group - 1) & active {
		var names, slots uint64
		var needed, available int64
		for i, b := range f.budgets {
			if group&(1<<i) != 0 {
				names += b.names
				needed += costs[i]
			}
		}
		for _, r := range f.finished {
			var shortest int64
			for i, size := range r.shortest {
				if group&(1<<i) != 0 && size != 0 && (shortest == 0 || size < shortest) {
					shortest = size
				}
			}
			if shortest != 0 {
				slots += r.receipt.duplicateCapacity(shortest)
				available += MaxRunBytes - r.receipt.Bytes
			}
		}
		if names > slots || needed > available {
			return false
		}
	}
	return true
}

func (f *runFeeds) next() (string, uint8, error) {
	if f.heap.Len() == 0 {
		if !f.budgets.complete() || !f.duplicatesFit() {
			return "", 0, ErrInput
		}
		return "", 0, nil
	}
	name, mask := f.heap[0].name, uint8(0)
	for f.heap.Len() > 0 && f.heap[0].name == name {
		r := heap.Pop(&f.heap).(*runReader)
		// Cross-run duplicates still represent separate raw names.
		if !f.budgets[r.source].charge(name) {
			return "", 0, ErrInput
		}
		mask |= 1 << r.source
		ok, e := r.next()
		if e != nil {
			return "", 0, e
		}
		if ok {
			heap.Push(&f.heap, r)
		} else {
			f.finished = append(f.finished, verifiedRun{r.receipt, r.shortest})
		}
	}
	return name, mask, nil
}

// NVFILTER2 uses exactly two lowercase hexadecimal digits, including
// leading zeroes. Keep those digits in the same buffer as the other fields.
const maskDigits = "0123456789abcdef"

func (w *artifactWriter) catalogRow(name string, mask uint8, flag string) error {
	hi, lo := mask>>4, mask&15
	return w.put(name, "\t", maskDigits[hi:hi+1], maskDigits[lo:lo+1], "\t", flag, "\n")
}

func parseSourceMask(s string) (uint8, bool) {
	if len(s) != 2 {
		return 0, false
	}
	hi, lo := strings.IndexByte(maskDigits, s[0]), strings.IndexByte(maskDigits, s[1])
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return uint8(hi<<4 | lo), true
}

type retainedFeeds struct {
	lines   *lines
	want    Artifact
	budgets sourceBudgets
	prior   string
	rows    uint64
}

func (f *retainedFeeds) next() (string, uint8, error) {
	for {
		line, ok, e := f.lines.next()
		if e != nil {
			return "", 0, e
		}
		if !ok {
			if f.lines.bytes != f.want.Bytes || f.lines.digest() != f.want.SHA256 ||
				!f.budgets.complete() {
				return "", 0, ErrInput
			}
			return "", 0, nil
		}
		raw, rest, found := strings.Cut(line, "\t")
		field, flag, hasFlag := strings.Cut(rest, "\t")
		if !f.lines.canonicalLine || !found || !hasFlag {
			return "", 0, ErrInput
		}
		name, err := Name(raw)
		mask, valid := parseSourceMask(field)
		if err != nil || name != raw || name <= f.prior || !valid || mask>>len(f.budgets) != 0 {
			return "", 0, ErrInput
		}
		if flag != "feed" && flag != "manual" && flag != "except" && flag != "protected" || mask == 0 && flag == "feed" {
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
			// Each bit attributes this name to a distinct enrolled source,
			// even if manual or protected policy suppressed the trigger.
			for i := range f.budgets {
				if mask&(1<<i) != 0 && !f.budgets[i].charge(name) {
					return "", 0, ErrInput
				}
			}
			return name, mask, nil
		}
	}
}

// CompileRetained recompiles the actual acknowledged catalog with a new trusted
// manual snapshot. Both receipts and expected must come from the held owner.
// Parsed data supplies no caller, freshness or publication authority. This
// never fetches feeds or accepts legacy effective-only catalogs.
func CompileRetained(p Policy, receipts []Receipt, expected Artifact, current, manual io.Reader, catalog, rpz io.Writer, generation uint32) (Candidate, error) {
	if err := p.ValidateReceipts(receipts); err != nil {
		return Candidate{}, err
	}
	if generation == 0 || current == nil || manual == nil || catalog == nil || rpz == nil || expected.Bytes < int64(len(CatalogHeader)) || expected.Bytes > MaxArtifactBytes || !canonicalDigest(expected.SHA256) {
		return Candidate{}, ErrInput
	}
	f := &retainedFeeds{lines: newLines(current, expected.Bytes, fileBlockBytes), want: expected, budgets: newSourceBudgets(receipts)}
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
	origin := "nomvium-rpz."
	if p.RPZSlot != "" {
		var ok bool
		origin, _, ok = StockSlot(p.RPZSlot)
		if !ok {
			return Candidate{}, ErrInput
		}
	}
	var empty Candidate
	mr := &manualReader{lines: newLines(manual, MaxArtifactBytes, fileBlockBytes)}
	if _, err := mr.next(); err != nil {
		return empty, err
	}
	cw, rw := newArtifact(catalog), newArtifact(rpz)
	if err := cw.header(CatalogHeader); err != nil {
		return empty, err
	}
	if err := rw.header(fmt.Sprintf("$ORIGIN %s\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( %d 60 60 86400 60 )\n@ IN NS localhost.\n", origin, generation)); err != nil {
		return empty, err
	}
	protections := p.protections()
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
		if protections.protected(name) {
			flag = "protected"
		}
		rows++
		if rows > MaxRecords {
			return empty, ErrLimit
		}
		if err := cw.catalogRow(name, mask, flag); err != nil {
			return empty, err
		}
		if flag == "except" || flag == "protected" {
			continue
		}
		// A relative QNAME trigger is suffixed by the RPZ zone. Reject a
		// domain that cannot fit DNS's owner limit; never emit an invalid zone
		// or silently drop an otherwise accepted block.
		if len(name)+len(origin) > 254 {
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
		if err := rw.put(owner, " CNAME .\n"); err != nil {
			return empty, err
		}
	}
	catalogArtifact, err := cw.finish()
	if err != nil {
		return empty, err
	}
	rpzArtifact, err := rw.finish()
	if err != nil {
		return empty, err
	}
	return Candidate{generation, count, catalogArtifact, rpzArtifact, p.RPZSlot}, nil
}

// ResolverFragment is fixed policy source, not an installed configuration or
// proof that auth_zone_reload/flush_zone settle existing worker/cache state.
const ResolverFragment = "server:\n    module-config: \"respip validator iterator\"\n    serve-expired: no\nrpz:\n    name: \"nomvium-rpz.\"\n    zonefile: \"/var/unbound/nomvium/filter.rpz\"\n    rpz-log: no\n"

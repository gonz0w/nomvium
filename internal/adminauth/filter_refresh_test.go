// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// In-memory OS boundaries only. The real protected store/atomic commit and
// transaction are exercised without credentials, files, sockets or children.
type filterNode struct {
	facts verifierFacts
	data  []byte
}
type filterFilesFixture struct {
	nodes             map[string]*filterNode
	fd                map[int]*filterNode
	next              int
	lockHeld          bool
	lockFD            int
	nextReader        int
	faultPhase, fault string
	trace             []string
	afterRename       func(string)
	afterNextClose    func(string)
}

func (f *filterFilesFixture) effectiveUID() int64 { return 0 }
func (f *filterFilesFixture) lstat(n string) (verifierFacts, error) {
	if v, ok := f.nodes[n]; ok {
		return v.facts, nil
	}
	return verifierFacts{}, fs.ErrNotExist
}
func (f *filterFilesFixture) fstat(fd int) (verifierFacts, error) {
	if v, ok := f.fd[fd]; ok {
		return v.facts, nil
	}
	return verifierFacts{}, ErrUnavailable
}
func (f *filterFilesFixture) open(n string, _ bool) (int, error) {
	if n == filterNext && f.failing("stage-open") {
		return -1, ErrUnavailable
	}
	v, ok := f.nodes[n]
	if !ok {
		return -1, fs.ErrNotExist
	}
	f.next++
	f.fd[f.next] = v
	if n == filterNext {
		f.nextReader = f.next
	}
	return f.next, nil
}
func (f *filterFilesFixture) pread(fd int, b []byte, off int64) (int, error) {
	if fd == f.nextReader && f.failing("stage-read") {
		return 0, ErrUnavailable
	}
	v, ok := f.fd[fd]
	if !ok {
		return 0, ErrUnavailable
	}
	if f.failing("readback") && v == f.nodes[filterNames()[8]] && f.nodes[filterNext] == nil {
		return 0, ErrUnavailable
	}
	if off >= int64(len(v.data)) {
		return 0, nil
	}
	return copy(b, v.data[off:]), nil
}
func (f *filterFilesFixture) close(fd int) error {
	if _, ok := f.fd[fd]; !ok {
		return ErrUnavailable
	}
	if fd == f.lockFD {
		f.lockHeld = false
	}
	next := f.fd[fd] == f.nodes[filterNext]
	delete(f.fd, fd)
	if next && f.afterNextClose != nil {
		f.afterNextClose(f.trace[len(f.trace)-1])
	}
	if fd == f.nextReader && f.failing("stage-close") {
		return ErrUnavailable
	}
	return nil
}
func (f *filterFilesFixture) openLock() (int, error) { return f.open(filterNames()[7], false) }
func (f *filterFilesFixture) lock(fd int) error {
	if f.lockHeld {
		return ErrBusy
	}
	f.lockHeld = true
	f.lockFD = fd
	return nil
}
func (f *filterFilesFixture) createNext() (int, error) {
	if _, ok := f.nodes[filterNext]; ok {
		return -1, ErrUnavailable
	}
	f.next++
	n := &filterNode{facts: verifierFacts{device: 1, inode: uint64(1000 + f.next), mode: 0o100600, links: 1}}
	f.nodes[filterNext] = n
	f.fd[f.next] = n
	return f.next, nil
}
func (f *filterFilesFixture) write(fd int, b []byte) (int, error) {
	v := f.fd[fd]
	if v == nil {
		return 0, ErrUnavailable
	}
	v.data = bytes.Clone(b)
	v.facts.size = int64(len(b))
	var s filterState
	if json.Unmarshal(b, &s) == nil {
		f.trace = append(f.trace, s.Phase)
		if s.Phase == f.faultPhase && f.fault == "write" {
			return 0, ErrUnavailable
		}
	}
	return len(b), nil
}
func (f *filterFilesFixture) failing(fault string) bool {
	return f.fault == fault && len(f.trace) > 0 && f.trace[len(f.trace)-1] == f.faultPhase
}
func (f *filterFilesFixture) sync(fd int) error {
	if f.failing("sync") || f.failing("dir-sync") && f.fd[fd] == f.nodes[filterNames()[6]] {
		return ErrUnavailable
	}
	return nil
}
func (f *filterFilesFixture) renameNext() error {
	if f.failing("rename") {
		return ErrUnavailable
	}
	f.nodes[filterNames()[8]] = f.nodes[filterNext]
	delete(f.nodes, filterNext)
	if f.afterRename != nil {
		f.afterRename(f.trace[len(f.trace)-1])
	}
	return nil
}

func newFilterStoreFixture(t *testing.T) (*filterStore, *filterFilesFixture) {
	t.Helper()
	return filterStoreWithRoles(t, false)
}

func filterStoreWithRoles(t *testing.T, manual bool, extra ...filtering.EnrolledSource) (*filterStore, *filterFilesFixture) {
	t.Helper()
	p := filterPolicy{Version: 1, Reference: "filter-admin", Incarnation: "filter-cold-a", Profile: strings.Repeat("a", 64), ClientScope: strings.Repeat("b", 64), ResolverConfig: strings.Repeat("c", 64), UpdaterUID: 123, UpdaterGID: 123, UpdaterSHA256: strings.Repeat("d", 64), Sources: []filtering.EnrolledSource{{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}}, Private: []string{"home.arpa.", "lan."}, Infrastructure: []string{"ns.example."}}
	if manual {
		p.Principal = "admin"
		p.ManagementUID, p.ManagementGID = 124, 124
		p.ManagementSHA256 = strings.Repeat("7", 64)
	}
	p.Sources = append(p.Sources, extra...)
	pb, _ := json.Marshal(p)
	s := filterState{Version: 1, Policy: publisherDigest(pb), Incarnation: p.Incarnation, Phase: "Clean", MaxGeneration: 7, AckGeneration: 7, Catalog: filtering.Artifact{Bytes: 10, SHA256: strings.Repeat("e", 64)}, RPZ: filtering.Artifact{Bytes: 20, SHA256: strings.Repeat("f", 64)}}
	for _, source := range p.Sources {
		s.Sources = append(s.Sources, filtering.Receipt{Source: source.Source, Bytes: 10, SHA256: strings.Repeat("1", 64), Names: 1})
	}
	s.Settlement = strings.Repeat("9", 64)
	s.AckManual = publisherDigest([]byte("alias.ads.example.\texcept\n"))
	sb, _ := json.Marshal(s)
	eb, _ := json.Marshal(struct {
		Version     uint8  `json:"v"`
		Policy      string `json:"policy"`
		Incarnation string `json:"incarnation"`
		Profile     string `json:"profile"`
	}{1, s.Policy, p.Incarnation, p.Profile})
	f := &filterFilesFixture{nodes: map[string]*filterNode{}, fd: map[int]*filterNode{}, next: 20}
	for i, n := range filterNames() {
		fact := verifierFacts{device: 1, inode: uint64(i + 1), mode: 0o040755, links: 2}
		var b []byte
		if i == 6 {
			fact.mode = 0o040700
		}
		if i == 3 || i == 7 || i == 8 || i == 9 {
			fact.mode = 0o100600
			fact.links = 1
		}
		switch i {
		case 3:
			b = pb
		case 8:
			b = sb
		case 9:
			b = eb
		}
		fact.size = int64(len(b))
		f.nodes[n] = &filterNode{fact, bytes.Clone(b)}
	}
	store, e := openFilterStore(f)
	if e != nil {
		t.Fatal(e)
	}
	return store, f
}

type filterJobFixture struct {
	store          *filterStore
	fault          string
	buffers        [filtering.MaxSources]bytes.Buffer
	manifest       filtering.Manifest
	catalog, rpz   bytes.Buffer
	runsRequested  bool
	trace          []string
	closed         int
	afterRetire    func()
	onClose        func()
	onCatalogWrite context.CancelFunc
}

type filterCancelWriter struct {
	io.Writer
	cancel context.CancelFunc
}

func (w filterCancelWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.cancel()
	return n, err
}

func (j *filterJobFixture) admission(*filterStore) error { return nil }
func (j *filterJobFixture) produce(context.Context) (*filtering.Manifest, error) {
	j.trace = append(j.trace, "produce")
	if j.store.state.Phase != "Updating" {
		return nil, ErrUnavailable
	}
	if j.fault == "source" {
		return nil, filtering.ErrInput
	}
	var endpoints [filtering.MaxSources]io.Writer
	for i := range endpoints {
		endpoints[i] = &j.buffers[i]
	}
	s := j.store.policy.Sources[0].Source
	raw := "alias.ads.example\ntarget.ads.example\nx.home.arpa\nfeeds.example\n"
	if j.fault == "element-rule" {
		raw += "site.example##.advert\n"
	}
	if j.fault == "chunk-bytes" {
		raw = strings.Repeat("a", 58) + ".b\n" + strings.Repeat("z", 58) + ".b\n"
	}
	m, e := filtering.Prepare([]filtering.Input{{Source: s, Reader: strings.NewReader(raw)}}, endpoints)
	if e == nil {
		switch j.fault {
		case "missing-report":
			return nil, nil
		case "excess-sources":
			m.Sources = make([]filtering.Receipt, filtering.MaxSources+1)
		case "excess-runs":
			m.Runs = make([]filtering.RunReceipt, filtering.MaxSources+1)
		case "zero-digest":
			m.Sources[0].SHA256 = strings.Repeat("0", 64)
		case "source-count":
			m.Sources[0].Names = uint64(m.Sources[0].Bytes)
		case "run-count":
			m.Runs[0].Rows++
		case "chunk-count":
			m.Sources[0].Bytes, m.Sources[0].Names = filtering.MaxSourceBytes, 250001
		case "chunk-bytes":
			m.Sources[0].Bytes, m.Sources[0].Names = filtering.MaxSourceBytes, 131073
		}
	}
	j.manifest = m
	return &j.manifest, e
}
func (j *filterJobFixture) retire(context.Context) (bool, error) {
	j.trace = append(j.trace, "retire")
	if j.afterRetire != nil {
		j.afterRetire()
	}
	if j.fault == "retire" {
		return false, ErrUnavailable
	}
	return false, nil
}
func (j *filterJobFixture) runs() []io.Reader {
	j.runsRequested = true
	r := make([]io.Reader, len(j.manifest.Runs))
	for i := range r {
		r[i] = bytes.NewReader(j.buffers[i].Bytes())
		if j.fault == "run-read-failure" {
			r[i] = io.MultiReader(r[i], iotest.ErrReader(errors.Join(io.EOF, io.ErrUnexpectedEOF)))
		}
	}
	return r
}
func (j *filterJobFixture) manual() (io.Reader, error) {
	j.trace = append(j.trace, "manual")
	if j.fault == "manual-drift" {
		return strings.NewReader("alias.ads.example.\tblock\n"), nil
	}
	return strings.NewReader("alias.ads.example.\texcept\n"), nil
}
func (j *filterJobFixture) outputs() (io.Writer, io.Writer, error) {
	if j.onCatalogWrite != nil {
		return filterCancelWriter{Writer: &j.catalog, cancel: j.onCatalogWrite}, &j.rpz, nil
	}
	return &j.catalog, &j.rpz, nil
}
func (j *filterJobFixture) seal(context.Context, filtering.Candidate) error {
	j.trace = append(j.trace, "seal")
	if j.fault == "seal" {
		return ErrUnavailable
	}
	return nil
}
func (j *filterJobFixture) verifySeal(filtering.Candidate) error {
	j.trace = append(j.trace, "verify-seal")
	if j.fault == "seal-drift" {
		return ErrUnavailable
	}
	return nil
}
func (j *filterJobFixture) artifacts(filtering.Candidate) (io.Reader, io.Reader, filterManualReader, error) {
	if j.fault == "handoff-drift" {
		return nil, nil, nil, ErrUnavailable
	}
	return bytes.NewReader(j.catalog.Bytes()), bytes.NewReader(j.rpz.Bytes()), strings.NewReader("alias.ads.example.\texcept\n"), nil
}
func (j *filterJobFixture) close() error {
	j.closed++
	j.trace = append(j.trace, "close")
	if j.closed > 1 {
		panic("repeated close")
	}
	if j.onClose != nil {
		j.onClose()
	}
	if j.fault == "close" {
		return ErrUnavailable
	}
	return nil
}

type filterNativeFixture struct {
	calls        int
	fault        bool
	received     bool
	beforeReturn func()
}

func (*filterNativeFixture) admission(*filterStore) error { return nil }
func (n *filterNativeFixture) apply(_ context.Context, p filterPlan) ([32]byte, error) {
	n.calls++
	if p.owner.state.Phase != "Pending" || p.owner.state.Pending == nil || *p.owner.state.Pending != p.candidate {
		return [32]byte{}, ErrUnavailable
	}
	if p.artifacts == nil {
		return [32]byte{}, ErrUnavailable
	}
	catalog, rpz, manual, e := p.artifacts.artifacts(p.candidate)
	n.received = catalog != nil || rpz != nil || manual != nil
	if e != nil || filterReadback(catalog, p.candidate.Catalog) != nil || filterReadback(rpz, p.candidate.RPZ) != nil {
		return [32]byte{}, ErrUnavailable
	}
	h := sha256.New()
	if _, e = io.Copy(h, manual); e != nil || hex.EncodeToString(h.Sum(nil)) != p.owner.state.Manual {
		return [32]byte{}, ErrUnavailable
	}
	if n.fault {
		return [32]byte{}, ErrUnavailable
	}
	if n.beforeReturn != nil {
		n.beforeReturn()
	}
	return [32]byte{1}, nil
}

type filterCapacityJob struct {
	*filterJobFixture
	raw []string
}

func (j *filterCapacityJob) produce(context.Context) (*filtering.Manifest, error) {
	j.trace = append(j.trace, "produce")
	var endpoints [filtering.MaxSources]io.Writer
	for i := range endpoints {
		endpoints[i] = &j.buffers[i]
	}
	var inputs []filtering.Input
	for i, raw := range j.raw {
		inputs = append(inputs, filtering.Input{Source: j.store.policy.Sources[i].Source, Reader: strings.NewReader(raw)})
	}
	m, err := filtering.Prepare(inputs, endpoints)
	if err == nil {
		switch j.fault {
		case "extra-name":
			m.Sources[1].Names++
		case "missing-byte":
			m.Sources[0].Bytes--
		case "hosts-byte":
			m.Sources[1].Bytes--
		case "hosts-preamble":
			// Replace the hosts alias with one of equal length and bind
			// the changed run so the digest check alone cannot reject it.
			b := &j.buffers[0]
			b.Reset()
			b.WriteString("a.b.\t0\nlocalhost.localdomain.\t1\n")
			m.Runs[0].SHA256 = publisherDigest(b.Bytes())
		}
	}
	j.manifest = m
	return &j.manifest, err
}

func TestFilterHostsReceiptBounds(t *testing.T) {
	hosts := filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://second.example/list"}
	// One domain and 249999 short aliases fill the first chunk. The
	// second chunk can only supply copies of the longer name.
	full := strings.Repeat("::"+strings.Repeat(" a.b", 255)+"\n", 980)
	split := full + "::" + strings.Repeat(" a.b", 99) + strings.Repeat(" "+strings.Repeat("z", 58)+".b", 2)
	for _, tc := range []struct {
		name, raw, fault string
		early            bool
	}{
		{"declared", "::" + strings.Repeat(" a.b", 255) + "\n:: a.b", "hosts-byte", true},
		{"observed", "::" + strings.Repeat(" abcd.b", 145) + "\n:: abcd.b abcd.b", "hosts-byte", false},
		{"split", split, "hosts-byte", false},
		{"preamble", ":: localhost.otherdomain", "hosts-preamble", false},
	} {
		for _, fault := range []string{"exact", tc.fault} {
			t.Run(tc.name+"/"+fault, func(t *testing.T) {
				s, files := filterStoreWithRoles(t, false, hosts)
				prior := *s.state
				j := &filterCapacityJob{&filterJobFixture{store: s, fault: fault}, []string{"a.b\n# padding", tc.raw}}
				n := &filterNativeFixture{}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := runFilterRefresh(ctx, s, j, n, 100000)
				if j.closed != 1 || files.lockHeld {
					t.Fatal("incomplete cleanup")
				}
				if fault == "exact" {
					if err != nil || n.calls != 1 || s.state.AckGeneration != 8 || !slices.Equal(s.state.Sources, j.manifest.Sources) {
						t.Fatalf("exact fit failed: err=%v job=%v", err, j.trace)
					}
					return
				}
				trace := "produce,retire,manual,close"
				if tc.early {
					trace = "produce,retire,close"
				}
				if err != ErrInput || n.calls != 0 || j.runsRequested == tc.early || strings.Join(j.trace, ",") != trace ||
					strings.Join(files.trace, ",") != "Updating,Clean" || s.state.Failure != "source-rejected" ||
					s.state.AckGeneration != prior.AckGeneration || !slices.Equal(s.state.Sources, prior.Sources) ||
					s.state.Catalog != prior.Catalog || s.state.RPZ != prior.RPZ || s.state.Settlement != prior.Settlement {
					t.Fatalf("invalid hosts receipt: err=%v native=%d job=%v writes=%v", err, n.calls, j.trace, files.trace)
				}
			})
		}
	}
}

func TestFilterSharedRunBudgets(t *testing.T) {
	extra := []filtering.EnrolledSource{
		{Source: filtering.Source{ID: "two", Format: "domains"}, URL: "https://second.example/list"},
		{Source: filtering.Source{ID: "three", Format: "domains"}, URL: "https://third.example/list"},
	}
	// These encode to 64 and 32 bytes per sort row respectively.
	long, short := strings.Repeat("a", 58)+".b", strings.Repeat("z", 26)+".b"
	for _, tc := range []struct {
		name, fault string
		raw         []string
		runs        int
	}{
		// Two sources fill one chunk. Only the third has space in the next.
		{"rows", "extra-name", []string{strings.Repeat("a.b\n", 125000), strings.Repeat("a.b\n", 125000) + "# padding", "c.d"}, 2},
		// The row count fits, but the original rows use all 8 MiB.
		{"widths", "extra-name", []string{strings.Repeat(long+"\n", 65536), strings.Repeat(short+"\n", 131072) + "# " + short}, 1},
		// The short row's chunk is full. Both long names must be charged.
		{"raw", "missing-byte", []string{strings.Repeat("a.b\n", 250000) + long + "\n" + long}, 2},
	} {
		for _, fault := range []string{"exact", tc.fault} {
			t.Run(tc.name+"/"+fault, func(t *testing.T) {
				s, files := filterStoreWithRoles(t, false, extra[:len(tc.raw)-1]...)
				prior := *s.state
				j := &filterCapacityJob{&filterJobFixture{store: s, fault: fault}, tc.raw}
				n := &filterNativeFixture{}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := runFilterRefresh(ctx, s, j, n, 100000)
				if len(j.manifest.Runs) != tc.runs || !j.runsRequested || j.closed != 1 || files.lockHeld {
					t.Fatalf("unexpected run handoff or cleanup: err=%v runs=%d job=%v", err, len(j.manifest.Runs), j.trace)
				}
				if fault == "exact" {
					if err != nil || n.calls != 1 || s.state.Phase != "Clean" || s.state.AckGeneration != 8 ||
						!slices.Equal(s.state.Sources, j.manifest.Sources) {
						t.Fatalf("exact run budget rejected: err=%v job=%v", err, j.trace)
					}
					if tc.name == "rows" && !strings.Contains(j.catalog.String(), "a.b.\t03\tfeed\n") {
						t.Fatal("shared trigger lost a source")
					}
					return
				}
				if err != ErrInput || n.calls != 0 || strings.Join(j.trace, ",") != "produce,retire,manual,close" ||
					strings.Join(files.trace, ",") != "Updating,Clean" || s.state.Failure != "source-rejected" ||
					s.state.LastAttempt != 100000 || s.state.LastSuccess != prior.LastSuccess || s.state.MaxGeneration != 8 ||
					s.state.AckGeneration != prior.AckGeneration || !slices.Equal(s.state.Sources, prior.Sources) ||
					s.state.Catalog != prior.Catalog || s.state.RPZ != prior.RPZ || s.state.Settlement != prior.Settlement {
					t.Fatalf("impossible duplicate claims: err=%v native=%d job=%v writes=%v", err, n.calls, j.trace, files.trace)
				}
			})
		}
	}
}

func TestFilterReceiptRejectionAfterRetirement(t *testing.T) {
	for _, fault := range []string{"missing-report", "excess-sources", "excess-runs", "zero-digest", "source-count", "run-count", "chunk-count", "chunk-bytes"} {
		t.Run(fault, func(t *testing.T) {
			s, files := newFilterStoreFixture(t)
			prior := *s.state
			j := &filterJobFixture{store: s, fault: fault}
			n := &filterNativeFixture{}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := runFilterRefresh(ctx, s, j, n, 100000)
			wantTrace := "produce,retire,close"
			if fault == "chunk-bytes" {
				// The actual row length becomes known during the merge.
				wantTrace = "produce,retire,manual,close"
			}
			if !errors.Is(err, ErrInput) || n.calls != 0 || files.lockHeld || j.runsRequested != (fault == "chunk-bytes") ||
				strings.Join(j.trace, ",") != wantTrace || strings.Join(files.trace, ",") != "Updating,Clean" {
				t.Fatalf("err=%v job=%v runs=%v writes=%v held=%v native=%d", err, j.trace, j.runsRequested, files.trace, files.lockHeld, n.calls)
			}
			var state filterState
			if json.Unmarshal(files.nodes[filterNames()[8]].data, &state) != nil ||
				state.Failure != "source-rejected" || state.LastAttempt != 100000 || state.LastSuccess != prior.LastSuccess ||
				state.AckGeneration != prior.AckGeneration || state.MaxGeneration != prior.MaxGeneration+1 ||
				state.Catalog != prior.Catalog || state.RPZ != prior.RPZ || state.Settlement != prior.Settlement ||
				len(state.Sources) != 1 || state.Sources[0] != prior.Sources[0] {
				t.Fatal("rejection did not preserve acknowledged policy and provenance")
			}
		})
	}
}

func TestFilterManifestHandoff(t *testing.T) {
	for _, point := range []string{"retire", "compile", "pending", "settlement", "cleanup"} {
		for _, change := range []string{"source", "run", "replacement"} {
			t.Run(point+"/"+change, func(t *testing.T) {
				s, f := newFilterStoreFixture(t)
				defer s.disk.closeLock()
				prior := *s.state
				j := &filterJobFixture{store: s}
				n := &filterNativeFixture{}
				var original filtering.Manifest
				drift := func() {
					if original.Sources != nil {
						return
					}
					original.Sources = slices.Clone(j.manifest.Sources)
					original.Runs = slices.Clone(j.manifest.Runs)
					switch change {
					case "source":
						j.manifest.Sources[0].SHA256 = publisherDigest([]byte("other source"))
					case "run":
						j.manifest.Runs[0].SHA256 = publisherDigest([]byte("other run"))
					case "replacement":
						j.manifest.Sources = slices.Clone(j.manifest.Sources)
						j.manifest.Sources[0].Bytes++
					}
				}
				switch point {
				case "retire":
					j.afterRetire = drift
				case "compile":
					j.onCatalogWrite = drift
				case "pending":
					f.afterRename = func(phase string) {
						if phase == "Pending" {
							drift()
						}
					}
				case "settlement":
					n.beforeReturn = drift
				case "cleanup":
					j.onClose = drift
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := runFilterRefresh(ctx, s, j, n, 100000)
				var durable filterState
				if original.Sources == nil || json.Unmarshal(f.nodes[filterNames()[8]].data, &durable) != nil ||
					durable.AckGeneration != prior.AckGeneration || !slices.Equal(durable.Sources, prior.Sources) ||
					durable.Settlement != prior.Settlement || durable.LastSuccess != prior.LastSuccess {
					t.Fatalf("receipt drift changed acknowledgment: err=%v writes=%v", err, f.trace)
				}
				if point == "retire" || point == "compile" {
					if err != ErrInput || f.lockHeld || j.closed != 1 || n.calls != 0 || j.runsRequested != (point == "compile") ||
						strings.Join(f.trace, ",") != "Updating,Clean" || durable.Failure != "source-rejected" {
						t.Fatalf("expected pre-effect rejection: err=%v writes=%v job=%v", err, f.trace, j.trace)
					}
					return
				}
				wantCalls, wantClosed := 1, 0
				if point == "pending" {
					wantCalls = 0
				}
				if point == "cleanup" {
					wantClosed = 1
				}
				if err != ErrUnavailable || !f.lockHeld || !s.pendingCurrent() || n.calls != wantCalls || j.closed != wantClosed ||
					strings.Join(f.trace, ",") != "Updating,Pending" || durable.Manifest == nil ||
					!slices.Equal(durable.Manifest.Sources, original.Sources) || !slices.Equal(durable.Manifest.Runs, original.Runs) {
					t.Fatalf("expected original Pending: err=%v writes=%v native=%d closed=%d", err, f.trace, n.calls, j.closed)
				}
			})
		}
	}
}

func TestFilterStoreReceiptValidation(t *testing.T) {
	for _, test := range []string{"clean", "bad-clean", "bad-updating", "pending", "bad-source", "bad-rows", "bad-size", "bad-digest",
		"manual", "manual-substitution", "manual-no-role", "updating-no-role", "feed-manual-change", "dual-role-feed-manual-change",
		"clean-chunk-count", "pending-chunk-count", "pending-payload", "clean-hosts"} {
		t.Run(test, func(t *testing.T) {
			var extra []filtering.EnrolledSource
			if test == "clean-hosts" {
				extra = append(extra, filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://second.example/list"})
			}
			s, files := filterStoreWithRoles(t, test == "manual" || test == "manual-substitution" || test == "dual-role-feed-manual-change", extra...)
			s.disk.closeLock()
			state := *s.state
			switch test {
			case "clean":
			case "clean-hosts":
				state.Sources[1].Bytes, state.Sources[1].Names = 1028, 256
			case "clean-chunk-count":
				state.Sources[0].Bytes, state.Sources[0].Names = filtering.MaxSourceBytes, 2000001
			case "updating-no-role":
				state.MaxGeneration++
				state.Phase, state.Operation = "Updating", "Manual"
			case "bad-clean", "bad-updating":
				state.Sources[0].Names = 3 // Ten bytes cannot hold three domain names.
				if test == "bad-updating" {
					state.MaxGeneration++
					state.Phase = "Updating"
					state.LastAttempt = 100000
				}
			default:
				state.MaxGeneration++
				state.Phase = "Pending"
				state.Pending = &filtering.Candidate{Generation: state.MaxGeneration, Catalog: state.Catalog, RPZ: state.RPZ}
				state.Manual = state.AckManual
				m := &filtering.Manifest{Sources: []filtering.Receipt{state.Sources[0]}}
				state.Manifest = m
				if strings.HasPrefix(test, "manual") {
					state.Operation = "Manual"
					state.Manual = publisherDigest(nil)
				} else {
					state.LastAttempt = 100000
					m.Runs = []filtering.RunReceipt{{Bytes: 7, Rows: 1, SHA256: publisherDigest([]byte("a.b.\t0\n"))}}
				}
				switch test {
				case "bad-source":
					m.Sources[0].Bytes = 2
				case "bad-rows":
					m.Runs[0].Rows = 2
					m.Runs[0].Bytes = 14
				case "pending-chunk-count":
					m.Sources[0].Bytes, m.Sources[0].Names = filtering.MaxSourceBytes, 250001
				case "bad-size":
					m.Runs[0].Bytes = 6
				case "pending-payload":
					m.Runs[0].Bytes = 15 // Needs at least 11 raw bytes.
				case "bad-digest":
					m.Runs[0].SHA256 = "invalid"
				case "manual-substitution":
					m.Sources[0].SHA256 = strings.Repeat("2", 64)
				case "feed-manual-change", "dual-role-feed-manual-change":
					state.Manual = publisherDigest(nil)
				}
			}
			data, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			node := files.nodes[filterNames()[8]]
			node.data, node.facts.size = bytes.Clone(data), int64(len(data))
			got, err := openFilterStore(files)
			defer got.disk.closeLock()
			defer got.disk.closeStartup()
			if test == "clean" || test == "pending" || test == "manual" {
				if err != nil || got.ready() != (test == "clean") {
					t.Fatalf("wrong startup admission: %v", err)
				}
			} else if !errors.Is(err, ErrConfiguration) {
				t.Fatalf("malformed durable state admitted: %v", err)
			}
			if len(files.trace) != 0 || !bytes.Equal(node.data, data) {
				t.Fatal("validation rewrote the ledger")
			}
		})
	}
}

func TestFilterPendingRequiresReservation(t *testing.T) {
	for _, fault := range []string{"none", "skip", "reopened", "replacement", "role", "generation", "manual", "receipt"} {
		t.Run(fault, func(t *testing.T) {
			s, f := filterStoreWithRoles(t, true)
			state := *s.state
			state.Phase = "Updating"
			state.MaxGeneration++
			state.LastAttempt = 100000
			if fault != "skip" {
				if err := s.put(state); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "reopened" {
				s.disk.closeLock()
				var err error
				s, err = openFilterStore(f)
				if err != nil || s.ready() {
					t.Fatalf("invalid recovery fixture: %v", err)
				}
			}
			defer s.disk.closeLock()
			if fault == "replacement" {
				node := *f.nodes[filterNames()[8]]
				node.facts.inode += 10000
				f.nodes[filterNames()[8]] = &node
			}
			confirmed := s.state
			current := f.nodes[filterNames()[8]]
			before := len(f.trace)
			state.Phase = "Pending"
			state.Sources = append([]filtering.Receipt(nil), state.Sources...)
			state.Manifest = &filtering.Manifest{
				Sources: []filtering.Receipt{state.Sources[0]},
				Runs:    []filtering.RunReceipt{{Bytes: 7, Rows: 1, SHA256: publisherDigest([]byte("a.b.\t0\n"))}},
			}
			switch fault {
			case "role":
				state.Operation, state.Manifest.Runs = "Manual", nil
			case "generation":
				state.MaxGeneration++
			case "manual":
				state.AckManual = publisherDigest(nil)
			case "receipt":
				state.Sources[0].SHA256 = publisherDigest([]byte("a.b"))
			}
			state.Manual = state.AckManual
			state.Pending = &filtering.Candidate{Generation: state.MaxGeneration, Catalog: state.Catalog, RPZ: state.RPZ}
			if !state.validate(s.policy, s.policyHash) {
				t.Fatal("fixture must be valid in isolation")
			}
			err := s.put(state)
			if fault == "none" {
				if err != nil || s.state.Phase != "Pending" || s.ready() {
					t.Fatalf("valid reservation refused: %v", err)
				}
				return
			}
			if err == nil || len(f.trace) != before || s.state != confirmed || f.nodes[filterNames()[8]] != current || !f.lockHeld {
				t.Fatalf("unreserved change reached the ledger: err=%v writes=%v", err, f.trace)
			}
		})
	}
}

func TestFilterConnectedRefreshAndFailures(t *testing.T) {
	for _, fault := range []string{"none", "source", "element-rule", "run-read-failure", "manual-drift", "retire", "seal", "seal-drift", "handoff-drift", "close", "native", "pending-write", "pending-sync", "completion-sync"} {
		t.Run(fault, func(t *testing.T) {
			s, f := newFilterStoreFixture(t)
			if fault == "none" {
				previous := *s.state
				previous.LastAttempt = 10000
				previous.Failure = "source-rejected"
				if err := s.put(previous); err != nil {
					t.Fatal(err)
				}
				f.trace = nil
			}
			j := &filterJobFixture{store: s, fault: fault}
			n := &filterNativeFixture{fault: fault == "native"}
			switch fault {
			case "pending-write":
				f.faultPhase = "Pending"
				f.fault = "write"
			case "pending-sync":
				f.faultPhase = "Pending"
				f.fault = "sync"
			case "completion-sync":
				f.faultPhase = "Clean"
				f.fault = "sync"
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			e := runFilterRefresh(ctx, s, j, n, 100000)
			if fault == "none" {
				if e != nil || s.state.Phase != "Clean" || s.state.AckGeneration != 8 || s.state.LastSuccess != 100000 || s.state.Failure != "" || f.lockHeld || j.closed != 1 {
					t.Fatalf("connected refresh failed:%v", e)
				}
				if j.catalog.String() != "NVFILTER2\nalias.ads.example.\t01\texcept\nfeeds.example.\t01\tprotected\ntarget.ads.example.\t01\tfeed\nx.home.arpa.\t01\tprotected\n" {
					t.Fatal("actual P protections/exception not enforced")
				}
				if len(s.state.Sources) != 1 || s.state.Sources[0] != j.manifest.Sources[0] || s.state.AckManual != publisherDigest([]byte("alias.ads.example.\texcept\n")) {
					t.Fatal("accepted source/manual provenance not retained")
				}
				if strings.Join(f.trace, ",") != "Updating,Pending,Clean" || strings.Join(j.trace, ",") != "produce,retire,manual,seal,verify-seal,close" {
					t.Fatal("wrong durable/effect order")
				}
			} else {
				if e == nil {
					t.Fatal("failure acknowledged")
				}
				if s.state.AckGeneration != 7 {
					t.Fatal("failed refresh replaced last-good")
				}
				if len(s.state.Sources) != 1 || s.state.Sources[0].SHA256 != strings.Repeat("1", 64) || s.state.Settlement != strings.Repeat("9", 64) || s.state.AckManual != publisherDigest([]byte("alias.ads.example.\texcept\n")) {
					t.Fatal("failure replaced last-good provenance")
				}
				if fault == "source" || fault == "element-rule" || fault == "run-read-failure" || fault == "seal" || fault == "seal-drift" || fault == "manual-drift" {
					if s.state.Phase != "Clean" || s.state.Failure != "source-rejected" || f.lockHeld || n.calls != 0 || strings.Join(f.trace, ",") != "Updating,Clean" {
						t.Fatal("known pre-effect failure mishandled")
					}
				}
				if fault == "handoff-drift" && (s.state.Phase != "Pending" || !f.lockHeld || j.closed != 0 ||
					n.calls != 1 || strings.Join(f.trace, ",") != "Updating,Pending") {
					t.Fatal("post-Pending handoff failure released the owner or rewrote its state")
				}
				if fault == "retire" || fault == "close" {
					if !f.lockHeld {
						t.Fatal("unknown retirement released writer")
					}
				}
				if fault == "retire" || fault == "pending-write" || fault == "pending-sync" {
					if n.calls != 0 {
						t.Fatal("effect before known Pending")
					}
				}
				if s.state.Phase != "Clean" && s.ready() {
					t.Fatal("pending update became reusable")
				}
			}
		})
	}
}
func TestFilterLedgerFailureRetainsWriter(t *testing.T) {
	for _, step := range []struct {
		name, phase, confirmed, writes string
		closed, applied                int
	}{
		{"reserve", "Updating", "Clean", "Updating", 0, 0},
		{"restore", "Clean", "Updating", "Updating,Clean", 0, 0},
		{"reject", "Clean", "Updating", "Updating,Clean", 1, 0},
		{"pending", "Pending", "Updating", "Updating,Pending", 0, 0},
		{"complete", "Clean", "Pending", "Updating,Pending,Clean", 1, 1},
	} {
		for _, fault := range []string{"write", "sync", "stage-open", "stage-read", "stage-close", "rename", "dir-sync", "readback"} {
			t.Run(step.name+"/"+fault, func(t *testing.T) {
				s, f := newFilterStoreFixture(t)
				owner := s.disk.held[7]
				f.faultPhase, f.fault = step.phase, fault
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
				switch step.name {
				case "restore":
					f.afterRename = func(phase string) {
						if phase == "Updating" {
							cancel()
						}
					}
				case "reject":
					j.fault = "source"
				}
				err := runFilterRefresh(ctx, s, j, n, 100000)
				if err != ErrUnavailable || strings.Join(f.trace, ",") != step.writes || j.closed != step.closed ||
					n.calls != step.applied || (step.name == "reserve" || step.name == "restore") && len(j.trace) != 0 {
					t.Fatalf("err=%v writes=%v job=%v closes=%d native=%d", err, f.trace, j.trace, j.closed, n.calls)
				}
				want := checkpointCommitUnknown
				if fault == "write" || fault == "sync" || strings.HasPrefix(fault, "stage-") {
					want = checkpointUnchanged
				}
				if strings.HasPrefix(fault, "stage-") && f.nodes[filterNext] == nil {
					t.Fatal("readback failure lost the staged record")
				}
				if s.disk.outcome != want || s.state.Phase != step.confirmed || s.state.AckGeneration != 7 || s.ready() {
					t.Fatalf("outcome=%v phase=%s ack=%d ready=%t", s.disk.outcome, s.state.Phase, s.state.AckGeneration, s.ready())
				}
				if fault == "dir-sync" || fault == "readback" {
					// The replacement is already visible. Remove the injected fault
					// so a competing opener could read even a new Clean record.
					f.fault = ""
					var visible filterState
					if f.nodes[filterNext] != nil || json.Unmarshal(f.nodes[filterNames()[8]].data, &visible) != nil || visible.Phase != step.phase {
						t.Fatal("fixture missed the post-rename boundary")
					}
					other, err := openFilterStore(f)
					if err == nil || other.ready() {
						t.Errorf("competing open passed the original writer: ready=%t", other.ready())
					}
					other.disk.closeStartup()
					other.disk.closeLock()
				}
				if !f.lockHeld || s.disk.held[7] != owner || f.lockFD != owner || len(f.fd) != 1 || f.fd[owner] != f.nodes[filterNames()[7]] {
					t.Fatalf("lost sole original writer: held=%t fd=%d open=%d", f.lockHeld, s.disk.held[7], len(f.fd))
				}
			})
		}
	}
}

type filterCommitFiles struct {
	*filterFilesFixture
	phase       string
	afterCommit func()
	onCheck     func()
}

func (f *filterCommitFiles) close(fd int) error {
	err := f.filterFilesFixture.close(fd)
	// After readback, the original writer is the last open file.
	if f.afterCommit != nil && len(f.fd) == 1 && f.lockHeld && len(f.trace) != 0 && f.trace[len(f.trace)-1] == f.phase {
		f.afterCommit()
		f.afterCommit = nil
	}
	return err
}

func (f *filterCommitFiles) lstat(name string) (verifierFacts, error) {
	facts, err := f.filterFilesFixture.lstat(name)
	if name == filterNext && f.onCheck != nil {
		f.onCheck()
		f.onCheck = nil
	}
	return facts, err
}

func TestFilterWorkerReservation(t *testing.T) {
	for _, point := range []string{"reserved", "retired", "rejected", "compile"} {
		for _, change := range []string{"ledger", "policy", "enrollment", "directory", "lock", "stage"} {
			t.Run(point+"/"+change, func(t *testing.T) {
				s, files := newFilterStoreFixture(t)
				defer s.disk.closeLock()
				writer := s.disk.held[7]
				f := &filterCommitFiles{filterFilesFixture: files, phase: "Updating"}
				s.disk.files = f
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
				var original []byte
				drift := func() {
					original = bytes.Clone(f.nodes[filterNames()[8]].data)
					f.replaceInput(change)
				}
				switch point {
				case "reserved":
					f.afterCommit = drift
				case "retired":
					j.afterRetire = drift
				case "rejected":
					j.fault, j.afterRetire = "source", drift
				case "compile":
					j.onCatalogWrite = func() { drift(); cancel() }
				}
				err := runFilterRefresh(ctx, s, j, n, 100000)
				if err != ErrUnavailable || n.calls != 0 || j.closed != 0 || !f.lockHeld || s.disk.held[7] != writer ||
					s.state.Phase != "Updating" || !s.matchesCommit(*s.state) || !bytes.Equal(original, f.nodes[filterNames()[8]].data) ||
					!slices.Equal(f.trace, []string{"Updating"}) || point == "reserved" && len(j.trace) != 0 ||
					point != "compile" && j.runsRequested {
					t.Fatalf("err=%v job=%v runs=%t closed=%d writes=%v", err, j.trace, j.runsRequested, j.closed, f.trace)
				}
			})
		}
	}
}

func (f *filterFilesFixture) replaceInput(change string) {
	if change == "stage" {
		f.nodes[filterNext] = &filterNode{}
		return
	}
	idx := map[string]int{"ledger": 8, "directory": 6, "policy": 3, "enrollment": 9, "lock": 7}[change]
	name := filterNames()[idx]
	node := *f.nodes[name]
	node.facts.inode += 10000
	f.nodes[name] = &node
}

func TestFilterPendingBoundaries(t *testing.T) {
	for _, point := range []string{"handoff", "return"} {
		for _, change := range []string{"ledger", "directory", "policy", "enrollment", "lock", "stage", "cancel"} {
			testFilterInterrupt(t, point+"/"+change, change == "cancel", func(t *testing.T, ctx context.Context, cancel context.CancelFunc) {
				s, files := newFilterStoreFixture(t)
				defer s.disk.closeLock()
				writer := s.disk.held[7]
				f := &filterCommitFiles{filterFilesFixture: files, phase: "Pending"}
				s.disk.files = f
				j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
				var original []byte
				drift := func() {
					original = bytes.Clone(f.nodes[filterNames()[8]].data)
					if change == "cancel" {
						f.onCheck = cancel
					} else {
						f.replaceInput(change)
					}
				}
				calls := 0
				if point == "handoff" {
					f.afterCommit = drift
				} else {
					n.beforeReturn = drift
					calls = 1
				}
				err := runFilterRefresh(ctx, s, j, n, 100000)
				if err != ErrUnavailable || n.calls != calls || j.closed != 0 || !f.lockHeld || s.disk.held[7] != writer ||
					s.state.Phase != "Pending" || s.state.AckGeneration != 7 || !s.matchesCommit(*s.state) ||
					!bytes.Equal(original, f.nodes[filterNames()[8]].data) || strings.Join(f.trace, ",") != "Updating,Pending" ||
					change == "cancel" && filtering.ContextErr(ctx) == nil {
					t.Fatalf("err=%v calls=%d closed=%d writes=%v", err, n.calls, j.closed, f.trace)
				}
			})
		}
	}
}

func TestFilterLedgerRevalidationAfterCleanup(t *testing.T) {
	for _, step := range []struct {
		phase, jobFault, writes string
		applied                 int
	}{
		{"Updating", "source", "Updating", 0},
		{"Pending", "", "Updating,Pending", 1},
	} {
		t.Run(step.phase, func(t *testing.T) {
			s, f := newFilterStoreFixture(t)
			owner := s.disk.held[7]
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			j, n := &filterJobFixture{store: s, fault: step.jobFault}, &filterNativeFixture{}
			// Revalidation must catch policy drift during cleanup before
			// attempting the Clean replacement.
			j.onClose = func() { f.nodes[filterNames()[3]].data[0] = '[' }
			err := runFilterRefresh(ctx, s, j, n, 100000)
			if err != ErrUnavailable || j.closed != 1 || n.calls != step.applied || strings.Join(f.trace, ",") != step.writes ||
				s.state.Phase != step.phase || s.state.AckGeneration != 7 || !f.lockHeld || s.disk.held[7] != owner || s.ready() {
				t.Fatalf("err=%v writes=%v closed=%d native=%d held=%t", err, f.trace, j.closed, n.calls, f.lockHeld)
			}
		})
	}
}

func TestFilterPendingReplacementDuringCleanup(t *testing.T) {
	s, f := newFilterStoreFixture(t)
	j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
	var replacement *filterNode
	j.onClose = func() {
		node := *f.nodes[filterNames()[8]]
		node.facts.inode += 10000
		replacement = &node
		f.nodes[filterNames()[8]] = replacement
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	err := runFilterRefresh(ctx, s, j, n, 100000)
	if err != ErrUnavailable || n.calls != 1 || j.closed != 1 || !f.lockHeld || s.state.Phase != "Pending" ||
		s.state.AckGeneration != 7 || f.nodes[filterNames()[8]] != replacement || strings.Join(f.trace, ",") != "Updating,Pending" {
		t.Fatalf("replacement during cleanup: err=%v writes=%v native=%d closed=%d", err, f.trace, n.calls, j.closed)
	}
}

func TestFilterLedgerReopenedUpdatingCannotReject(t *testing.T) {
	s, f := newFilterStoreFixture(t)
	updating := *s.state
	updating.Phase = "Updating"
	updating.MaxGeneration++
	updating.LastAttempt = 100000
	if err := s.put(updating); err != nil {
		t.Fatal(err)
	}
	s.disk.closeLock()
	reopened, err := openFilterStore(f)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.disk.closeLock()
	original := f.nodes[filterNames()[8]]
	rejected := updating
	rejected.Phase, rejected.Failure = "Clean", "source-rejected"
	if err := reopened.put(rejected); err != ErrUnavailable || f.nodes[filterNames()[8]] != original ||
		strings.Join(f.trace, ",") != "Updating" || reopened.ready() || !f.lockHeld {
		t.Fatalf("reopened reservation allowed cleanup: err=%v writes=%v", err, f.trace)
	}
}

func TestFilterLedgerInputsBeforeReplacement(t *testing.T) {
	inputs := []struct {
		name string
		node int
	}{
		{"root", 0}, {"etc", 1}, {"policy-dir", 2}, {"policy", 3}, {"var", 4},
		{"db", 5}, {"state-dir", 6}, {"state", 8}, {"enrollment", 9}, {"memory", -1},
	}
	for _, phase := range []string{"reserve", "reject", "manual-reject"} {
		for _, input := range inputs {
			t.Run(phase+"/"+input.name, func(t *testing.T) {
				s, f := filterStoreWithRoles(t, true)
				owner := s.disk.held[7]
				j, n := &filterJobFixture{store: s, fault: "source"}, &filterNativeFixture{}
				var expected *filterNode
				change := func() {
					if input.node < 0 {
						s.state.Sources[0].SHA256 = publisherDigest([]byte("other"))
					} else {
						name := filterNames()[input.node]
						replacement := *f.nodes[name]
						replacement.facts.inode += 10000
						f.nodes[name] = &replacement
					}
					expected = f.nodes[filterNames()[8]]
				}
				if phase == "reserve" {
					change()
				} else {
					j.onClose = change
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := runFilterUpdate(ctx, s, j, n, 100000, phase == "manual-reject")
				if err != ErrUnavailable || expected == nil || f.nodes[filterNames()[8]] != expected ||
					f.nodes[filterNext] != nil || n.calls != 0 {
					t.Fatalf("ledger drift accepted: err=%v writes=%v native=%d", err, f.trace, n.calls)
				}
				if phase == "reserve" {
					if len(j.trace) != 0 || len(f.trace) != 0 || f.lockHeld || len(f.fd) != 0 {
						t.Fatal("started work or retained handles before reservation")
					}
				} else if j.closed != 1 || strings.Join(f.trace, ",") != "Updating" || !f.lockHeld ||
					s.disk.held[7] != owner || len(f.fd) != 1 || s.ready() {
					t.Fatal("lost original writer or rewrote the reservation during rejection")
				}
			})
		}
	}
}

func TestFilterLedgerDirectoryActivity(t *testing.T) {
	for _, fault := range []string{"workspace", "device", "generation", "mode", "group", "flags", "cleanup"} {
		t.Run(fault, func(t *testing.T) {
			s, files := newFilterStoreFixture(t)
			owner := s.disk.held[7]
			j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
			base := &files.nodes[filterNames()[6]].facts
			config := &files.nodes[filterNames()[2]].facts
			j.afterRetire = func() {
				// Creating work-8 changes directory bookkeeping even when
				// the same directories still contain the same ledger inputs.
				base.links++
				base.size += 512
				base.mtimeS++
				base.ctimeS++
				switch fault {
				case "device":
					base.device++
				case "generation":
					base.generation++
				case "mode":
					config.mode = 0o040700 // Still admissible in isolation.
				case "group":
					config.gid++
				case "flags":
					config.flags++
				}
			}
			j.onClose = func() {
				base.links--
				base.ctimeS++
				config.mtimeNS++
				if fault == "cleanup" {
					base.inode++
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := runFilterRefresh(ctx, s, j, n, 100000)
			if fault == "workspace" {
				if err != nil || s.state.AckGeneration != 8 || n.calls != 1 || j.closed != 1 || files.lockHeld {
					t.Fatalf("normal workspace changes refused: err=%v writes=%v", err, files.trace)
				}
				return
			}
			phase, writes, calls := "Updating", "Updating", 0
			if fault == "cleanup" {
				phase, writes, calls = "Pending", "Updating,Pending", 1
			}
			if err != ErrUnavailable || s.state.Phase != phase || s.state.AckGeneration != 7 ||
				strings.Join(files.trace, ",") != writes || n.calls != calls || j.closed != calls ||
				!files.lockHeld || s.disk.held[7] != owner || files.nodes[filterNext] != nil {
				t.Fatalf("directory drift: err=%v writes=%v native=%d closed=%d", err, files.trace, n.calls, j.closed)
			}
		})
	}
}

func TestFilterLedgerBeforeRename(t *testing.T) {
	for _, step := range []struct {
		name, phase, prior, renames string
		closed, applied             int
	}{
		{"reserve", "Updating", "Clean", "", 0, 0},
		{"restore", "Clean", "Updating", "Updating", 0, 0},
		{"reject", "Clean", "Updating", "Updating", 1, 0},
		{"pending", "Pending", "Updating", "Updating", 0, 0},
		{"complete", "Clean", "Pending", "Updating,Pending", 1, 1},
	} {
		for _, input := range []string{"destination", "bytes", "stage", "policy", "after-read"} {
			t.Run(step.name+"/"+input, func(t *testing.T) {
				s, f := newFilterStoreFixture(t)
				owner := s.disk.held[7]
				j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				if step.name == "reject" {
					j.fault = "source"
				}
				var renamed []string
				f.afterRename = func(phase string) {
					renamed = append(renamed, phase)
					if step.name == "restore" && phase == "Updating" {
						cancel()
					}
				}
				var destination, stage *filterNode
				closes := 0
				f.afterNextClose = func(phase string) {
					if phase != step.phase || stage != nil {
						return
					}
					closes++
					if input == "after-read" && closes != 2 {
						return
					}
					if input == "bytes" {
						f.nodes[filterNext].data[0] = '['
					} else {
						name := filterNext
						if input == "destination" {
							name = filterNames()[8]
						} else if input == "policy" {
							name = filterNames()[3]
						}
						replacement := *f.nodes[name]
						replacement.facts.inode += 10000
						f.nodes[name] = &replacement
					}
					destination, stage = f.nodes[filterNames()[8]], f.nodes[filterNext]
				}
				err := runFilterRefresh(ctx, s, j, n, 100000)
				if err != ErrUnavailable || stage == nil || f.nodes[filterNext] != stage ||
					f.nodes[filterNames()[8]] != destination || strings.Join(renamed, ",") != step.renames {
					t.Fatalf("advanced past drift: err=%v renames=%v", err, renamed)
				}
				if !s.disk.uncertain || s.disk.outcome != checkpointUnchanged || !f.lockHeld ||
					len(f.fd) != 1 || s.disk.held[7] != owner || s.ready() || s.state.Phase != step.prior ||
					s.state.AckGeneration != 7 || j.closed != step.closed || n.calls != step.applied {
					t.Fatalf("lost ownership or advanced work: phase=%s closed=%d native=%d", s.state.Phase, j.closed, n.calls)
				}
			})
		}
	}
}

// Model the interval between reaching a fixed deadline and delivery of
// the timer callback. The embedded context still reports no cancellation.
type delayedFilterDeadline struct {
	context.Context
	until time.Time
}

func (d delayedFilterDeadline) Deadline() (time.Time, bool) { return d.until, true }

func testFilterInterrupt(t *testing.T, point string, checkDeadline bool, run func(*testing.T, context.Context, context.CancelFunc)) {
	t.Helper()
	const budget = 30 * time.Second
	t.Run(point, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		run(t, ctx, cancel)
	})
	if !checkDeadline {
		return
	}
	t.Run("deadline-"+point, func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := delayedFilterDeadline{context.Background(), time.Now().Add(budget)}
			run(t, ctx, func() { time.Sleep(time.Until(ctx.until)) })
			if time.Now().Before(ctx.until) || ctx.Err() != nil {
				t.Fatal("fixture did not exercise delayed deadline delivery")
			}
		})
	})
}

func TestFilterCompletionDeadline(t *testing.T) {
	for _, point := range []string{"apply-return", "cleanup", "clean-rename"} {
		testFilterInterrupt(t, point, true, func(t *testing.T, ctx context.Context, cancel context.CancelFunc) {
			s, files := newFilterStoreFixture(t)
			prior, writer := *s.state, s.disk.held[7]
			j, n := &filterJobFixture{store: s}, &filterNativeFixture{}
			switch point {
			case "apply-return":
				n.beforeReturn = cancel
			case "cleanup":
				j.onClose = cancel
			case "clean-rename":
				files.afterRename = func(phase string) {
					if phase == "Clean" {
						cancel()
					}
				}
			}
			err := runFilterRefresh(ctx, s, j, n, 100000)
			if filtering.ContextErr(ctx) == nil || n.calls != 1 || !n.received {
				t.Fatal("fixture missed the completion boundary")
			}
			var durable filterState
			if e := json.Unmarshal(files.nodes[filterNames()[8]].data, &durable); e != nil {
				t.Fatal(e)
			}
			if point == "clean-rename" {
				// Once replacement has started, finish sync and readback.
				if err != nil || durable.Phase != "Clean" || durable.AckGeneration != 8 || durable.LastSuccess != 100000 ||
					!s.matchesCommit(durable) || files.lockHeld || j.closed != 1 {
					t.Fatalf("lost confirmed completion: err=%v phase=%s", err, durable.Phase)
				}
				return
			}
			if err != ErrUnavailable || !s.pendingCurrent() || !s.matchesCommit(durable) || s.ready() ||
				!files.lockHeld || s.disk.held[7] != writer || strings.Join(files.trace, ",") != "Updating,Pending" ||
				durable.AckGeneration != prior.AckGeneration || durable.LastSuccess != prior.LastSuccess ||
				durable.Catalog != prior.Catalog || durable.RPZ != prior.RPZ || durable.Settlement != prior.Settlement ||
				durable.AckManual != prior.AckManual || !slices.Equal(durable.Sources, prior.Sources) {
				t.Fatalf("expired job advanced: err=%v phase=%s writes=%v", err, durable.Phase, files.trace)
			}
			if point == "apply-return" && j.closed != 0 || point == "cleanup" && j.closed != 1 {
				t.Fatalf("unexpected cleanup count: %d", j.closed)
			}
		})
	}
}

func TestFilterUpdateCancellationBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, phase, failure, diskTrace, jobTrace string
		attempt                                   uint64
		generation                                uint32
		closed                                    int
		locked                                    bool
		wantErr                                   error
	}{
		{"before-updating", "Clean", "source-rejected", "", "", 10000, 7, 0, false, ErrUnavailable},
		{"during-updating", "Clean", "source-rejected", "Updating,Clean", "", 10000, 8, 0, false, ErrUnavailable},
		{"restore-sync-failure", "Updating", "", "Updating,Clean", "", 100000, 8, 0, true, ErrUnavailable},
		{"after-retirement", "Clean", "source-rejected", "Updating,Clean", "produce,retire,close", 100000, 8, 1, false, ErrInput},
		{"during-compile", "Clean", "source-rejected", "Updating,Clean", "produce,retire,manual,close", 100000, 8, 1, false, ErrInput},
		{"catalog-flush", "Clean", "source-rejected", "Updating,Clean", "produce,retire,manual,close", 100000, 8, 1, false, ErrInput},
		{"during-pending", "Pending", "", "Updating,Pending", "produce,retire,manual,seal,verify-seal", 100000, 8, 0, true, ErrUnavailable},
	} {
		testFilterInterrupt(t, test.name, true, func(t *testing.T, ctx context.Context, cancel context.CancelFunc) {
			s, f := newFilterStoreFixture(t)
			lastGood := *s.state
			lastGood.LastAttempt, lastGood.LastSuccess, lastGood.Failure = 10000, 4000, "source-rejected"
			if err := s.put(lastGood); err != nil {
				t.Fatal(err)
			}
			f.trace = nil
			j := &filterJobFixture{store: s}
			n := &filterNativeFixture{}
			switch test.name {
			case "before-updating":
				cancel()
			case "during-updating", "restore-sync-failure":
				if test.name == "restore-sync-failure" {
					f.faultPhase, f.fault = "Clean", "sync"
				}
				f.afterRename = func(phase string) {
					if phase == "Updating" {
						cancel()
					}
				}
			case "after-retirement":
				j.afterRetire = cancel
			case "during-compile":
				j.onCatalogWrite = cancel
			case "catalog-flush":
				j.onCatalogWrite = func() {
					if j.catalog.Len() > len(filtering.CatalogHeader) {
						cancel()
					}
				}
			case "during-pending":
				f.afterRename = func(phase string) {
					if phase == "Pending" {
						cancel()
					}
				}
			}
			err := runFilterRefresh(ctx, s, j, n, 100000)
			if test.name == "during-compile" && (j.catalog.String() != filtering.CatalogHeader || j.rpz.Len() != 0) {
				t.Errorf("canceled compilation wrote additional stage bytes: catalog=%d rpz=%d", j.catalog.Len(), j.rpz.Len())
			}
			if test.name == "catalog-flush" && (!strings.HasSuffix(j.catalog.String(), "x.home.arpa.\t01\tprotected\n") ||
				!strings.HasSuffix(j.rpz.String(), "@ IN NS localhost.\n")) {
				t.Error("cancellation did not stop between final catalog and RPZ writes")
			}
			if err != test.wantErr || n.calls != 0 || strings.Join(f.trace, ",") != test.diskTrace ||
				strings.Join(j.trace, ",") != test.jobTrace || f.lockHeld != test.locked || j.closed != test.closed {
				t.Fatalf("wrong cancellation boundary: err=%v disk=%v job=%v locked=%t closed=%d native=%d",
					err, f.trace, j.trace, f.lockHeld, j.closed, n.calls)
			}
			var durable filterState
			if e := json.Unmarshal(f.nodes[filterNames()[8]].data, &durable); e != nil {
				t.Fatal(e)
			}
			if durable.Phase != test.phase || durable.MaxGeneration != test.generation || durable.Failure != test.failure ||
				durable.LastAttempt != test.attempt || durable.LastSuccess != lastGood.LastSuccess ||
				durable.AckGeneration != lastGood.AckGeneration || durable.Catalog != lastGood.Catalog || durable.RPZ != lastGood.RPZ {
				t.Fatalf("unexpected durable cancellation result: %+v", durable)
			}
		})
	}
}

func TestFilterPolicyReplacementAndRefusal(t *testing.T) {
	s, f := newFilterStoreFixture(t)
	f.nodes[filterNames()[3]].data[0] = '['
	j := &filterJobFixture{store: s}
	n := &filterNativeFixture{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if runFilterRefresh(ctx, s, j, n, 100000) == nil || len(j.trace) != 0 || n.calls != 0 {
		t.Fatal("replaced root policy admitted")
	}
	if !errors.Is(RunFilterPublisher(ctx, io.Discard), ErrNativeQualification) {
		t.Fatal("installed entry activated")
	}
	s, _ = newFilterStoreFixture(t)
	s.state.MaxGeneration = math.MaxUint32
	if s.ready() {
		t.Fatal("generation wrap admitted")
	}
	if publisherNames()[7] == filterNames()[7] || publisherNext == filterNext {
		t.Fatal("NSD and resolver authority collapsed")
	}
}

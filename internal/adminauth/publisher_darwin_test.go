// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

// Root role projection is explicit. Only new retained fixture files are touched;
// this never grants the test process actual root or changes protected ancestry.
type publicationFiles struct {
	*reviewFiles
	rootWriter                        bool
	onPending                         func()
	reservationFault, completionFault string
	corruptRead                       bool
}

func (f *publicationFiles) effectiveUID() int64 {
	if f.rootWriter {
		return 0
	}
	return int64(os.Geteuid())
}
func (f *publicationFiles) openLock() (int, error) {
	name := ownerNames()[7]
	if f.rootWriter {
		name = publisherNames()[7]
	}
	fd, err := syscall.Open(f.path(name), syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		f.held[fd] = name
	}
	return fd, err
}
func (f *publicationFiles) createNext() (int, error) {
	if !f.rootWriter {
		return f.reviewFiles.createNext()
	}
	f.calls["create"]++
	fd, err := syscall.Open(f.path(publisherNext), syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o640)
	if err == nil {
		f.held[fd] = publisherNext
	}
	return fd, err
}
func (f *publicationFiles) pread(fd int, data []byte, offset int64) (int, error) {
	n, err := f.reviewFiles.pread(fd, data, offset)
	if f.corruptRead && f.held[fd] == ownerNames()[8] && n > 0 {
		data[0] ^= 1
	}
	return n, err
}
func (f *publicationFiles) write(fd int, data []byte) (int, error) {
	if f.rootWriter && f.reservationFault != "" && bytes.HasPrefix(data, []byte(publisherMagic)) {
		var state publisherState
		off := len(publisherMagic) + 4
		if len(data) > off+32 && json.Unmarshal(data[off:len(data)-32], &state) == nil && state.PendingGeneration != 0 {
			f.fault = f.reservationFault
		}
	}
	cp, e := ownercheckpoint.Parse(data)
	if !f.rootWriter && e == nil && cp.Summary().HasAck && f.completionFault != "" {
		f.fault = f.completionFault
	}
	n, err := f.reviewFiles.write(fd, data)
	if !f.rootWriter && f.onPending != nil && e == nil && cp.Summary().Phase == ownercheckpoint.Pending {
		fn := f.onPending
		f.onPending = nil
		fn()
	}
	return n, err
}

func (f *publicationFiles) renameNext() error {
	if !f.rootWriter {
		return f.reviewFiles.renameNext()
	}
	f.calls["rename"]++
	if f.fault == "rename" {
		return ErrUnavailable
	}
	return syscall.Rename(f.path(publisherNext), f.path(publisherNames()[8]))
}
func (f *publicationFiles) sync(fd int) error {
	if f.held[fd] == publisherNames()[6] && f.fault == "directory-sync" {
		return ErrUnavailable
	}
	return f.reviewFiles.sync(fd)
}

func publicationFixturePolicy() *publisherPolicy {
	return &publisherPolicy{Version: 1, Principal: "admin", Reference: "public-fixture-policy", Incarnation: "owner-a", UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), ManagementPolicy: publisherDigest([]byte(reviewPolicy)), ZoneID: "lan", Zone: "home.arpa.", NS: "ns.home.arpa.", RName: "hostmaster.home.arpa.", NSAddress: "192.0.2.53", ZoneFile: "/var/nsd/zones/nomvium.zone", NSDConfig: "/var/nsd/etc/nsd.conf", ResolverConfig: "/var/unbound/etc/unbound.conf", ManagementExecutable: "/usr/local/libexec/nomvium-management", ManagementExecutableSHA256: strings.Repeat("a", 64), Profile: strings.Repeat("b", 64), Authority4: "127.0.0.1:5353", Authority6: "[::1]:5353", Resolver4: "127.0.0.1:53", Resolver6: "[::1]:53", TTL: 60, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}
}

func newPublicationFixture(t *testing.T) (*publicationFiles, *publicationFiles, *Bootstrap, *Manager, *Context, *publisherPolicy) {
	t.Helper()
	mf, b, m, provider, ctx := newReviewFiles(t)
	if m.Logout(ctx) != nil {
		t.Fatal("fixture seed logout")
	}
	provider.arrange(int64(0), []string{"zero", "all255"})
	mf.stableDirectoryLinks = true
	p := publicationFixturePolicy()
	if !p.validate() {
		t.Fatal("public synthetic policy invalid")
	}
	policy, _ := json.Marshal(p)
	initial, _ := records.ParseDraft([]byte(reviewCatalog))
	zone, err := publisherZone(p, initial, 41)
	if err != nil {
		t.Fatal(err)
	}
	e := publisherEnrollment{1, publisherDigest(policy), p.Profile, 41, initial.Export(), publisherDigest(zone)}
	enrollment, _ := json.Marshal(e)
	s := publisherState{Version: 1, Phase: "Clean", Policy: publisherDigest(policy), Incarnation: "owner-a", Epoch: 3, MaxGeneration: 7, Serial: 41, ReservedSerial: 41, Catalog: initial.Export(), ZoneHash: publisherDigest(zone)}
	if err := os.MkdirAll(mf.path(publisherNames()[6]), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{publisherNames()[3]: policy, publisherNames()[7]: {}, publisherNames()[8]: publisherStateBytes(&s), publisherNames()[9]: enrollment} {
		mode := os.FileMode(0o640)
		if name == publisherNames()[3] {
			mode = 0o644
		}
		if name == publisherNames()[7] {
			mode = 0o600
		}
		if err := os.WriteFile(mf.path(name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	rf := &reviewFiles{root: mf.root, held: map[int]string{}, calls: map[string]int{}, stableDirectoryLinks: true}
	t.Cleanup(func() {
		for fd := range rf.held {
			if err := rf.nativeVerifierFiles.close(fd); err != nil {
				t.Error(err)
			}
			delete(rf.held, fd)
		}
	})
	return &publicationFiles{reviewFiles: mf}, &publicationFiles{reviewFiles: rf, rootWriter: true}, b, m, ctx, p
}

type publisherPipe struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p publisherPipe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p publisherPipe) Write(b []byte) (int, error) { return p.w.Write(b) }

type fixturePublisherLaunch struct {
	files          *publicationFiles
	b              *Bootstrap
	manager        *Manager
	identity       *Context
	done           chan error
	pipes          []io.Closer
	cell           recordOwnerCell
	admissionErr   error
	badSecret      bool
	joined         bool
	childResult    error
	noApply        bool
	onTerminal     func()
	startupOnly    bool
	commandContext context.Context
}

func (f *fixturePublisherLaunch) admission() error { return f.admissionErr }
func (f *fixturePublisherLaunch) start(binding publisherBinding, _ *publisherStore) (io.ReadWriter, error) {
	ar, aw := io.Pipe()
	br, bw := io.Pipe()
	f.pipes = []io.Closer{ar, aw, br, bw}
	f.done = make(chan error, 1)
	go func() {
		defer ar.Close()
		defer bw.Close()
		pair := publisherPipe{ar, bw}
		if f.noApply || f.startupOnly {
			_, err := publisherRead(pair)
			if err == nil && f.startupOnly {
				raw := publicPattern("ascending")
				session, e := f.manager.Login(CLI, base64.RawURLEncoding.EncodeToString(raw[:]), nil)
				err = e
				if err == nil {
					owner, e := f.cell.startBound(f.b, f.files, "openbsd", &binding)
					err = e
					if e == nil {
						owner.Retire()
						if !f.cell.cleanupKnown() {
							err = ErrUnavailable
						}
					}
					if e = f.manager.Logout(session.Context()); e != nil {
						err = e
					}
				}
			}
			if err == nil {
				err = publisherWrite(pair, publisherMessage{Version: 1, Kind: "NoApply", Epoch: binding.epoch, Incarnation: binding.incarnation, Policy: binding.policy})
			}
			f.done <- err
			return
		}
		f.files.cell = &f.cell
		raw := publicPattern("ascending")
		if f.badSecret {
			raw = publicPattern("all255")
		}
		secret := base64.RawURLEncoding.EncodeToString(raw[:]) + "\n"
		ctx := f.commandContext
		if ctx == nil {
			ctx = context.Background()
		}
		f.done <- runPairedRecordCLI(ctx, f.b, &f.cell, f.files, strings.NewReader(secret), []byte(reviewCandidate), pair, binding)
	}()
	return publisherPipe{br, aw}, nil
}
func (f *fixturePublisherLaunch) terminal(_ bool) error {
	// Exact joined goroutine status is fixture proof only, not a kernel reap.
	if f.done == nil {
		return nil
	}
	if !f.joined {
		select {
		case f.childResult = <-f.done:
			f.joined = true
			if f.onTerminal != nil {
				f.onTerminal()
				f.onTerminal = nil
			}
		case <-time.After(5 * time.Second):
			return ErrUnavailable
		}
	}
	if f.badSecret && errors.Is(f.childResult, ErrCLIUnavailable) {
		return nil
	}
	return f.childResult
}
func (f *fixturePublisherLaunch) finish(t *testing.T) {
	t.Helper()
	for _, p := range f.pipes {
		_ = p.Close()
	}
	if f.done != nil && !f.joined {
		select {
		case f.childResult = <-f.done:
			f.joined = true
		case <-time.After(5 * time.Second):
			t.Error("fixture child failed to join")
		}
	}
}

type fixturePublisherNative struct {
	responses                                   [][]byte
	calls                                       int
	admissionErr, errorAtApply, errorAtTerminal error
	onApply                                     func()
}

func (f *fixturePublisherNative) admission() error { return f.admissionErr }
func (f *fixturePublisherNative) terminal() error  { return f.errorAtTerminal }
func independentPublisherResponses(t *testing.T, corrupt bool) [][]byte {
	t.Helper()
	data, err := os.ReadFile("testdata/publisher-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		DNS struct {
			A struct {
				DirectHex   string `json:"direct_hex"`
				ResolverHex string `json:"resolver_hex"`
			} `json:"a"`
			SOA struct {
				DirectHex string `json:"direct_hex"`
			} `json:"soa"`
		} `json:"dns"`
	}
	// Names are checked below against the independently frozen literal file.
	_ = json.Unmarshal(data, &frozen)
	a, _ := hex.DecodeString("12348400000100010000000004686f737404686f6d6504617270610000010001c00c000100010000003c0004c0000207")
	soa, _ := hex.DecodeString("12358400000100010000000004686f6d6504617270610000060001c00c000600010000003c0026026e73c00c0a686f73746d6173746572c00c0000002a00000e1000000258000151800000003c")
	if !bytes.Contains(data, []byte(hex.EncodeToString(a))) || !bytes.Contains(data, []byte(hex.EncodeToString(soa))) {
		t.Fatal("independent freeze changed")
	}
	var out [][]byte
	for _, direct := range []bool{true, false} {
		for range 2 {
			for _, tcp := range []bool{false, true} {
				for _, raw := range [][]byte{soa, a} {
					wire := bytes.Clone(raw)
					if !direct {
						wire[2] = 0x81
						wire[3] = 0x80
					}
					if corrupt {
						wire[len(wire)-1] ^= 1
					}
					if tcp {
						wire = append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
					}
					out = append(out, wire)
				}
			}
		}
	}
	return out
}
func (f *fixturePublisherNative) apply(plan publisherNativePlan) (publisherNativeObservation, error) {
	f.calls++
	if f.onApply != nil {
		f.onApply()
		f.onApply = nil
	}
	if f.errorAtApply != nil {
		return publisherNativeObservation{}, f.errorAtApply
	}
	if plan.serial != 42 || plan.changedName != "host.home.arpa." || !bytes.Contains(plan.zone, []byte("host.home.arpa. 60 IN A 192.0.2.7\n")) || plan.commands[1].arguments[2] != "nomvium_begin" || !digestText(plan.attempt) {
		return publisherNativeObservation{}, ErrInput
	}
	return publisherNativeObservation{file: bytes.Clone(plan.zone), settlement: [32]byte{1}, responses: f.responses}, nil
}

func TestPublisherConnectedFilesApplyResolveSeal(t *testing.T) {
	mf, rf, b, m, ctx, p := newPublicationFixture(t)
	responses := independentPublisherResponses(t, false)
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
	defer l.finish(t)
	n := &fixturePublisherNative{responses: responses}
	if err := runPublisher(rf, mf, l, n); err != nil {
		t.Fatal("connected source apply:", err)
	}
	if n.calls != 1 || !l.cell.cleanupKnown() {
		t.Fatal("effect count/management lifetime")
	}
	state, err := os.ReadFile(rf.path(publisherNames()[8]))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parsePublisherState(state, p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil || root.Phase != "Clean" || root.Epoch != 4 || root.Serial != 42 || root.ReservedSerial != 42 || root.MaxGeneration != 9 || root.AckGeneration != 9 || root.ManagementGeneration != 10 || revisionOf(root.Catalog) != revisionOf([]byte(reviewCandidate)) {
		t.Fatal("sealed state mismatch", err)
	}
	cp, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
	if err != nil || cp.Summary().Generation != 10 || cp.Summary().Phase != ownercheckpoint.Ready || cp.Summary().AckGeneration != 9 {
		t.Fatal("completed management state", err)
	}
	if _, _, err := (&RecordOwner{&l.cell}).Current(ctx); err == nil {
		t.Fatal("completed M served current")
	}
	// Fresh ordinary startup now follows root-published provenance, not immutable
	// initial equality; actual root profile remains protected synthetic metadata.
	_, _, b2, _ := httpFixture(t, map[string]any{"authority": ""})
	var next recordOwnerCell
	o, err := next.start(b2, mf, "openbsd")
	if err != nil {
		t.Fatal("sealed restart failed", err)
	}
	defer o.Retire()
	if o.cell.authority.Stamp().Generation != 11 || o.cell.current.Revision() != revisionOf([]byte(reviewCandidate)) {
		t.Fatal("restart lost published current")
	}
}
func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func TestPublisherProductionAndAdmissionHaveNoEffects(t *testing.T) {
	if !errors.Is(RunPublisher(context.Background(), nil, nil), ErrNativeQualification) {
		t.Fatal("production became active")
	}
	for _, side := range []string{"launch", "native"} {
		mf, rf, b, m, ctx, _ := newPublicationFixture(t)
		before := bytes.Clone(mustRead(t, rf.path(publisherNames()[8])))
		l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
		n := &fixturePublisherNative{}
		if side == "launch" {
			l.admissionErr = ErrNativeQualification
		} else {
			n.admissionErr = ErrNativeQualification
		}
		if !errors.Is(runPublisher(rf, mf, l, n), ErrNativeQualification) || l.done != nil || n.calls != 0 || !bytes.Equal(before, mustRead(t, rf.path(publisherNames()[8]))) || len(rf.held) != 0 {
			t.Fatal("unqualified admission had effects")
		}
	}
}
func TestPublisherNativeFailuresPreservePendingAndBlockRestart(t *testing.T) {
	for _, failure := range []string{"apply", "query", "terminal"} {
		t.Run(failure, func(t *testing.T) {
			mf, rf, b, m, ctx, p := newPublicationFixture(t)
			responses := independentPublisherResponses(t, failure == "query")
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
			defer l.finish(t)
			n := &fixturePublisherNative{responses: responses}
			if failure == "apply" {
				n.errorAtApply = ErrUnavailable
			}
			if failure == "terminal" {
				n.errorAtTerminal = ErrUnavailable
			}
			if runPublisher(rf, mf, l, n) == nil {
				t.Fatal("failure sealed success")
			}
			// Close ONLY synthetic channel I/O so the fixture child can terminate. This
			// does not supply a native runtime stop/reap proof or release source locks.
			for _, pipe := range l.pipes {
				_ = pipe.Close()
			}
			if failure != "terminal" {
				if err := l.terminal(false); err == nil {
					t.Fatal("child unexpectedly succeeded")
				}
			}
			cp, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
			if err != nil {
				t.Fatal(err)
			}
			expected := uint64(9)
			if failure == "terminal" {
				expected = 10
			}
			if cp.Summary().Generation != expected {
				t.Fatal("intent/completion lost")
			}
			root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			if err != nil || root.Phase == "Clean" || root.MaxGeneration != 9 || root.ReservedSerial != 42 || len(rf.held) != 1 {
				t.Fatal("failed reservation refunded", err)
			}
			var next recordOwnerCell
			if _, err := next.start(b, mf, "openbsd"); err == nil {
				t.Fatal("uncertain native state admitted restart")
			}
		})
	}
}
func TestPublisherNoApplyRequiresExclusiveCheckpoint(t *testing.T) {
	mf, rf, b, m, ctx, p := newPublicationFixture(t)
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx, noApply: true}
	defer l.finish(t)
	n := &fixturePublisherNative{}
	if runPublisher(rf, mf, l, n) != nil || n.calls != 0 {
		t.Fatal("qualified no-apply did not preserve baseline")
	}
	root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil || root.Phase != "Clean" || root.AckGeneration != 0 || root.ManagementGeneration != 7 || root.Serial != 41 {
		t.Fatal("no-apply manufactured ack", err)
	}
}
func TestPublisherDeltaAndWireRefusals(t *testing.T) {
	_, _, _, _, _, p := newPublicationFixture(t)
	before, _ := records.ParseDraft([]byte(reviewCatalog))
	after, _ := records.ParseDraft([]byte(reviewCandidate))
	if _, err := publisherDelta(p, before, after); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{reviewCatalog, strings.Replace(reviewCandidate, "host.home.arpa.", "ns.home.arpa.", 1), strings.Replace(reviewCandidate, "\"manual\"", "\"dhcp\"", 1)} {
		d, err := records.ParseDraft([]byte(candidate))
		if err == nil {
			if _, err = publisherDelta(p, before, d); err == nil {
				t.Fatal("invalid delta accepted")
			}
		}
	}
	m := publisherMessage{Version: 1, Kind: "Hello", Epoch: 4, Incarnation: "owner-a", Policy: strings.Repeat("a", 64), Base: before.Revision()}
	var wire bytes.Buffer
	if publisherWrite(&wire, m) != nil {
		t.Fatal("wire encode")
	}
	valid := bytes.Clone(wire.Bytes())
	if _, err := publisherRead(bytes.NewReader(valid)); err != nil {
		t.Fatal("wire decode")
	}
	body := string(valid[4:])
	for _, bad := range []string{strings.Replace(body, "\"v\":1", "\"v\":1,\"v\":1", 1), strings.Replace(body, "\"v\":1", "\"v\":1.0", 1), body + " ", strings.Replace(body, "\"v\":1", "\"extra\":1,\"v\":1", 1)} {
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(bad)))
		if _, err := publisherRead(bytes.NewReader(append(frame, []byte(bad)...))); err == nil {
			t.Fatal("noncanonical frame accepted")
		}
	}
	if _, err := publisherRead(bytes.NewReader(binary.BigEndian.AppendUint32(nil, publisherWireLimit+1))); err == nil {
		t.Fatal("oversize accepted")
	}
}

func TestPublisherBadSecretNoOwnerWrite(t *testing.T) {
	mf, rf, b, m, ctx, p := newPublicationFixture(t)
	before := bytes.Clone(mustRead(t, mf.path(ownerNames()[8])))
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx, badSecret: true}
	defer l.finish(t)
	n := &fixturePublisherNative{}
	if err := runPublisher(rf, mf, l, n); err != nil {
		t.Fatal("verified NoApply", err)
	}
	if l.cell.attempted || mf.calls["write"] != 0 || n.calls != 0 || !bytes.Equal(before, mustRead(t, mf.path(ownerNames()[8]))) {
		t.Fatal("bad secret touched owner/native")
	}
	root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil || root.Phase != "Clean" || root.Serial != 41 || root.AckGeneration != 0 {
		t.Fatal("bad-auth noapply state", err)
	}
}
func revokeFixtureSessions(m *Manager) {
	m.state.mu.Lock()
	var contexts []Context
	for i := range m.state.rows {
		row := &m.state.rows[i]
		if row.serial != 0 {
			contexts = append(contexts, m.state.context(row))
		}
	}
	m.state.mu.Unlock()
	for i := range contexts {
		_ = m.Logout(&contexts[i])
	}
}
func TestPublisherRevocationBeforeHandoffPreservesIntent(t *testing.T) {
	mf, rf, b, m, ctx, p := newPublicationFixture(t)
	mf.onPending = func() { revokeFixtureSessions(m) }
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
	defer l.finish(t)
	n := &fixturePublisherNative{}
	if runPublisher(rf, mf, l, n) == nil || n.calls != 0 {
		t.Fatal("revoked handoff dispatched")
	}
	_ = l.terminal(false)
	cp, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
	if err != nil || cp.Summary().Phase != ownercheckpoint.Pending || cp.Summary().Generation != 9 {
		t.Fatal("revocation lost pending", err)
	}
	root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil || root.Phase != "Busy" || root.MaxGeneration != 7 || root.ReservedSerial != 41 || len(root.Pending) != 0 || len(rf.held) != 1 {
		t.Fatal("revocation consumed native attempt/refunded lifetime", err)
	}
}
func TestPublisherDNSIndependentRefusals(t *testing.T) {
	_, _, _, _, _, p := newPublicationFixture(t)
	responses := independentPublisherResponses(t, false)
	a := responses[1]
	addr, _ := netip.ParseAddr("192.0.2.7")
	e := publisherDNSExpectation{id: 0x1234, kind: 1, name: "host.home.arpa.", direct: true, ttl: 60, addresses: []netip.Addr{addr}}
	if verifyPublisherDNS(a, e) != nil {
		t.Fatal("independent A refused")
	}
	for _, bad := range []string{"id", "address", "aa", "tc", "question", "pointer", "count", "trailing"} {
		wire := bytes.Clone(a)
		switch bad {
		case "id":
			wire[1] ^= 1
		case "address":
			wire[len(wire)-1] ^= 1
		case "aa":
			wire[2] &= ^byte(4)
		case "tc":
			wire[2] |= 2
		case "question":
			wire[14] = 'x'
		case "pointer":
			wire[33] = 0x20
		case "count":
			wire[7] = 2
		case "trailing":
			wire = append(wire, 0)
		}
		if verifyPublisherDNS(wire, e) == nil {
			t.Fatal("bad DNS accepted", bad)
		}
	}
	soa := responses[0]
	se := publisherDNSExpectation{id: 0x1235, kind: 6, name: p.Zone, direct: true, ttl: 60, policy: p, serial: 42}
	if verifyPublisherDNS(soa, se) != nil {
		t.Fatal("independent SOA refused")
	}
	se.serial = 43
	if verifyPublisherDNS(soa, se) == nil {
		t.Fatal("wrong serial accepted")
	}
	tcp := responses[3]
	e.tcp = true
	if verifyPublisherDNS(tcp, e) != nil {
		t.Fatal("TCP independent refused")
	}
	short := bytes.Clone(tcp)
	short[1]--
	if verifyPublisherDNS(short, e) == nil {
		t.Fatal("bad TCP framing accepted")
	}
}
func TestPublisherReplacementAndCounterLimits(t *testing.T) {
	_, _, _, _, _, p := newPublicationFixture(t)
	before, _ := records.ParseDraft([]byte(reviewCandidate))
	after, _ := records.ParseDraft([]byte(strings.Replace(reviewCandidate, "192.0.2.7", "192.0.2.8", 1)))
	if _, err := publisherDelta(p, before, after); err != nil {
		t.Fatal("same-owner address replacement", err)
	}
	for _, candidate := range []string{strings.Replace(reviewCandidate, "\"ttl\":60", "\"ttl\":61", 1), strings.Replace(reviewCandidate, "\"id\":\"host\"", "\"id\":\"other\"", 1)} {
		next, _ := records.ParseDraft([]byte(candidate))
		if _, err := publisherDelta(p, before, next); err == nil {
			t.Fatal("replacement changed identity/TTL")
		}
	}
	s := &publisherState{Phase: "Busy", MaxGeneration: 7, ReservedSerial: 41}
	if !publisherCanReserve(s, 9) || publisherCanReserve(s, math.MaxUint64) || publisherCanReserve(s, 7) {
		t.Fatal("generation fencing")
	}
	s.ReservedSerial = math.MaxUint32
	if publisherCanReserve(s, 9) {
		t.Fatal("serial wrapped")
	}
	cp, err := ownercheckpoint.Parse(reviewCheckpoint(reviewPolicy, math.MaxUint64-1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ownercheckpoint.StageIntent(cp, &records.Draft{}, "lan"); err == nil {
		t.Fatal("zero draft accepted")
	}
	if _, err = ownercheckpoint.StageIntent(cp, after, "lan"); err != ownercheckpoint.ErrExhausted {
		t.Fatal("no room for completion")
	}
}

func TestPublisherUnknownFinalReaderCloseRetainsBothLocks(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(strconv.FormatBool(mismatch), func(t *testing.T) {
			mf, rf, b, m, ctx, p := newPublicationFixture(t)
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx, onTerminal: func() { mf.fault = "nonlock-close"; mf.corruptRead = mismatch }}
			defer l.finish(t)
			n := &fixturePublisherNative{responses: independentPublisherResponses(t, false)}
			if runPublisher(rf, mf, l, n) == nil {
				t.Fatal("unknown final reader close succeeded")
			}
			root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			if err != nil || root.Phase != "Observed" || len(rf.held) != 1 || len(mf.held) != 1 || rf.calls["close:"+publisherNames()[7]] != 0 {
				t.Fatal("unknown close lost lifetime or sealed Clean", err)
			}
			if mf.calls["close:"+ownerNames()[8]] < 1 {
				t.Fatal("fault not exercised")
			}
		})
	}
}

func TestPublisherSurvivingRootFloorRejectsOldReadyFrame(t *testing.T) {
	mf, rf, _, _, _, p := newPublicationFixture(t)
	old, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
	if err != nil {
		t.Fatal(err)
	}
	s := &publisherState{Catalog: old.IntendedCatalog(), MaxGeneration: 7, ManagementGeneration: 8, ManagementHash: strings.Repeat("a", 64)}
	if publisherBaselineCheckpoint(old, s) {
		t.Fatal("root-surviving generation floor lowered")
	}
	s.ManagementGeneration = 7
	if publisherBaselineCheckpoint(old, s) {
		t.Fatal("same generation changed frame")
	}
	s.ManagementHash = publisherDigest(old.Export())
	if !publisherBaselineCheckpoint(old, s) {
		t.Fatal("exact baseline refused")
	}
	// Partial enrollment must never silently restore the seed-only profile.
	if p.UID == 0 || len(rf.held) != 0 {
		t.Fatal("fixture role/ownership")
	}
}

func TestPublisherRevocationAfterHandoffDrainsOneOperation(t *testing.T) {
	mf, rf, b, m, ctx, _ := newPublicationFixture(t)
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
	defer l.finish(t)
	n := &fixturePublisherNative{responses: independentPublisherResponses(t, false), onApply: func() { revokeFixtureSessions(m) }}
	if err := runPublisher(rf, mf, l, n); err != nil || n.calls != 1 || !l.cell.cleanupKnown() {
		t.Fatal("admitted operation did not drain exactly once", err)
	}
}
func TestPublisherReservationDurabilityFailureNeverDispatches(t *testing.T) {
	for _, fault := range []string{"short-write", "directory-sync"} {
		t.Run(fault, func(t *testing.T) {
			mf, rf, b, m, ctx, p := newPublicationFixture(t)
			rf.reservationFault = fault
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
			defer l.finish(t)
			n := &fixturePublisherNative{}
			if runPublisher(rf, mf, l, n) == nil || n.calls != 0 {
				t.Fatal("uncertain reservation dispatched")
			}
			for _, pipe := range l.pipes {
				_ = pipe.Close()
			}
			_ = l.terminal(false)
			cp, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
			if err != nil || cp.Summary().Generation != 9 || cp.Summary().Phase != ownercheckpoint.Pending {
				t.Fatal("lost actual pending", err)
			}
			root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			if err != nil || root.Phase != "Busy" || len(rf.held) != 1 {
				t.Fatal("uncertain reservation reset/lock refunded", err)
			}
		})
	}
}
func TestPublisherCompletionFailureRetainsObservedAndIntent(t *testing.T) {
	mf, rf, b, m, ctx, p := newPublicationFixture(t)
	mf.completionFault = "short-write"
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
	defer l.finish(t)
	n := &fixturePublisherNative{responses: independentPublisherResponses(t, false)}
	if runPublisher(rf, mf, l, n) == nil {
		t.Fatal("incomplete M acknowledgement sealed")
	}
	_ = l.terminal(false)
	cp, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
	if err != nil || cp.Summary().Generation != 9 || cp.Summary().Phase != ownercheckpoint.Pending {
		t.Fatal("pending not retained", err)
	}
	root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil || root.Phase != "Observed" || len(rf.held) != 1 {
		t.Fatal("completion failure sealed/refunded", err)
	}
}

func TestPublisherPairUsesActualGenerationAndNoApplyStartupAdvance(t *testing.T) {
	for _, startupOnly := range []bool{false, true} {
		t.Run(strconv.FormatBool(startupOnly), func(t *testing.T) {
			mf, rf, b, m, ctx, p := newPublicationFixture(t)
			// These are freshly created synthetic inputs, never historical/user state.
			if err := os.WriteFile(mf.path(ownerNames()[8]), reviewCheckpoint(reviewPolicy, 11, 1), 0o600); err != nil {
				t.Fatal(err)
			}
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx, startupOnly: startupOnly}
			defer l.finish(t)
			n := &fixturePublisherNative{responses: independentPublisherResponses(t, false)}
			if err := runPublisher(rf, mf, l, n); err != nil {
				t.Fatal("nondefault baseline failed", err)
			}
			root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			generation, ack, calls := uint64(14), uint64(13), 1
			if startupOnly {
				generation, ack, calls = 12, 0, 0
			}
			if err != nil || root.Phase != "Clean" || root.ManagementGeneration != generation || root.AckGeneration != ack || n.calls != calls {
				t.Fatal("pair generation or NoApply advance", err)
			}
		})
	}
}
func TestPublisherExhaustionRefusesBeforeBusy(t *testing.T) {
	mf, rf, b, m, ctx, _ := newPublicationFixture(t)
	if err := os.WriteFile(mf.path(ownerNames()[8]), reviewCheckpoint(reviewPolicy, math.MaxUint64-2, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(mustRead(t, rf.path(publisherNames()[8])))
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
	n := &fixturePublisherNative{}
	if runPublisher(rf, mf, l, n) == nil || l.done != nil || n.calls != 0 || !bytes.Equal(before, mustRead(t, rf.path(publisherNames()[8]))) || len(rf.held) != 0 || len(mf.held) != 0 {
		t.Fatal("exhaustion changed Busy/launched/refunded unknown lifetime")
	}
}

// Cancellation of input eligibility cannot retract the existing transaction
// once it has been handed off. All native actions here are intercepted fixtures.
func TestPairedCommandCancellationAfterTransactionHandoffDrains(t *testing.T) {
	for _, point := range []string{"pending", "native"} {
		t.Run(point, func(t *testing.T) {
			mf, rf, b, m, identity, policy := newPublicationFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			launcher := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: identity, commandContext: ctx}
			defer launcher.finish(t)
			native := &fixturePublisherNative{responses: independentPublisherResponses(t, false)}
			if point == "pending" {
				mf.onPending = cancel
			} else {
				native.onApply = cancel
			}
			if err := runPublisher(rf, mf, launcher, native); err != nil {
				t.Fatal("canceled eligibility interrupted handed-off transaction", err)
			}
			state, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), policy, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			if err != nil || ctx.Err() == nil || state.Phase != "Clean" || state.AckGeneration != 9 || native.calls != 1 || !launcher.joined || launcher.childResult != nil || !launcher.cell.cleanupKnown() || len(rf.held) != 0 || len(mf.held) != 0 {
				t.Fatal("handed-off publication did not complete and retire", err)
			}
		})
	}
}

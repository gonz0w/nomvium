// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"strconv"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

// RunPublisher is the installed one-shot source entrypoint. There is no native
// qualification constructor yet: refuse BEFORE opening a writer, launching a
// child, querying DNS or modifying intent. No flag/configuration can bypass it.
func RunPublisher(context.Context, io.Reader, io.Writer) error { return ErrNativeQualification }

func parsePublisherCatalog(in []byte) (*records.Draft, error) {
	d, err := records.ParseDraft(in)
	if err != nil || !bytes.Equal(in, d.Export()) {
		return nil, ErrInput
	}
	return d, nil
}

// publisherLaunch is implemented only by the qualified owned-process adapter
// (currently unavailable) or package-private synthetic tests. EOF, PID strings,
// stop requests and lock availability never implement terminal proof.
type publisherLaunch interface {
	admission() error
	start(publisherBinding, *publisherStore) (io.ReadWriter, error)
	terminal(noApply bool) error
}
type publisherNative interface {
	admission() error
	apply(publisherNativePlan) (publisherNativeObservation, error)
	terminal() error
}
type publisherCommand struct {
	executable string
	arguments  []string
}
type publisherNativePlan struct {
	reservation *publisherStore
	policy      *publisherPolicy
	zone        []byte
	serial      uint32
	changedName string
	attempt     string
	commands    [3]publisherCommand
}
type publisherNativeObservation struct {
	// The qualified adapter must bind exact installed file readback and a distinct
	// queued-reload settlement predicate. Queries alone cannot populate settlement.
	file       []byte
	settlement [32]byte
	// 16 ordered responses: direct/resolver x v4/v6 x UDP/TCP x SOA/A.
	responses [][]byte
}

func publisherPlan(root *publisherStore, zone []byte, serial uint32, name string) publisherNativePlan {
	p := root.policy
	// Nonsecret binding to this actual durable reservation; never an independent
	// replay/caller capability or an unannounced VM rollback detector.
	s := root.state
	tuple, _ := json.Marshal(struct {
		Incarnation string `json:"incarnation"`
		Policy      string `json:"policy"`
		Epoch       uint64 `json:"epoch"`
		Generation  uint64 `json:"generation"`
		Serial      uint32 `json:"serial"`
		Hash        string `json:"hash"`
	}{s.Incarnation, s.Policy, s.Epoch, s.PendingGeneration, s.PendingSerial, s.PendingZoneHash})
	attempt := publisherDigest(append([]byte("nomvium-nsd-attempt-v1\n"), tuple...))
	return publisherNativePlan{reservation: root, policy: p, zone: bytes.Clone(zone), serial: serial, changedName: name, attempt: attempt, commands: [3]publisherCommand{
		{"/usr/local/sbin/nsd-checkzone", []string{p.Zone, p.ZoneFile + ".next"}},
		{"/usr/local/sbin/nsd-control", []string{"-c", p.NSDConfig, "nomvium_begin", p.Zone, strconv.FormatUint(uint64(serial), 10), publisherDigest(zone), attempt}},
		{"/usr/local/sbin/unbound-control", []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}},
	}}
}
func publisherObserve(p *publisherPolicy, plan publisherNativePlan, o publisherNativeObservation, target []byte) (string, error) {
	if !bytes.Equal(o.file, plan.zone) || o.settlement == ([32]byte{}) || len(o.responses) != 16 {
		return "", ErrUnavailable
	}
	addresses, ttl, err := publisherExpectedAddresses(p, target, plan.changedName)
	if err != nil {
		return "", err
	}
	i := 0
	for _, direct := range []bool{true, false} {
		for range 2 {
			for _, tcp := range []bool{false, true} {
				for _, kind := range []uint16{6, 1} {
					e := publisherDNSExpectation{id: 0x1235, kind: kind, name: p.Zone, direct: direct, tcp: tcp, ttl: p.TTL, policy: p, serial: plan.serial}
					if kind == 1 {
						e.id = 0x1234
						e.name = plan.changedName
						e.ttl = ttl
						e.addresses = addresses
					}
					if verifyPublisherDNS(o.responses[i], e) != nil {
						return "", ErrUnavailable
					}
					i++
				}
			}
		}
	}
	return publisherObservationDigest(plan.zone, o.settlement, o.responses), nil
}

// readManagement checks actual protected files. During dispatch P already owns
// the exact M lifetime by its qualified launch; sealing additionally locks M's
// permanent lock after actual child/helper termination and reads it exclusively.
func publisherReadManagement(f ownerFiles, p *publisherPolicy, exclusive bool) (*recordStore, *ownercheckpoint.Checkpoint, error) {
	s := &recordStore{files: f, uid: p.UID}
	for i := range s.held {
		s.held[i] = -1
	}
	fail := func() (*recordStore, *ownercheckpoint.Checkpoint, error) { return s, nil, ErrUnavailable }
	for i := range s.held {
		if !exclusive && i == 7 {
			continue
		}
		if s.openNode(i) != nil {
			return fail()
		}
	}
	if !s.nextAbsent() || !s.consistent(false) {
		return fail()
	}
	policyBytes, err := s.readNode(3, 8192)
	if err != nil || publisherDigest(policyBytes) != p.ManagementPolicy {
		return fail()
	}
	op, err := parseOwnerPolicy(policyBytes)
	if err != nil || op.incarnation != p.Incarnation || op.principal != p.Principal || op.reference != p.Reference {
		return fail()
	}
	frame, err := s.readNode(8, publisherStateLimit)
	if err != nil || !s.consistent(false) {
		return fail()
	}
	cp, err := ownercheckpoint.Parse(frame)
	if err != nil || cp.Summary().Incarnation != p.Incarnation || hexReceipt(cp.Summary().PolicyDigest) != p.ManagementPolicy {
		return fail()
	}
	s.staged = frame
	return s, cp, nil
}
func publisherCloseManagement(s *recordStore) bool {
	if s == nil {
		return false
	}
	ok := s.closeStartup()
	s.closeLock()
	return ok && !s.uncertain && s.held[7] < 0
}

// runPublisher performs the reusable real transaction. All constructors are
// private. Production must first supply qualified owned launch/native adapters;
// tests fake only these I/O boundaries and use actual stores/Manager/protocol.
func runPublisher(f, managementFiles ownerFiles, launch publisherLaunch, native publisherNative) (result error) {
	if launch == nil || native == nil || launch.admission() != nil || native.admission() != nil {
		return ErrNativeQualification
	}
	root, err := openPublisherStore(f, true)
	return runPublisherHeld(root, err, managementFiles, launch, native)
}

// The installed factory passes its ONE already-open actual writer here. Never
// reopen native.lock after binding policy/profile/adapters to a retained store.
func runPublisherHeld(root *publisherStore, startupErr error, managementFiles ownerFiles, launch publisherLaunch, native publisherNative) (result error) {
	if root == nil || root.disk == nil {
		return ErrUnavailable
	}
	started, terminalKnown := false, false
	defer func() {
		if started && result != nil && !terminalKnown {
			if cleanup, ok := native.(interface{ cleanupFailed() }); ok {
				cleanup.cleanupFailed()
			}
			if cleanup, ok := launch.(interface{ cleanupFailed() }); ok {
				cleanup.cleanupFailed()
			}
		}
		if !root.closeInputs() {
			result = ErrUnavailable
		}
		if !started || terminalKnown {
			root.disk.closeLock()
			if root.disk.uncertain || root.disk.held[7] >= 0 {
				result = ErrUnavailable
			}
		}
		// An uncertain started child retains the known native lock: no timeout
		// or early error may refund that reservation.
	}()
	if startupErr != nil || launch == nil || native == nil || launch.admission() != nil || native.admission() != nil || !root.closeInputs() {
		return ErrUnavailable
	}
	s := *root.state
	if s.Phase != "Clean" || s.Epoch == math.MaxUint64 {
		return ErrUnavailable
	}
	// Freeze the actual exclusive M frame before exposing Busy. This root-held
	// floor/hash survives the pair; NoApply cannot lower it or manufacture a new
	// baseline from an older matching catalog/ack. Keep M locked until Busy is durable.
	ms, cp, err := publisherReadManagement(managementFiles, root.policy, true)
	if err != nil || !publisherBaselineCheckpoint(cp, &s) || cp.Summary().Generation > math.MaxUint64-3 {
		publisherCloseManagementForRoot(root, ms)
		return ErrUnavailable
	}
	s.Phase = "Busy"
	s.Epoch++
	s.ManagementGeneration = cp.Summary().Generation
	s.ManagementHash = publisherDigest(ms.staged)
	err = root.put(s)
	if !publisherCloseManagementForRoot(root, ms) {
		err = ErrUnavailable
	}
	if err != nil {
		return ErrUnavailable
	}
	binding := publisherBinding{s.Epoch, s.Policy, s.Incarnation, revisionOf(s.Catalog)}
	started = true // Even a failed launch call can have an uncertain child.
	pair, err := launch.start(binding, root)
	if err != nil {
		return ErrUnavailable
	}
	hello := publisherMessage{Version: 1, Kind: "Hello", Epoch: s.Epoch, Incarnation: s.Incarnation, Policy: s.Policy, Base: binding.base}
	if publisherWrite(pair, hello) != nil {
		return ErrUnavailable
	}
	m, err := publisherRead(pair)
	if err != nil || !publisherPairMatches(m, &s) {
		return ErrUnavailable
	}
	if m.Kind == "NoApply" {
		err = publisherNoApply(root, managementFiles, launch, native)
		terminalKnown = err == nil
		return err
	}
	if m.Kind != "Apply" || !publisherCanReserve(&s, m.Generation) || m.Generation != s.ManagementGeneration+2 || m.Base != binding.base {
		return ErrUnavailable
	}
	expectedAck := ""
	if s.AckGeneration > 0 {
		expectedAck = revisionOf(s.Catalog)
	}
	if m.Ack != expectedAck {
		return ErrUnavailable
	}
	before, err := parsePublisherCatalog(s.Catalog)
	if err != nil {
		return ErrUnavailable
	}
	candidate, err := parsePublisherCatalog(m.Candidate)
	if err != nil {
		return ErrUnavailable
	}
	changed, err := publisherDelta(root.policy, before, candidate)
	if err != nil {
		return ErrUnavailable
	}
	ms, cp, err = publisherReadManagement(managementFiles, root.policy, false)
	matches := err == nil && cp.Summary().Phase == ownercheckpoint.Pending && cp.Summary().Generation == m.Generation && cp.Summary().PendingGeneration == m.Generation && cp.Summary().PendingIntendedRevision == m.Target && cp.Summary().PendingBaseRevision == expectedAck && len(cp.Summary().PendingZones) == 1 && cp.Summary().PendingZones[0] == root.policy.ZoneID && bytes.Equal(cp.IntendedCatalog(), m.Candidate)
	if !publisherCloseManagementForRoot(root, ms) || !matches {
		return ErrUnavailable
	}
	s.MaxGeneration = m.Generation
	s.ReservedSerial++
	s.Pending = bytes.Clone(m.Candidate)
	s.PendingGeneration = m.Generation
	s.PendingSerial = s.ReservedSerial
	zone, err := publisherZone(root.policy, candidate, s.PendingSerial)
	if err != nil {
		return ErrUnavailable
	}
	s.PendingZoneHash = publisherDigest(zone)
	if root.put(s) != nil {
		return ErrUnavailable
	} // Durable reservation before ANY native effect.
	plan := publisherPlan(root, zone, s.PendingSerial, changed.Name)
	observation, err := native.apply(plan)
	if err != nil {
		return ErrUnavailable
	}
	receipt, err := publisherObserve(root.policy, plan, observation, m.Candidate)
	if err != nil {
		return ErrUnavailable
	}
	s.Phase = "Observed"
	s.PendingReceipt = receipt
	if root.put(s) != nil {
		return ErrUnavailable
	}
	reply := publisherMessage{Version: 1, Kind: "Observed", Epoch: s.Epoch, Incarnation: s.Incarnation, Policy: s.Policy, Generation: m.Generation, Target: m.Target, Serial: s.PendingSerial, Receipt: receipt}
	if publisherWrite(pair, reply) != nil {
		return ErrUnavailable
	}
	complete, err := publisherRead(pair)
	if err != nil || !publisherPairMatches(complete, &s) || complete.Kind != "Complete" || complete.Generation != m.Generation+1 || m.Generation == math.MaxUint64 {
		return ErrUnavailable
	}
	// Stop/EOF is never terminal proof; reservations remain until both owned
	// adapters prove exact termination. Acquire M exclusively only afterward.
	if launch.terminal(false) != nil || native.terminal() != nil {
		return ErrUnavailable
	}
	terminalKnown = true
	ms, cp, err = publisherReadManagement(managementFiles, root.policy, true)
	matches = err == nil && cp.Summary().Phase == ownercheckpoint.Ready && cp.Summary().Generation == complete.Generation && publisherDigest(ms.staged) == complete.Checkpoint && cp.Summary().HasAck && cp.Summary().AckGeneration == m.Generation && cp.Summary().AckRevision == m.Target && hexReceipt(cp.Summary().AckReceiptDigest) == receipt && bytes.Equal(cp.IntendedCatalog(), m.Candidate)
	if !matches {
		publisherCloseManagementForRoot(root, ms)
		return ErrUnavailable
	}
	// Close all M reader descriptors before Clean; only the deliberate exclusive
	// lifetime lock remains through the seal. A nonlock close error retains both
	// known lifetimes and never publishes a Clean journal.
	if !ms.closeStartup() {
		root.disk.uncertain = true
		return ErrUnavailable
	}
	// Hold M's actual lock THROUGH the durable root seal.
	s.Phase = "Clean"
	s.Catalog = bytes.Clone(s.Pending)
	s.Serial = s.PendingSerial
	s.ZoneHash = s.PendingZoneHash
	s.AckGeneration = s.PendingGeneration
	s.AckReceipt = s.PendingReceipt
	s.Pending = nil
	s.PendingGeneration = 0
	s.PendingSerial = 0
	s.PendingZoneHash = ""
	s.PendingReceipt = ""
	s.ManagementGeneration = complete.Generation
	s.ManagementHash = complete.Checkpoint
	err = root.put(s)
	if !publisherCloseManagementForRoot(root, ms) {
		err = ErrUnavailable
	}
	if err != nil {
		return err
	}
	// This is a sealed transaction, NOT foreground success: only the qualified
	// external invocation owner can prove P's own termination and deliver success.
	return nil
}
func publisherNoApply(root *publisherStore, f ownerFiles, l publisherLaunch, n publisherNative) error {
	if l.terminal(true) != nil || n.terminal() != nil {
		return ErrUnavailable
	}
	ms, cp, err := publisherReadManagement(f, root.policy, true)
	if err != nil || !publisherBaselineCheckpoint(cp, root.state) || cp.Summary().Generation > root.state.ManagementGeneration+1 {
		publisherCloseManagementForRoot(root, ms)
		return ErrUnavailable
	}
	if !ms.closeStartup() {
		root.disk.uncertain = true
		return ErrUnavailable
	}
	s := *root.state
	s.Phase = "Clean"
	s.ManagementGeneration = cp.Summary().Generation
	s.ManagementHash = publisherDigest(ms.staged)
	err = root.put(s)
	if !publisherCloseManagementForRoot(root, ms) {
		err = ErrUnavailable
	}
	return err
}

// applyPaired can only be reached by a privately launched M. It reuses the real
// auth budget/owner worker, commits Pending before handoff and becomes
// completion-only before any response. No HTTP handler invokes this path.
func (o *RecordOwner) applyPaired(ctx *Context, expected records.AuthorityStamp, candidate *records.Draft, b publisherBinding, pair io.ReadWriter) error {
	held, err := o.begin(ctx)
	if err != nil {
		return err
	}
	defer o.release(held)
	c := o.cell
	if _, err = c.authority.ReviewManualChange(ctx.Principal(), expected, candidate, candidate.Revision()); err != nil {
		return err
	}
	// Independently read the protected pairing; a parsed Hello is not authority.
	root, err := openPublisherStore(c.store.files, false)
	if root == nil {
		return ErrUnavailable
	}
	if !root.closeInputs() {
		c.store.uncertain = true
		err = ErrUnavailable
	}
	if err != nil || !b.matches(root.state) || expected.Incarnation != b.incarnation || expected.Revision != b.base {
		return ErrUnavailable
	}
	if _, err = publisherDelta(root.policy, c.current, candidate); err != nil {
		return err
	}
	cp, err := ownercheckpoint.StageIntent(c.checkpoint, candidate, root.policy.ZoneID)
	if err != nil {
		return err
	}
	if err = o.admit(ctx); err != nil {
		return err
	}
	if err = c.store.replaceHeld(c.checkpoint.Export(), cp.Export()); err != nil {
		c.retire()
		return ErrUnavailable
	}
	c.mu.Lock()
	c.checkpoint = cp
	// Distinct POST-COMMIT authorization. Before this point logout/retirement
	// leaves durable Pending with no send. After it this one admitted send drains.
	err = c.manager.Admit(ctx, false)
	if c.retired || !c.active {
		err = ErrUnavailable
	}
	c.active = false // Completion-only. Never serve Current/Review on Pending.
	c.mu.Unlock()
	if err != nil {
		return err
	}
	meta := cp.Summary()
	apply := publisherMessage{Version: 1, Kind: "Apply", Epoch: b.epoch, Incarnation: b.incarnation, Policy: b.policy, Generation: meta.Generation, Base: expected.Revision, Ack: meta.AckRevision, Target: candidate.Revision(), Candidate: candidate.Export()}
	if publisherWrite(pair, apply) != nil {
		return ErrUnavailable
	}
	observed, err := publisherRead(pair)
	if err != nil || !publisherPairMatches(observed, root.state) || observed.Kind != "Observed" || observed.Generation != meta.Generation || observed.Target != candidate.Revision() {
		return ErrUnavailable
	}
	proof, e := openPublisherStore(c.store.files, false)
	if proof == nil {
		return ErrUnavailable
	}
	if !proof.closeInputs() {
		c.store.uncertain = true
		e = ErrUnavailable
	}
	if e != nil || proof.state.Phase != "Observed" || !publisherPairMatches(observed, proof.state) || proof.state.PendingGeneration != meta.Generation || !bytes.Equal(proof.state.Pending, candidate.Export()) || proof.state.PendingReceipt != observed.Receipt || proof.state.PendingSerial != observed.Serial {
		return ErrUnavailable
	}
	raw, err := hex.DecodeString(observed.Receipt)
	if err != nil || len(raw) != 32 {
		return ErrUnavailable
	}
	var receipt [32]byte
	copy(receipt[:], raw)
	complete, err := ownercheckpoint.StageCompletion(cp, receipt)
	if err != nil {
		return err
	}
	if c.store.replaceHeld(cp.Export(), complete.Export()) != nil {
		return ErrUnavailable
	}
	c.mu.Lock()
	c.checkpoint = complete
	c.mu.Unlock()
	reply := publisherMessage{Version: 1, Kind: "Complete", Epoch: b.epoch, Incarnation: b.incarnation, Policy: b.policy, Generation: complete.Summary().Generation, Checkpoint: publisherDigest(complete.Export())}
	return publisherWrite(pair, reply) // Caller logs out/retires before terminal proof.
}

// runPairedRecordCLI is the connected child path. The launch owner supplies its
// exact private binding/channel and inherited credential input; no credential
// bytes are sent to P. Bad authentication sends only NoApply before owner start.
func runPairedRecordCLI(b *Bootstrap, cell *recordOwnerCell, files ownerFiles, input io.Reader, candidate []byte, pair io.ReadWriter, binding publisherBinding) error {
	return runPairedRecordInput(b, cell, files, input, func() ([]byte, error) { return candidate, nil }, pair, binding)
}

func runPairedRecordStream(b *Bootstrap, cell *recordOwnerCell, files ownerFiles, input io.Reader, pair io.ReadWriter, binding publisherBinding) error {
	return runPairedRecordInput(b, cell, files, input, func() ([]byte, error) {
		data := make([]byte, 0, 4096)
		var chunk [1024]byte
		for len(data) <= 65536 {
			size := 65537 - len(data)
			if size > len(chunk) {
				size = len(chunk)
			}
			n, err := input.Read(chunk[:size])
			if n < 0 || n > size || n == 0 && err == nil {
				return nil, ErrInput
			}
			data = append(data, chunk[:n]...)
			if err == io.EOF {
				if len(data) == 0 || len(data) > 65536 {
					return nil, ErrInput
				}
				return data, nil
			}
			if err != nil {
				return nil, ErrInput
			}
		}
		return nil, ErrInput
	}, pair, binding)
}

// Installed child admission still requires native parent/descriptor/profile
// qualification. Refuse before bootstrap/secret reads until that factory exists.
func RunPublisherManagement(context.Context, io.Reader) error { return ErrNativeQualification }

func runPairedRecordInput(b *Bootstrap, cell *recordOwnerCell, files ownerFiles, input io.Reader, candidate func() ([]byte, error), pair io.ReadWriter, binding publisherBinding) (result error) {
	if b.Authentication() == nil || cell == nil || files == nil || pair == nil || candidate == nil {
		return ErrUnavailable
	}
	hello, err := publisherRead(pair)
	if err != nil || hello.Kind != "Hello" || hello.Epoch != binding.epoch || hello.Policy != binding.policy || hello.Incarnation != binding.incarnation || hello.Base != binding.base {
		return ErrUnavailable
	}
	noApply := func() error {
		return publisherWrite(pair, publisherMessage{Version: 1, Kind: "NoApply", Epoch: binding.epoch, Incarnation: binding.incarnation, Policy: binding.policy})
	}
	secret, err := readCLISecret(input)
	if err != nil {
		if noApply() != nil {
			return ErrUnavailable
		}
		return ErrCLIUnavailable
	}
	m := b.Authentication()
	session, err := m.Login(CLI, secret, nil)
	if err != nil {
		if noApply() != nil {
			return ErrUnavailable
		}
		return ErrCLIUnavailable
	}
	identity := session.Context()
	defer func() {
		// An already revoked/expired session is not a resource owner. Actual unknown
		// file/lifetime cleanup still refuses a positive child completion.
		_ = m.Logout(identity)
		cell.retire()
		if !cell.cleanupKnown() {
			result = ErrCLILogoutUnknown
		}
	}()
	data, err := candidate()
	var draft *records.Draft
	if err == nil {
		draft, err = records.ParseDraft(data)
	}
	if err != nil {
		if noApply() != nil {
			return ErrUnavailable
		}
		return ErrCLIUnavailable
	}
	owner, err := cell.startBound(b, files, "openbsd", &binding)
	if err != nil {
		return err
	}
	_, stamp, err := owner.Current(identity)
	if err != nil {
		return err
	}
	return owner.applyPaired(identity, stamp, draft, binding, pair)
}

func publisherBaselineCheckpoint(cp *ownercheckpoint.Checkpoint, s *publisherState) bool {
	if cp == nil || s == nil {
		return false
	}
	m := cp.Summary()
	if m.Phase != ownercheckpoint.Ready || m.HasPending || m.Generation < s.MaxGeneration || !bytes.Equal(cp.IntendedCatalog(), s.Catalog) {
		return false
	}
	if m.Generation < s.ManagementGeneration || m.Generation == s.ManagementGeneration && publisherDigest(cp.Export()) != s.ManagementHash {
		return false
	}
	if s.AckGeneration == 0 {
		return !m.HasAck
	}
	return m.HasAck && m.AckGeneration == s.AckGeneration && m.AckRevision == revisionOf(s.Catalog) && hexReceipt(m.AckReceiptDigest) == s.AckReceipt
}

func publisherCloseManagementForRoot(root *publisherStore, s *recordStore) bool {
	ok := publisherCloseManagement(s)
	if !ok && root != nil && root.disk != nil {
		root.disk.uncertain = true
	}
	return ok
}

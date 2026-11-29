// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"sync/atomic"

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
		{"/usr/sbin/unbound-control", []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}},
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
	_, err = runPublisherHeld(root, err, managementFiles, launch, native)
	return err
}

// The installed factory passes its ONE already-open actual writer here. Never
// reopen native.lock after binding policy/profile/adapters to a retained store.
func runPublisherHeld(root *publisherStore, startupErr error, managementFiles ownerFiles, launch publisherLaunch, native publisherNative) (outcome *publisherOutcome, result error) {
	if root == nil || root.disk == nil {
		return nil, ErrUnavailable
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
		if result != nil {
			outcome = nil
			return
		}
		// A branch candidate is not an outcome until every deferred reader/lock
		// cleanup has succeeded. Bind the exact frame already committed/read back,
		// rather than inferring an apply from Clean or historical ACK fields.
		if outcome == nil || root.state == nil || root.state.Phase != "Clean" ||
			!bytes.Equal(root.disk.staged, publisherStateBytes(root.state)) {
			outcome, result = nil, ErrUnavailable
			return
		}
		outcome.record.epoch = root.state.Epoch
		outcome.record.policy = root.state.Policy
		outcome.record.incarnation = root.state.Incarnation
		outcome.record.checkpoint = publisherDigest(root.disk.staged)
		if _, err := outcome.record.bytes(); err != nil {
			outcome, result = nil, ErrUnavailable
			return
		}
		outcome.delivery = new(atomic.Bool)
	}()
	if startupErr != nil || launch == nil || native == nil || launch.admission() != nil || native.admission() != nil || !root.closeInputs() {
		return nil, ErrUnavailable
	}
	s := *root.state
	if s.Phase != "Clean" || s.Epoch == math.MaxUint64 {
		return nil, ErrUnavailable
	}
	// Freeze the actual exclusive M frame before exposing Busy. This root-held
	// floor/hash survives the pair; NoApply cannot lower it or manufacture a new
	// baseline from an older matching catalog/ack. Keep M locked until Busy is durable.
	ms, cp, err := publisherReadManagement(managementFiles, root.policy, true)
	if err != nil || !publisherBaselineCheckpoint(cp, &s) || cp.Summary().Generation > math.MaxUint64-3 {
		publisherCloseManagementForRoot(root, ms)
		return nil, ErrUnavailable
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
		return nil, ErrUnavailable
	}
	binding := publisherBinding{s.Epoch, s.Policy, s.Incarnation, revisionOf(s.Catalog)}
	started = true // Even a failed launch call can have an uncertain child.
	pair, err := launch.start(binding, root)
	if err != nil {
		return nil, ErrUnavailable
	}
	hello := publisherMessage{Version: 1, Kind: "Hello", Epoch: s.Epoch, Incarnation: s.Incarnation, Policy: s.Policy, Base: binding.base}
	if publisherWrite(pair, hello) != nil {
		return nil, ErrUnavailable
	}
	m, err := publisherRead(pair)
	if err != nil || !publisherPairMatches(m, &s) {
		return nil, ErrUnavailable
	}
	if m.Kind == "NoApply" {
		err = publisherNoApply(root, managementFiles, launch, native)
		terminalKnown = err == nil
		if err != nil {
			return nil, err
		}
		return &publisherOutcome{record: publisherOutcomeRecord{kind: "NoApply"}, stamp: &publisherNoApplyStamp}, nil
	}
	if m.Kind != "Apply" || !publisherCanReserve(&s, m.Generation) || m.Generation != s.ManagementGeneration+2 || m.Base != binding.base {
		return nil, ErrUnavailable
	}
	expectedAck := ""
	if s.AckGeneration > 0 {
		expectedAck = revisionOf(s.Catalog)
	}
	if m.Ack != expectedAck {
		return nil, ErrUnavailable
	}
	before, err := parsePublisherCatalog(s.Catalog)
	if err != nil {
		return nil, ErrUnavailable
	}
	candidate, err := parsePublisherCatalog(m.Candidate)
	if err != nil {
		return nil, ErrUnavailable
	}
	changed, err := publisherDelta(root.policy, before, candidate)
	if err != nil {
		return nil, ErrUnavailable
	}
	ms, cp, err = publisherReadManagement(managementFiles, root.policy, false)
	matches := err == nil && cp.Summary().Phase == ownercheckpoint.Pending && cp.Summary().Generation == m.Generation && cp.Summary().PendingGeneration == m.Generation && cp.Summary().PendingIntendedRevision == m.Target && cp.Summary().PendingBaseRevision == expectedAck && len(cp.Summary().PendingZones) == 1 && cp.Summary().PendingZones[0] == root.policy.ZoneID && bytes.Equal(cp.IntendedCatalog(), m.Candidate)
	if !publisherCloseManagementForRoot(root, ms) || !matches {
		return nil, ErrUnavailable
	}
	s.MaxGeneration = m.Generation
	s.ReservedSerial++
	s.Pending = bytes.Clone(m.Candidate)
	s.PendingGeneration = m.Generation
	s.PendingSerial = s.ReservedSerial
	zone, err := publisherZone(root.policy, candidate, s.PendingSerial)
	if err != nil {
		return nil, ErrUnavailable
	}
	s.PendingZoneHash = publisherDigest(zone)
	if root.put(s) != nil {
		return nil, ErrUnavailable
	} // Durable reservation before ANY native effect.
	plan := publisherPlan(root, zone, s.PendingSerial, changed.Name)
	observation, err := native.apply(plan)
	if err != nil {
		return nil, ErrUnavailable
	}
	receipt, err := publisherObserve(root.policy, plan, observation, m.Candidate)
	if err != nil {
		return nil, ErrUnavailable
	}
	s.Phase = "Observed"
	s.PendingReceipt = receipt
	if root.put(s) != nil {
		return nil, ErrUnavailable
	}
	reply := publisherMessage{Version: 1, Kind: "Observed", Epoch: s.Epoch, Incarnation: s.Incarnation, Policy: s.Policy, Generation: m.Generation, Target: m.Target, Serial: s.PendingSerial, Receipt: receipt}
	if publisherWrite(pair, reply) != nil {
		return nil, ErrUnavailable
	}
	complete, err := publisherRead(pair)
	if err != nil || !publisherPairMatches(complete, &s) || complete.Kind != "Complete" || complete.Generation != m.Generation+1 || m.Generation == math.MaxUint64 {
		return nil, ErrUnavailable
	}
	// Stop/EOF is never terminal proof; reservations remain until both owned
	// adapters prove exact termination. Acquire M exclusively only afterward.
	if launch.terminal(false) != nil || native.terminal() != nil {
		return nil, ErrUnavailable
	}
	terminalKnown = true
	ms, cp, err = publisherReadManagement(managementFiles, root.policy, true)
	matches = err == nil && cp.Summary().Phase == ownercheckpoint.Ready && cp.Summary().Generation == complete.Generation && publisherDigest(ms.staged) == complete.Checkpoint && cp.Summary().HasAck && cp.Summary().AckGeneration == m.Generation && cp.Summary().AckRevision == m.Target && hexReceipt(cp.Summary().AckReceiptDigest) == receipt && bytes.Equal(cp.IntendedCatalog(), m.Candidate)
	if !matches {
		publisherCloseManagementForRoot(root, ms)
		return nil, ErrUnavailable
	}
	// Close all M reader descriptors before Clean; only the deliberate exclusive
	// lifetime lock remains through the seal. A nonlock close error retains both
	// known lifetimes and never publishes a Clean journal.
	if !ms.closeStartup() {
		root.disk.uncertain = true
		return nil, ErrUnavailable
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
		return nil, err
	}
	// This is a sealed transaction, NOT foreground success: only the qualified
	// external invocation owner can prove P's own termination and deliver success.
	return &publisherOutcome{record: publisherOutcomeRecord{kind: "Applied"}, stamp: &publisherAppliedStamp}, nil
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

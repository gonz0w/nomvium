// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"context"
	"encoding/hex"
	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
	"io"
)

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
func runPairedRecordCLI(ctx context.Context, b *Bootstrap, cell *recordOwnerCell, files ownerFiles, input io.Reader, candidate []byte, pair io.ReadWriter, binding publisherBinding) error {
	return runPairedRecordInput(ctx, b, cell, files, input, func() ([]byte, error) { return candidate, nil }, pair, binding)
}

func runPairedRecordStream(ctx context.Context, b *Bootstrap, cell *recordOwnerCell, files ownerFiles, input io.Reader, pair io.ReadWriter, binding publisherBinding) error {
	return runPairedRecordInput(ctx, b, cell, files, input, func() ([]byte, error) {
		data := make([]byte, 0, 4096)
		var chunk [1024]byte
		for len(data) <= 65536 {
			size := 65537 - len(data)
			if size > len(chunk) {
				size = len(chunk)
			}
			n, err := (filterStageReader{ctx, input}).Read(chunk[:size])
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

func runPairedRecordInput(ctx context.Context, b *Bootstrap, cell *recordOwnerCell, files ownerFiles, input io.Reader, candidate func() ([]byte, error), pair io.ReadWriter, binding publisherBinding) (result error) {
	if ctx == nil || ctx.Err() != nil || b.Authentication() == nil || cell == nil || files == nil || input == nil || pair == nil || candidate == nil {
		return ErrUnavailable
	}
	hello, err := publisherRead(filterStageReader{ctx, pair})
	if err != nil || ctx.Err() != nil || hello.Kind != "Hello" || hello.Epoch != binding.epoch || hello.Policy != binding.policy || hello.Incarnation != binding.incarnation || hello.Base != binding.base {
		return ErrUnavailable
	}
	noApply := func() error {
		return publisherWrite(filterStageWriter{ctx, pair}, publisherMessage{Version: 1, Kind: "NoApply", Epoch: binding.epoch, Incarnation: binding.incarnation, Policy: binding.policy})
	}
	secret, err := readCLISecret(filterStageReader{ctx, input})
	if err != nil || ctx.Err() != nil {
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
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	data, err := candidate()
	var draft *records.Draft
	if err == nil && ctx.Err() == nil {
		draft, err = records.ParseDraft(data)
	}
	if err != nil || ctx.Err() != nil {
		if noApply() != nil {
			return ErrUnavailable
		}
		return ErrCLIUnavailable
	}
	owner, err := cell.startBound(b, files, "openbsd", &binding)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	_, stamp, err := owner.Current(identity)
	if err != nil || ctx.Err() != nil {
		if err == nil {
			err = ErrUnavailable
		}
		return err
	}
	// Eligibility ends here. The existing transaction owns Pending and the
	// post-commit send/completion gates; caller cancellation cannot retract it.
	return owner.applyPaired(identity, stamp, draft, binding, pair)
}

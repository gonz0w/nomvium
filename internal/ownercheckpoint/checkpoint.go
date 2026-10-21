// SPDX-License-Identifier: BSD-3-Clause
// Package ownercheckpoint decodes immutable, unbound checkpoint assertions.
// It performs no storage, recovery, owner admission or native operation.
package ownercheckpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"

	"github.com/gonz0w/nomvium/internal/records"
)

const (
	magic          = "nomvium-owner-checkpoint-v1\n"
	checksumDomain = "nomvium-owner-checkpoint-checksum-v1\n"
	fileLimit      = 196608
	catalogLimit   = 65536
)

var (
	ErrInput     = errors.New("invalid owner checkpoint")
	ErrLimit     = errors.New("owner checkpoint limit")
	ErrExhausted = errors.New("owner checkpoint generation exhausted")
)

// Phase is an asserted durable phase, not an observation or current-owner proof.
type Phase uint8

const (
	Ready Phase = iota + 1
	Pending
	RecoveryRequired
)

// Checkpoint is immutable unbound data. Its zero value is unavailable. Value
// copies share only immutable storage, never an ownership reservation.
type Checkpoint struct{ data *state }

type state struct {
	incarnation                  string
	generation                   uint64
	policy                       [32]byte
	phase                        Phase
	intended, acknowledged       *records.Draft
	ackGeneration                uint64
	ackReceipt                   [32]byte
	hasPending                   bool
	pendingGeneration            uint64
	pendingIntended, pendingBase [32]byte
	pendingZones                 []string
}

// Summary is detached diagnostic metadata, not an authenticated owner snapshot.
type Summary struct {
	Incarnation             string
	Generation              uint64
	PolicyDigest            [32]byte
	Phase                   Phase
	IntendedRevision        string
	HasAck                  bool
	AckGeneration           uint64
	AckRevision             string
	AckReceiptDigest        [32]byte
	HasPending              bool
	PendingGeneration       uint64
	PendingIntendedRevision string
	PendingBaseRevision     string
	PendingZones            []string
}

// IntendedCatalog returns detached unbound R-M01 data. A successful parse or
// this accessor establishes neither current ownership nor namespace authority.
func (c *Checkpoint) IntendedCatalog() []byte {
	if c == nil || c.data == nil {
		return nil
	}
	return c.data.intended.Export()
}

// Parse checks framing before ordered payload validation. No field, checksum or
// successful parse authenticates a policy, receipt, native effect or owner.
func Parse(in []byte) (*Checkpoint, error) {
	if len(in) > fileLimit {
		return nil, ErrLimit
	}
	const frame = len(magic) + 4
	if len(in) < frame+sha256.Size || string(in[:len(magic)]) != magic {
		return nil, ErrInput
	}
	end := len(in) - sha256.Size
	if uint64(binary.BigEndian.Uint32(in[len(magic):frame])) != uint64(end-frame) {
		return nil, ErrInput
	}
	h := sha256.New()
	h.Write([]byte(checksumDomain))
	h.Write(in[:end])
	if !bytes.Equal(h.Sum(nil), in[end:]) {
		return nil, ErrInput
	}
	r := reader{data: in[frame:end]}
	s := &state{}
	s.incarnation = r.identifier()
	s.generation = r.generation()
	s.policy = r.digest()
	s.phase = Phase(r.byte())
	if s.phase < Ready || s.phase > RecoveryRequired {
		r.fail(ErrInput)
	}
	s.intended = r.catalog()
	if r.flag() {
		s.ackGeneration = r.generation()
		s.ackReceipt = r.digest()
		s.acknowledged = r.catalog()
	}
	s.hasPending = r.flag()
	if s.hasPending {
		s.pendingGeneration = r.generation()
		s.pendingIntended = r.digest()
		s.pendingBase = r.digest()
		if r.byte() != 1 { // The only encoded operation is manual-records.
			r.fail(ErrInput)
		}
		n := r.byte()
		if n > 8 {
			r.fail(ErrLimit)
		} else if n == 0 {
			r.fail(ErrInput)
		}
		if r.err == nil {
			s.pendingZones = make([]string, n)
			for i := range s.pendingZones {
				s.pendingZones[i] = r.identifier()
			}
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	if len(r.data) != 0 || s.hasPending != (s.phase != Ready) || s.ackGeneration > s.generation {
		return nil, ErrInput
	}
	if s.hasPending {
		if s.pendingGeneration > s.generation || revision(s.pendingIntended) != s.intended.Revision() {
			return nil, ErrInput
		}
		if s.acknowledged == nil {
			if s.pendingBase != ([32]byte{}) {
				return nil, ErrInput
			}
		} else if s.pendingGeneration <= s.ackGeneration || revision(s.pendingBase) != s.acknowledged.Revision() {
			return nil, ErrInput
		}
		// Decode only an already validated canonical Draft's detached export.
		// This does not replace or expand the untrusted R-M01 catalog parser.
		var catalog struct{ Zones []struct{ ID string } }
		if json.Unmarshal(s.intended.Export(), &catalog) != nil {
			return nil, ErrInput
		}
		for i, id := range s.pendingZones {
			if i > 0 && s.pendingZones[i-1] >= id {
				return nil, ErrInput
			}
			if !slices.ContainsFunc(catalog.Zones, func(z struct{ ID string }) bool { return z.ID == id }) {
				return nil, ErrInput
			}
		}
	}
	return &Checkpoint{s}, nil
}

// Export returns detached exact O-CP/1 bytes. Only privately validated bounded
// state can reach this writer; no supplied wire length controls an allocation.
func (c *Checkpoint) Export() []byte {
	if c == nil || c.data == nil {
		return nil
	}
	s := c.data
	intended := s.intended.Export()
	ack := s.acknowledged.Export()
	// Two capped catalogs plus fixed metadata/eight identifiers fit below the
	// whole-file cap. The private state has no externally mutable fields.
	out := make([]byte, 0, len(intended)+len(ack)+640)
	out = append(out, magic...)
	out = binary.BigEndian.AppendUint32(out, 0)
	out = append(out, byte(len(s.incarnation)))
	out = append(out, s.incarnation...)
	out = binary.BigEndian.AppendUint64(out, s.generation)
	out = append(out, s.policy[:]...)
	out = append(out, byte(s.phase))
	out = binary.BigEndian.AppendUint32(out, uint32(len(intended)))
	out = append(out, intended...)
	out = append(out, boolByte(s.acknowledged != nil))
	if s.acknowledged != nil {
		out = binary.BigEndian.AppendUint64(out, s.ackGeneration)
		out = append(out, s.ackReceipt[:]...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(ack)))
		out = append(out, ack...)
	}
	out = append(out, boolByte(s.hasPending))
	if s.hasPending {
		out = binary.BigEndian.AppendUint64(out, s.pendingGeneration)
		out = append(out, s.pendingIntended[:]...)
		out = append(out, s.pendingBase[:]...)
		out = append(out, 1, byte(len(s.pendingZones)))
		for _, id := range s.pendingZones {
			out = append(out, byte(len(id)))
			out = append(out, id...)
		}
	}
	binary.BigEndian.PutUint32(out[len(magic):], uint32(len(out)-len(magic)-4))
	h := sha256.New()
	h.Write([]byte(checksumDomain))
	h.Write(out)
	return h.Sum(out)
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func revision(d [32]byte) string { return "sha256:" + hex.EncodeToString(d[:]) }

func (c *Checkpoint) Summary() Summary {
	if c == nil || c.data == nil {
		return Summary{}
	}
	s := c.data
	out := Summary{Incarnation: s.incarnation, Generation: s.generation, PolicyDigest: s.policy, Phase: s.phase, IntendedRevision: s.intended.Revision()}
	if s.acknowledged != nil {
		out.HasAck, out.AckGeneration = true, s.ackGeneration
		out.AckRevision, out.AckReceiptDigest = s.acknowledged.Revision(), s.ackReceipt
	}
	if s.hasPending {
		out.HasPending, out.PendingGeneration = true, s.pendingGeneration
		out.PendingIntendedRevision = revision(s.pendingIntended)
		if out.HasAck {
			out.PendingBaseRevision = revision(s.pendingBase)
		}
		out.PendingZones = slices.Clone(s.pendingZones)
	}
	return out
}

// StageStartup creates an uncommitted data candidate. Repeated calls with the
// same input return identical candidates; no generation is consumed or issued.
// Failed intent survives restart and requires separately authorized recovery.
func StageStartup(c *Checkpoint) (*Checkpoint, error) {
	if c == nil || c.data == nil {
		return nil, ErrInput
	}
	if c.data.generation == math.MaxUint64 {
		return nil, ErrExhausted
	}
	next := *c.data // All aliased data remains private and immutable.
	next.generation++
	if next.phase == Pending {
		next.phase = RecoveryRequired
	}
	return &Checkpoint{&next}, nil
}

// StageIntent is an uncommitted assertion. The live owner must independently
// authenticate, serialize, authorize the delta and commit it before handoff.
func StageIntent(c *Checkpoint, candidate *records.Draft, zone string) (*Checkpoint, error) {
	if c == nil || c.data == nil || candidate == nil || c.data.phase != Ready || len(zone) == 0 || len(zone) > 32 {
		return nil, ErrInput
	}
	if c.data.generation >= math.MaxUint64-1 {
		return nil, ErrExhausted
	}
	if len(candidate.Revision()) != 71 {
		return nil, ErrInput
	}
	next := *c.data
	next.generation++
	next.phase, next.intended, next.hasPending = Pending, candidate, true
	next.pendingGeneration = next.generation
	raw, err := hex.DecodeString(candidate.Revision()[7:])
	if err != nil || len(raw) != 32 {
		return nil, ErrInput
	}
	copy(next.pendingIntended[:], raw)
	next.pendingBase = [32]byte{}
	if next.acknowledged != nil {
		raw, _ = hex.DecodeString(next.acknowledged.Revision()[7:])
		copy(next.pendingBase[:], raw)
	}
	next.pendingZones = []string{zone}
	// Reuse the closed codec's complete cross-field checks; no authority is added.
	return Parse((&Checkpoint{&next}).Export())
}

// StageCompletion requires a separately verified publication receipt. This pure
// operation does not verify it or authorize a success response/owner restart.
func StageCompletion(c *Checkpoint, receipt [32]byte) (*Checkpoint, error) {
	if c == nil || c.data == nil || c.data.phase != Pending || receipt == ([32]byte{}) {
		return nil, ErrInput
	}
	if c.data.generation == math.MaxUint64 {
		return nil, ErrExhausted
	}
	next := *c.data
	next.generation++
	next.phase, next.acknowledged = Ready, next.intended
	next.ackGeneration, next.ackReceipt = next.pendingGeneration, receipt
	next.hasPending = false
	next.pendingGeneration, next.pendingIntended, next.pendingBase, next.pendingZones = 0, [32]byte{}, [32]byte{}, nil
	return Parse((&Checkpoint{&next}).Export())
}

// reader's first error is sticky, preserving ordered scalar refusal precedence.
type reader struct {
	data []byte
	err  error
}

func (r *reader) fail(e error) {
	if r.err == nil {
		r.err = e
	}
}

func (r *reader) take(n uint32) []byte {
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(r.data)) {
		r.fail(ErrInput)
		return nil
	}
	b := r.data[:int(n)]
	r.data = r.data[int(n):]
	return b
}

func (r *reader) byte() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) flag() bool {
	b := r.byte()
	if b > 1 {
		r.fail(ErrInput)
	}
	return b == 1
}

func (r *reader) generation() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	n := binary.BigEndian.Uint64(b)
	if n == 0 {
		r.fail(ErrInput)
	}
	return n
}

func (r *reader) digest() (d [32]byte) {
	copy(d[:], r.take(32))
	return d
}

func (r *reader) identifier() string {
	n := r.byte()
	if n == 0 || n > 32 {
		r.fail(ErrInput)
	}
	b := r.take(uint32(n))
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '-')) {
			r.fail(ErrInput)
		}
	}
	return string(b)
}

func (r *reader) catalog() *records.Draft {
	b := r.take(4)
	if b == nil {
		return nil
	}
	n := binary.BigEndian.Uint32(b)
	if n > catalogLimit {
		r.fail(ErrLimit)
	} else if n == 0 {
		r.fail(ErrInput)
	}
	b = r.take(n)
	if r.err != nil {
		return nil
	}
	d, err := records.ParseDraft(b)
	if err != nil || !bytes.Equal(b, d.Export()) {
		r.fail(ErrInput)
		return nil
	}
	return d
}

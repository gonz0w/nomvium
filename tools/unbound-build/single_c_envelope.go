// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"sync"
	"unsafe"
)

// SC-E01 is an inert, fixed job-1 producer/consumer. No production issuer of
// singleCAccount exists. Numeric B is a model input, never authenticated native
// authority. Nothing here calls a runner, opens a file or admits native entry.
const singleCLogicalLimit int64 = 134217727
const singleCImageSuffix = "/supervisor"

type singleCStatus uint8

const (
	singleCOK singleCStatus = iota
	singleCInvalidAccount
	singleCBusy
	singleCAlreadyOwned
	singleCBudgetDenied
	singleCInvalidOwner
	singleCAlreadyPrepared
	singleCAlreadyConsumed
	singleCMissingInput
	singleCInvalidRoot
	singleCInvalidBinding
	singleCNotPrepared
)

// One pre-existing preparation observation, not the native failure journal or a
// limit on that journal. Unusual/unknown raw values are preserved, not repaired.
type singleCPreparationObservation struct {
	Operation, Phase uint32
	Return, Errno    int64
	Status, Offset   int64
	Identity         [32]byte
}

type singleCPreparationFacts struct {
	Root           [1024]byte
	RootLen        uint32
	Outer, Ordinal uint32
	Entry, ExecEnd uint64
	Source, Image  [32]byte
	Original       singleCPreparationObservation
}

type singleCEnvelope struct {
	Image              [1024]byte
	ImageLen           uint32
	Argc, Version, Job uint8
	Kind               completionKind
	ChildEUID          uint32
	Outer, Ordinal     uint32
	Entry, ExecEnd     uint64
	Source, Artifact   [32]byte
	Vector             [32]byte
}

type singleCMissingProof uint16

const (
	singleCMissingBaseline singleCMissingProof = 1 << iota
	singleCMissingNativeAuthority
	singleCMissingHandoff
	singleCMissingHistory
	singleCMissingPublication
	singleCMissingControls
	singleCMissingExecution
	singleCMissingFailureCleanup
	singleCMissingExport
	singleCWholeJobMissing = singleCMissingBaseline | singleCMissingNativeAuthority |
		singleCMissingHandoff | singleCMissingHistory | singleCMissingPublication |
		singleCMissingControls | singleCMissingExecution | singleCMissingFailureCleanup | singleCMissingExport
)

// The single prepaid detached output. Only consume writes it, once. Caller
// access must follow completed consumption and be serialized by the caller.
// There is deliberately no Allow/Launch/Permit or reusable snapshot operation.
type singleCEnvelopeResult struct {
	Facts      singleCPreparationFacts
	Envelope   singleCEnvelope
	Validation singleCStatus
	Missing    singleCMissingProof
}

type singleCAccount struct {
	self     *singleCAccount
	mu       sync.Mutex
	baseline int64
	debit    int64
	owner    *singleCEnvelopeOwner
}

type singleCEnvelopeOwner struct {
	self       *singleCEnvelopeOwner
	account    *singleCAccount
	output     *singleCEnvelopeResult
	facts      singleCPreparationFacts
	envelope   singleCEnvelope
	validation singleCStatus
	prepared   bool
	consumed   bool
}

// Source-derived component manifest, one allocation each of owner and detached
// output. All inline arrays/copies/padding are included at full capacity. The
// fixed workspace allowance prices two 32-byte zero comparisons and the 32-byte
// vector literal assignment;
// it is not runtime/allocator/stack/RSS evidence. Account, borrowed input and all
// scalar caller/preflight frames already belong to B. No large value parameter,
// return, accessor, dynamic digest, formatted error or hidden backing is used.
const singleCEnvelopeCharge = int64(unsafe.Sizeof(singleCEnvelopeOwner{})) +
	int64(unsafe.Sizeof(singleCEnvelopeResult{})) + 3*32

func newSingleCEnvelope(a *singleCAccount) (*singleCEnvelopeOwner, *singleCEnvelopeResult, singleCStatus) {
	if a == nil || a.self != a {
		return nil, nil, singleCInvalidAccount
	}
	if !a.mu.TryLock() {
		return nil, nil, singleCBusy
	}
	defer a.mu.Unlock()
	if a.owner != nil {
		return nil, nil, singleCAlreadyOwned
	}
	// Subtraction avoids overflow even for an arbitrary untrusted numeric B.
	if unsafe.Sizeof(uintptr(0)) != 8 || a.baseline <= 0 || a.baseline > singleCLogicalLimit || a.debit != 0 ||
		singleCEnvelopeCharge <= 0 || singleCEnvelopeCharge > singleCLogicalLimit-a.baseline {
		return nil, nil, singleCBudgetDenied
	}
	a.debit = singleCEnvelopeCharge
	o := new(singleCEnvelopeOwner)
	out := new(singleCEnvelopeResult)
	o.self, o.account, o.output = o, a, out
	a.owner = o
	return o, out, singleCOK
}

// Check copied owner identity before touching its borrowed account mutex.
func (o *singleCEnvelopeOwner) lock() singleCStatus {
	if o == nil || o.self != o || o.account == nil || o.account.self != o.account {
		return singleCInvalidOwner
	}
	if !o.account.mu.TryLock() {
		return singleCBusy
	}
	if o.account.owner != o {
		o.account.mu.Unlock()
		return singleCInvalidOwner
	}
	return singleCOK
}

func (o *singleCEnvelopeOwner) prepare(in *singleCPreparationFacts) singleCStatus {
	if code := o.lock(); code != singleCOK {
		return code
	}
	defer o.account.mu.Unlock()
	if o.consumed {
		return singleCAlreadyConsumed
	}
	if o.prepared {
		return singleCAlreadyPrepared
	}
	o.prepared = true
	if in == nil {
		o.validation = singleCMissingInput
		return o.validation
	}
	// The only retained input clone; already prepaid. Even invalid facts retain
	// the exact original raw observation separately from validation failure.
	o.facts = *in
	if !singleCCanonicalRoot(&o.facts) {
		o.validation = singleCInvalidRoot
		return o.validation
	}
	if o.facts.Outer < 2 || o.facts.Outer > 2147483647 || o.facts.Ordinal == 0 || o.facts.Ordinal > 32 ||
		o.facts.Entry == 0 || o.facts.ExecEnd <= o.facts.Entry ||
		o.facts.Source == ([32]byte{}) || o.facts.Image == ([32]byte{}) {
		o.validation = singleCInvalidBinding
		return o.validation
	}
	copy(o.envelope.Image[:], o.facts.Root[:o.facts.RootLen])
	copy(o.envelope.Image[o.facts.RootLen:], singleCImageSuffix)
	o.envelope.ImageLen = o.facts.RootLen + uint32(len(singleCImageSuffix))
	o.envelope.Argc, o.envelope.Version, o.envelope.Job = 1, 2, 1
	o.envelope.Kind, o.envelope.ChildEUID = completionOrdinary, 0
	o.envelope.Outer, o.envelope.Ordinal = o.facts.Outer, o.facts.Ordinal
	o.envelope.Entry, o.envelope.ExecEnd = o.facts.Entry, o.facts.ExecEnd
	o.envelope.Source, o.envelope.Artifact = o.facts.Source, o.facts.Image
	// Fixed registry vector and environment, with no legacy dynamic digest path.
	o.envelope.Vector = [32]byte{0xb5, 0x5d, 0xe5, 0x7c, 0x4f, 0x4c, 0xa1, 0x8c, 0xc4, 0x2e, 0xdf, 0x00, 0xeb, 0xac, 0xac, 0x14, 0x88, 0x11, 0x51, 0x2b, 0x1e, 0x58, 0x20, 0xb9, 0x17, 0xbf, 0x85, 0x8e, 0x8e, 0x1d, 0xda, 0xb3}
	o.validation = singleCOK
	return singleCOK
}

// Validate directly in prepaid fixed facts, with scalar cursors only. No path
// cleaning, string conversion or rewriting; ordinary and UTF-8 bytes survive.
func singleCCanonicalRoot(f *singleCPreparationFacts) bool {
	if f.RootLen < 2 || f.RootLen > uint32(len(f.Root)-len(singleCImageSuffix)) || f.Root[0] != '/' {
		return false
	}
	start := uint32(1)
	for i := uint32(1); i <= f.RootLen; i++ {
		if i < f.RootLen && f.Root[i] != '/' {
			if f.Root[i] == 0 {
				return false
			}
			continue
		}
		if i == start || i-start == 1 && f.Root[start] == '.' ||
			i-start == 2 && f.Root[start] == '.' && f.Root[start+1] == '.' {
			return false
		}
		start = i + 1
	}
	return true
}

func (o *singleCEnvelopeOwner) consume() singleCStatus {
	if code := o.lock(); code != singleCOK {
		return code
	}
	defer o.account.mu.Unlock()
	if o.consumed {
		return singleCAlreadyConsumed
	}
	o.consumed = true
	if !o.prepared {
		o.validation = singleCNotPrepared
	}
	o.output.Facts = o.facts
	o.output.Envelope = o.envelope
	o.output.Validation = o.validation
	o.output.Missing = singleCWholeJobMissing
	return singleCOK
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

// Test-only synthetic issuer. Neither this numeric baseline nor private types
// authenticate real enclosing B, installed facts or a native run permit.
func singleCTestAccount(b int64) *singleCAccount {
	a := &singleCAccount{baseline: b}
	a.self = a
	return a
}

func singleCTestFacts() singleCPreparationFacts {
	f := singleCPreparationFacts{RootLen: 12, Outer: 99, Ordinal: 32, Entry: 100, ExecEnd: 200,
		Source: [32]byte{1}, Image: [32]byte{2}, Original: singleCPreparationObservation{
			Operation: math.MaxUint32, Phase: 300, Return: math.MinInt64, Errno: -97,
			Status: math.MaxInt64, Offset: -1, Identity: [32]byte{255}}}
	copy(f.Root[:], "/owned/λ/x")
	f.RootLen = uint32(len("/owned/λ/x"))
	return f
}

func TestSingleCEnvelopeFixedEntryAndDetachedOriginals(t *testing.T) {
	a := singleCTestAccount(8192)
	o, out, code := newSingleCEnvelope(a)
	if code != singleCOK || o == nil || out == nil || a.debit != singleCEnvelopeCharge {
		t.Fatal("prepaid construction", code)
	}
	f := singleCTestFacts()
	want := f
	if o.prepare(&f) != singleCOK {
		t.Fatal("valid preparation refused")
	}
	f.Root[1], f.Original.Return, f.Image[0] = 'X', 0, 8
	if o.consume() != singleCOK || out.Facts != want || o.facts != want {
		t.Fatal("borrowed facts retained or original observation changed")
	}
	e := &out.Envelope
	v, err := cOwnerVectorDigest(1) // Independent existing registry, test-only.
	if err != nil || e.Vector != v || e.Argc != 1 || e.Version != 2 || e.Job != 1 ||
		e.Kind != completionOrdinary || e.ChildEUID != 0 || e.Outer != want.Outer ||
		e.Ordinal != want.Ordinal || e.Entry != want.Entry || e.ExecEnd != want.ExecEnd ||
		e.Source != want.Source || e.Artifact != want.Image ||
		string(e.Image[:e.ImageLen]) != "/owned/λ/x/supervisor" {
		t.Fatal("fixed entry/registry identity drift", e)
	}
	if out.Validation != singleCOK || out.Missing != singleCWholeJobMissing || out.Missing == 0 {
		t.Fatal("component success lost whole native denial")
	}
	out.Facts.Original.Return, out.Envelope.Image[1], out.Missing = 0, 'Y', 0
	if o.facts != want || o.envelope.Image[1] != 'o' || o.consume() != singleCAlreadyConsumed || out.Missing != 0 {
		t.Fatal("detached output aliases owner or later consume rewrote output")
	}
	if o.prepare(&f) != singleCAlreadyConsumed || a.debit != singleCEnvelopeCharge {
		t.Fatal("consumer reset/refund")
	}
}

func TestSingleCEnvelopeRootAndBindingFailuresPreserveFacts(t *testing.T) {
	for _, root := range []string{"/" + strings.Repeat("x", 1024-len(singleCImageSuffix)-1), "/a b/λ"} {
		f := singleCTestFacts()
		f.Root = [1024]byte{}
		copy(f.Root[:], root)
		f.RootLen = uint32(len(root))
		o, out, _ := newSingleCEnvelope(singleCTestAccount(8192))
		if o.prepare(&f) != singleCOK || o.consume() != singleCOK || out.Facts != f ||
			string(out.Envelope.Image[:out.Envelope.ImageLen]) != root+singleCImageSuffix {
			t.Fatal("whole-path boundary or ordinary bytes rewritten", len(root))
		}
	}
	for _, root := range []string{"", "/", "relative", "/a/", "//a", "/a//b", "/a/./b", "/a/../b", "/a\x00b", "/" + strings.Repeat("x", 1024-len(singleCImageSuffix))} {
		t.Run(root, func(t *testing.T) {
			f := singleCTestFacts()
			f.Root = [1024]byte{}
			copy(f.Root[:], root)
			f.RootLen = uint32(len(root))
			singleCTestRefusal(t, &f, singleCInvalidRoot)
		})
	}
	for _, length := range []uint32{1024, 1025, math.MaxUint32} {
		f := singleCTestFacts()
		f.RootLen = length
		singleCTestRefusal(t, &f, singleCInvalidRoot)
	}
	for _, field := range []string{"outer0", "outer1", "outer-overflow", "ordinal0", "ordinal33", "entry0", "end0", "end-equal", "end-backward", "source", "image"} {
		t.Run(field, func(t *testing.T) {
			f := singleCTestFacts()
			switch field {
			case "outer0":
				f.Outer = 0
			case "outer1":
				f.Outer = 1
			case "outer-overflow":
				f.Outer = math.MaxUint32
			case "ordinal0":
				f.Ordinal = 0
			case "ordinal33":
				f.Ordinal = 33
			case "entry0":
				f.Entry = 0
			case "end0":
				f.ExecEnd = 0
			case "end-equal":
				f.ExecEnd = f.Entry
			case "end-backward":
				f.ExecEnd = f.Entry - 1
			case "source":
				f.Source = [32]byte{}
			case "image":
				f.Image = [32]byte{}
			}
			singleCTestRefusal(t, &f, singleCInvalidBinding)
		})
	}
}

func singleCTestRefusal(t *testing.T, f *singleCPreparationFacts, want singleCStatus) {
	t.Helper()
	a := singleCTestAccount(8192)
	o, out, _ := newSingleCEnvelope(a)
	if o.prepare(f) != want || o.prepare(nil) != singleCAlreadyPrepared || o.consume() != singleCOK ||
		out.Facts != *f || out.Validation != want || out.Envelope != (singleCEnvelope{}) ||
		out.Missing != singleCWholeJobMissing || a.debit != singleCEnvelopeCharge {
		t.Fatal("first invalid facts repaired/lost, derived an image, or changed debit", want)
	}
}

func TestSingleCEnvelopeBudgetAndManifest(t *testing.T) {
	// Independent 64-bit layout derivation: owner header = three pointers,
	// facts = root1024 + three u32 + padding4 + two u64 + two digest32 +
	// observation72; envelope = image1024 + imageLen4 + three u8 + kind1 +
	// uid4 + outer/ordinal8 + padding4 + epochs16 + three digest32. Owner
	// trailing status/bools round up to8; output status/mask round up to8.
	const factsBytes = 1024 + 12 + 4 + 16 + 64 + 72
	const envelopeBytes = 1024 + 4 + 3 + 1 + 4 + 8 + 4 + 16 + 96
	const ownerBytes = 24 + factsBytes + envelopeBytes + 8
	const resultBytes = factsBytes + envelopeBytes + 8
	const wantCharge = ownerBytes + resultBytes + 3*32
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Fatal("reviewed SC-E01 source layout is 64-bit only")
	}
	if unsafe.Sizeof(singleCPreparationFacts{}) != factsBytes || unsafe.Sizeof(singleCEnvelope{}) != envelopeBytes ||
		unsafe.Sizeof(singleCEnvelopeOwner{}) != ownerBytes || unsafe.Sizeof(singleCEnvelopeResult{}) != resultBytes ||
		singleCEnvelopeCharge != wantCharge || singleCLogicalLimit != bootstrapExportLimit {
		t.Fatal("manifest/layout/count or strict ceiling drift", unsafe.Sizeof(singleCPreparationFacts{}), unsafe.Sizeof(singleCEnvelope{}), unsafe.Sizeof(singleCEnvelopeOwner{}), unsafe.Sizeof(singleCEnvelopeResult{}), singleCEnvelopeCharge)
	}
	for _, delta := range []int64{-1, 0, 1} {
		a := singleCTestAccount(singleCLogicalLimit - singleCEnvelopeCharge + delta)
		o, out, code := newSingleCEnvelope(a)
		if delta <= 0 {
			if code != singleCOK || o == nil || out == nil || a.debit != wantCharge || a.baseline+a.debit > singleCLogicalLimit {
				t.Fatal("exact component debit boundary", delta, code)
			}
		} else if code != singleCBudgetDenied || o != nil || out != nil || a.debit != 0 || a.owner != nil {
			t.Fatal("cap+1 allocated/debited", code)
		}
	}
	for _, b := range []int64{math.MinInt64, -1, 0, singleCLogicalLimit, singleCLogicalLimit + 1, math.MaxInt64} {
		a := singleCTestAccount(b)
		o, out, code := newSingleCEnvelope(a)
		if code != singleCBudgetDenied || o != nil || out != nil || a.debit != 0 || a.owner != nil {
			t.Fatal("bad B allocated/debited", b, code)
		}
	}
	a := singleCTestAccount(8192)
	a.debit = 1
	if o, out, code := newSingleCEnvelope(a); code != singleCBudgetDenied || o != nil || out != nil || a.debit != 1 {
		t.Fatal("existing debit silently reused")
	}
	t.Logf("fixed_component_charge=%d; caller_B_unproved; whole_job_missing=%x; strict_limit=%d", singleCEnvelopeCharge, singleCWholeJobMissing, singleCLogicalLimit)
}

func TestSingleCEnvelopeOnceCopyAndContention(t *testing.T) {
	var zero singleCAccount
	for _, a := range []*singleCAccount{nil, &zero} {
		if o, out, code := newSingleCEnvelope(a); code != singleCInvalidAccount || o != nil || out != nil {
			t.Fatal("nil/zero account accepted")
		}
	}
	a := singleCTestAccount(8192)
	// Copy only the identity before any lock use; do not copy a live mutex.
	copyAccount := &singleCAccount{self: a.self, baseline: a.baseline}
	if _, _, code := newSingleCEnvelope(copyAccount); code != singleCInvalidAccount {
		t.Fatal("copied account accepted")
	}
	a.mu.Lock()
	if _, _, code := newSingleCEnvelope(a); code != singleCBusy {
		t.Fatal("constructor queued")
	}
	a.mu.Unlock()
	o, out, _ := newSingleCEnvelope(a)
	if _, _, code := newSingleCEnvelope(a); code != singleCAlreadyOwned {
		t.Fatal("second debit/owner")
	}
	f := singleCTestFacts()
	if o.prepare(&f) != singleCOK {
		t.Fatal("prepare")
	}
	copyOwner := *o
	if copyOwner.consume() != singleCInvalidOwner || copyOwner.prepare(&f) != singleCInvalidOwner {
		t.Fatal("copied owner accepted")
	}
	a.mu.Lock()
	if o.consume() != singleCBusy || o.prepare(&f) != singleCBusy || *out != (singleCEnvelopeResult{}) {
		t.Fatal("busy invocation changed output or queued")
	}
	a.mu.Unlock()
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := make(chan singleCStatus, 16)
	for i := 0; i < cap(codes); i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; codes <- o.consume() }()
	}
	close(start)
	wg.Wait()
	close(codes)
	success := 0
	for code := range codes {
		if code == singleCOK {
			success++
		} else if code != singleCBusy && code != singleCAlreadyConsumed {
			t.Fatal("unexpected race outcome", code)
		}
	}
	if success != 1 || out.Facts != f || out.Missing != singleCWholeJobMissing {
		t.Fatal("not exactly one detached result", success)
	}
	want := *out
	for i := 0; i < 1000; i++ {
		if o.consume() != singleCAlreadyConsumed || o.prepare(nil) != singleCAlreadyConsumed || *out != want || a.debit != singleCEnvelopeCharge {
			t.Fatal("repeat changed result/debit")
		}
	}
	// Supplemental observation only; source/manifest review supplies the bound.
	if n := testing.AllocsPerRun(100, func() { o.consume(); copyOwner.consume() }); n != 0 {
		t.Fatal("refusal created owned storage", n)
	}
}

func TestSingleCEnvelopePrematureAndNilPreparation(t *testing.T) {
	for _, prepareNil := range []bool{false, true} {
		o, out, _ := newSingleCEnvelope(singleCTestAccount(8192))
		want := singleCNotPrepared
		if prepareNil {
			want = singleCMissingInput
			if o.prepare(nil) != want {
				t.Fatal("nil input")
			}
		}
		if o.consume() != singleCOK || out.Validation != want || out.Missing != singleCWholeJobMissing || out.Facts != (singleCPreparationFacts{}) {
			t.Fatal("premature consume lost denial")
		}
		f := singleCTestFacts()
		if o.prepare(&f) != singleCAlreadyConsumed {
			t.Fatal("premature consumer revived")
		}
	}
	var o *singleCEnvelopeOwner
	if o.consume() != singleCInvalidOwner || o.prepare(nil) != singleCInvalidOwner {
		t.Fatal("nil owner")
	}
}

func TestSingleCEnvelopeClosedFactsAndResultShapes(t *testing.T) {
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Array:
			check(typ.Elem())
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				check(typ.Field(i).Type)
			}
		case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Int64:
		default:
			t.Fatalf("unpriced owned backing/shape %s", typ)
		}
	}
	check(reflect.TypeOf(singleCPreparationFacts{}))
	check(reflect.TypeOf(singleCEnvelopeResult{}))
}

func FuzzSingleCEnvelopeFixedRoot(f *testing.F) {
	f.Add([]byte("/owned/λ"), uint32(9))
	f.Add([]byte("/a/../b"), uint32(7))
	f.Add([]byte("/a"), uint32(math.MaxUint32))
	f.Fuzz(func(t *testing.T, root []byte, length uint32) {
		if len(root) > 2048 {
			return
		}
		facts := singleCTestFacts()
		facts.Root = [1024]byte{}
		copy(facts.Root[:], root)
		facts.RootLen = length
		o, out, _ := newSingleCEnvelope(singleCTestAccount(8192))
		code := o.prepare(&facts)
		if o.consume() != singleCOK || out.Facts != facts || out.Validation != code || out.Missing != singleCWholeJobMissing {
			t.Fatal("lost original/validation/native denial")
		}
		if code == singleCOK && (out.Envelope.ImageLen > 1024 || out.Envelope.Argc != 1 || out.Envelope.Job != 1) {
			t.Fatal("invalid fixed entry")
		}
	})
}

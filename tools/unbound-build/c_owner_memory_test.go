// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"math"
	"testing"
	"unsafe"
)

func TestCOwnerInventoryMemoryFixedFloor(t *testing.T) {
	charges := cOwnerInventoryMemoryCharges()
	wantBase := int64(unsafe.Sizeof(cOwnerInventory{})) + 4097
	wantJob := int64(cOwnerInventorySnapshotReserve) + int64(cOwnerV2HandoffReserve)
	total, err := checkCOwnerInventoryMemoryCharges(charges)
	if charges[0] != wantBase || total != wantBase+10*wantJob || !errors.Is(err, errCOwnerInventoryMemory) || total <= bootstrapExportLimit {
		t.Fatal("whole reservation floor lost", charges, total, err)
	}
	for _, n := range charges[1:] {
		if n != wantJob {
			t.Fatal("missing fixed job", n)
		}
	}
	charges[0] = 1 // Value copy cannot mutate the fixed concrete-entry charges.
	if cOwnerInventoryMemoryCharges()[0] != wantBase {
		t.Fatal("charges alias caller")
	}
	t.Logf("required_reservation_floor=%d bytes (%.6f MiB), base=%d, each_job=%d, strict_limit=%d", total, float64(total)/(1<<20), wantBase, wantJob, bootstrapExportLimit)
}

func TestCOwnerInventoryMemoryArithmeticBoundaries(t *testing.T) {
	// Numerical checker tests only: these small costs cannot be supplied to the
	// concrete entry and do not assert an enforced smaller schedule exists.
	for _, delta := range []int64{-1, 0, 1} {
		var charges [11]int64
		for i := range charges {
			charges[i] = 1
		}
		charges[0] = bootstrapExportLimit - 10 + delta
		total, err := checkCOwnerInventoryMemoryCharges(charges)
		if total != bootstrapExportLimit+delta || (err != nil) != (delta > 0) {
			t.Fatal("strict boundary", delta, total, err)
		}
	}
	for _, mode := range []string{"missing-base", "missing-last", "negative", "overflow-first", "overflow-last"} {
		charges := cOwnerInventoryMemoryCharges()
		switch mode {
		case "missing-base":
			charges[0] = 0
		case "missing-last":
			charges[10] = 0
		case "negative":
			charges[4] = -1
		case "overflow-first":
			charges[0] = math.MaxInt64
		case "overflow-last":
			charges[10] = math.MaxInt64
		}
		if _, err := checkCOwnerInventoryMemoryCharges(charges); err == nil {
			t.Fatal("incomplete/overflow accepted", mode)
		}
	}
}

func TestCOwnerInventoryMemoryNoBypassOrFailureAllocation(t *testing.T) {
	// Invalid inputs and a nil receiver cannot reach freeze/callbacks/lock before
	// the fixed impossibility proof. Repeated denial does not debit or renew state.
	var runner *completionRunner
	for i := 0; i < 2; i++ {
		out, err := runner.inventoryCOwner(context.Background(), [10]cOwnerCompletionSpec{}, cOwnerQualificationFacts{})
		if !errors.Is(err, errCOwnerInventoryMemory) || out.Attempts != 0 || out.Complete || out.Error == "" {
			t.Fatal("missing input bypassed refusal", err)
		}
		if out.retainedPayloadBytes() != int64(unsafe.Sizeof(out))+int64(len(out.Error)) {
			t.Fatal("failed/skipped base frame accounting")
		}
		if out.retainedPayloadBytes() > cOwnerInventoryMemoryCharges()[0] {
			t.Fatal("failed return exceeded base reservation floor")
		}
		for _, item := range out.Items {
			if item.Receipt.Completion != nil {
				t.Fatal("packet allocated on denied schedule")
			}
		}
	}
}

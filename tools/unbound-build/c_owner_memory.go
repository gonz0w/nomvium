// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"math"
	"unsafe"
)

var errCOwnerInventoryMemory = errors.New("C inventory whole-plan reservation exceeds strict 128 MiB; complete memory admission unavailable")

// A sufficient lower bound on required additive reservations, NOT a lower bound
// on actual live memory. Current independent per-job maxima alone cannot fit.
// Base includes skipped/failure receipt frames and the bounded inventory error.
// Parser/recheck scratch, frozen inputs, other stages and allocator overhead are
// NOT fully accounted here; none can reduce this necessary reservation floor.
func cOwnerInventoryMemoryCharges() (charges [11]int64) {
	charges[0] = int64(unsafe.Sizeof(cOwnerInventory{})) + 4097
	for i := range cOwnerQualificationJobs() {
		charges[i+1] = int64(cOwnerInventorySnapshotReserve) + int64(cOwnerV2HandoffReserve)
	}
	return charges
}

// Passing the known floor alone must never enable native entry. Full parser,
// overlap and outer-stage accounting has no adopted complete producer yet.
func checkCOwnerInventoryMemory() error {
	if _, err := checkCOwnerInventoryMemoryCharges(cOwnerInventoryMemoryCharges()); err != nil {
		return err
	}
	return errors.New("C inventory complete memory/lifetime reservation is unavailable")
}

// Arithmetic-only checker. Production always constructs its fixed charges above;
// it accepts no caller-selected schedule, cap, completeness flag or lifetime.
// A smaller numerical model passing this function is never native admission.
func checkCOwnerInventoryMemoryCharges(charges [11]int64) (int64, error) {
	var total int64
	for _, n := range charges {
		if n <= 0 || n > math.MaxInt64-total {
			return 0, errors.New("incomplete or overflowing C inventory reservation")
		}
		total += n
	}
	if total > bootstrapExportLimit {
		return total, errCOwnerInventoryMemory
	}
	return total, nil
}

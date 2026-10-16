// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestBootstrapReservationPreflightsCompletePlan(t *testing.T) {
	for _, mode := range []string{"absent", "late-jobs", "late-processes", "late-bytes", "negative-jobs", "negative-processes", "negative-bytes", "max-jobs", "max-processes", "max-bytes", "below-jobs", "below-processes", "below-streams", "below-dependencies", "processes-below-jobs", "aggregate-jobs", "aggregate-processes", "aggregate-bytes", "exact-128MiB"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			plan := &m.ops.Inventory
			switch mode {
			case "absent":
				*plan = [7]bootstrapStageReservation{}
			case "late-jobs":
				plan[6].Primary = 33
			case "late-processes":
				plan[6].Processes = 65
			case "late-bytes":
				plan[6].Bytes = 128 << 20
			case "negative-jobs":
				plan[0].Primary = -1
			case "negative-processes":
				plan[0].Processes = -1
			case "negative-bytes":
				plan[0].Bytes = -1
			case "max-jobs":
				plan[0].Primary, plan[0].Processes = math.MaxInt, math.MaxInt
			case "max-processes":
				plan[0].Processes = math.MaxInt
			case "max-bytes":
				plan[0].Bytes = math.MaxInt64
			case "below-jobs":
				plan[4].Primary--
			case "below-processes":
				plan[4].Processes--
			case "below-streams":
				plan[0].Bytes--
			case "below-dependencies":
				plan[6].Bytes--
			case "processes-below-jobs":
				plan[0].Primary = 1
			case "aggregate-jobs":
				plan[0].Primary, plan[0].Processes = 11, 11 // 33 jobs, each stage individually bounded.
			case "aggregate-processes":
				plan[0].Processes = 31 // 65 processes in the complete sequence.
			case "aggregate-bytes", "exact-128MiB":
				plan[0].Bytes = (128 << 20) - m.sourceBytes + 1
				if mode == "exact-128MiB" {
					plan[0].Bytes--
				}
				for i := 1; i < len(plan); i++ {
					plan[0].Bytes -= plan[i].Bytes
				}
			}
			original := *plan
			callbacks := 0
			m.ops.Check = func(context.Context, bootstrapStageRequest) error { callbacks++; return nil }
			m.ops.Run = func(context.Context, bootstrapStageRequest) (bootstrapStageResult, error) {
				callbacks++
				return bootstrapStageResult{}, nil
			}
			r, e := m.run(context.Background())
			if e == nil || r.PolicyAccepted || !r.RequiresVMTeardown || callbacks != 0 || r.Reserved != original || r.Compiles != 0 {
				t.Fatal("invalid/future plan reached native stage or lost original", e)
			}
			for _, item := range r.Items {
				if item.Attempted || item.Accepted {
					t.Fatal("invalid complete plan attempted a stage")
				}
			}
		})
	}
}

func TestBootstrapReservationExactAggregateBoundaries(t *testing.T) {
	m := newAdmissionModel(t)
	m.ops.Inventory[0].Primary, m.ops.Inventory[0].Processes = 10, 30 // Total32/64.
	m.ops.Inventory[0].Bytes = ((128 << 20) - 1) - m.sourceBytes
	for i := 1; i < len(m.ops.Inventory); i++ {
		m.ops.Inventory[0].Bytes -= m.ops.Inventory[i].Bytes
	}
	expected := m.ops.Inventory
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapAuthenticate {
			r.Primary, r.Processes = 10, 30
			r.Bytes = q.Reserved.Bytes
		} else {
			// Report every reserved byte, rather than relying on unused earlier
			// output to make a boundary error disappear. These are model counts.
			r.Bytes = q.Reserved.Bytes
		}
		return nil
	}
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted || r.Primary != 32 || r.Processes != 64 || r.Bytes != (128<<20)-1 || r.Reserved != expected || len(m.requests) != 7 {
		t.Fatal("exact complete allowances rejected", e, r.Primary, r.Processes, r.Bytes)
	}
	for i, q := range m.requests {
		if q.Reserved != expected[i] {
			t.Fatal("stage did not receive its fixed allowance", i)
		}
	}
}

func TestBootstrapReservationOverrunPreservesFailedOriginals(t *testing.T) {
	for _, field := range []string{"primary", "processes", "bytes"} {
		for _, failed := range []bool{false, true} {
			t.Run(field+"/"+map[bool]string{false: "reported-success", true: "reported-failure"}[failed], func(t *testing.T) {
				m := newAdmissionModel(t)
				original := errors.New("original bounded-stage failure")
				var result bootstrapStageResult
				m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
					if q.Stage != bootstrapQualifyGo {
						return nil
					}
					switch field {
					case "primary":
						r.Primary, r.Processes = q.Reserved.Primary+1, q.Reserved.Processes+1
					case "processes":
						r.Processes = q.Reserved.Processes + 1
					case "bytes":
						r.Bytes = q.Reserved.Bytes + 1
					}
					result = r.snapshot()
					if failed {
						return original
					}
					return nil
				}
				r, e := m.run(context.Background())
				admissionStoppedAt(t, m, r, e, bootstrapQualifyGo, true)
				if !strings.Contains(e.Error(), "exceeded reserved inventory") || errors.Is(e, original) != failed ||
					!reflect.DeepEqual(r.Items[1].Result, result) || r.Primary != result.Primary || r.Processes != result.Processes ||
					r.Bytes != m.sourceBytes+1024+result.Bytes || !r.InventoryComplete || len(m.called) != 2 {
					t.Fatal("overrun repaired or failed originals/census discarded", e)
				}
			})
		}
	}
}

func TestBootstrapReservationFrozenAcrossCallbacks(t *testing.T) {
	m := newAdmissionModel(t)
	expected := m.ops.Inventory
	check := m.ops.Check
	m.ops.Check = func(ctx context.Context, q bootstrapStageRequest) error {
		m.ops.Inventory = [7]bootstrapStageReservation{} // Caller-owned future input changed.
		if q.Reserved != expected[int(q.Stage)-1] {
			return errors.New("mutated request reservation")
		}
		q.Reserved.Bytes = math.MaxInt64 // A private callback request cannot repair the plan.
		return check(ctx, q)
	}
	m.change = func(q bootstrapStageRequest, _ *bootstrapStageResult) error {
		m.ops.Inventory[6] = bootstrapStageReservation{Primary: math.MaxInt, Processes: math.MaxInt, Bytes: math.MaxInt64}
		if q.Reserved != expected[int(q.Stage)-1] {
			return errors.New("later run borrowed caller-mutated plan")
		}
		return nil
	}
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted || r.Reserved != expected || len(m.called) != 7 {
		t.Fatal("callback rewrote frozen complete inventory", e)
	}
}

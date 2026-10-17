// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBootstrapPermitInvalidBeforeCallbacks(t *testing.T) {
	for _, mode := range []string{"missing", "host-zero", "host-negative", "host-max", "host-over-cap", "host-short", "transfer-zero", "transfer-negative", "transfer-max", "transfer-exhausts", "teardown-zero", "teardown-negative", "teardown-max", "teardown-exhausts", "vm", "controller", "input", "source", "abi", "plan", "entry", "missing-vm", "missing-controller"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			m.preparePermit()
			facts, entry := m.ops.Permit.facts, m.ops.Entry
			switch mode {
			case "host-zero":
				facts.HostRemaining = 0
			case "host-negative":
				facts.HostRemaining = -time.Nanosecond
			case "host-max":
				facts.HostRemaining = time.Duration(math.MaxInt64)
			case "host-over-cap":
				facts.HostRemaining = 1800*time.Second + time.Nanosecond
			case "host-short":
				facts.HostRemaining = 1200*time.Second - time.Nanosecond
			case "transfer-zero":
				facts.TransferEntry = 0
			case "transfer-negative":
				facts.TransferEntry = -time.Second
			case "transfer-max":
				facts.TransferEntry = time.Duration(math.MaxInt64)
			case "transfer-exhausts":
				facts.TransferEntry = facts.HostRemaining
			case "teardown-zero":
				facts.HostTeardown = 0
			case "teardown-negative":
				facts.HostTeardown = -time.Second
			case "teardown-max":
				facts.HostTeardown = time.Duration(math.MaxInt64)
			case "teardown-exhausts":
				facts.HostTeardown = facts.HostRemaining - facts.TransferEntry
			case "vm":
				facts.Binding.VM[0] ^= 1
			case "controller":
				facts.Binding.Controller[0] ^= 1
			case "input":
				facts.Binding.Inputs[0] ^= 1
			case "source":
				facts.Binding.SupervisorSource[0] ^= 1
			case "abi":
				facts.Binding.ABI.ESRCH++
			case "plan":
				facts.Inventory[6].Bytes++
			case "entry":
				entry = entry.Add(time.Nanosecond)
			case "missing-vm":
				m.b.VM = [32]byte{}
			case "missing-controller":
				m.b.Controller = [32]byte{}
			}
			m.ops.Permit = newBootstrapRunPermit(facts, entry)
			if mode == "missing" {
				m.ops.Permit = nil
			}
			callbacks := 0
			m.ops.Now = func() time.Time { callbacks++; return m.now }
			m.ops.Check = func(context.Context, bootstrapStageRequest) error { callbacks++; return nil }
			r, e := m.run(context.Background())
			if e == nil || r.PolicyAccepted || !r.RequiresVMTeardown || callbacks != 0 || !r.Permit.Attempted || r.Permit.Projected ||
				r.Permit.Consumed != (mode != "missing") || len(m.called) != 0 || r.Compiles != 0 {
				t.Fatal("invalid permit reached callbacks or lost attempted/consumed facts", e)
			}
			if mode != "missing" && (r.Permit.Original != facts || r.Permit.Entry != entry) {
				t.Fatal("failed original permit normalized/replaced")
			}
			if mode != "missing" {
				_, again := m.ops.Permit.consume(m.b, m.ops.Inventory, m.ops.Entry)
				if again == nil || !strings.Contains(again.Error(), "already consumed") {
					t.Fatal("failed permit renewed", again)
				}
			}
		})
	}
}

func TestBootstrapPermitProjectionChargesOriginalEntry(t *testing.T) {
	for _, allowance := range []time.Duration{1200 * time.Second, 1800 * time.Second} {
		t.Run(allowance.String(), func(t *testing.T) {
			m := newAdmissionModel(t)
			m.hostGuard = m.ops.Entry.Add(allowance - 120*time.Second)
			m.preparePermit()
			original := m.ops.Permit.facts
			m.now = m.now.Add(30 * time.Second) // Input/setup already consumed guest time.
			r, e := m.run(context.Background())
			if e != nil || !r.PolicyAccepted || !r.Permit.Consumed || !r.Permit.Projected || r.Permit.Original != original ||
				r.Permit.HostGuardDeadline != m.hostGuard || r.PreparationUsed != 33*time.Second || len(m.requests) != 7 {
				t.Fatal("permit projected a fresh window or lost originals", e)
			}
			for _, q := range m.requests {
				if q.HostGuardDeadline != m.hostGuard || q.GuestDeadline != m.ops.Entry.Add(1080*time.Second) {
					t.Fatal("later stage renewed permit/guest epoch")
				}
			}
			if m.requests[0].PreparationLeft != 90*time.Second {
				t.Fatal("preflight input time not charged")
			}
		})
	}
}

func TestBootstrapPermitCannotCrossCoordinatorOrFailure(t *testing.T) {
	for _, mode := range []string{"accepted", "nil-context", "cancelled-context", "missing-callback", "bad-source", "bad-binding"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			m.preparePermit()
			ctx := context.Background()
			switch mode {
			case "nil-context":
				ctx = nil
			case "cancelled-context":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "missing-callback":
				m.ops.Validate = nil
			case "bad-source":
				m.ops.ProjectSources[0].Data[0] ^= 1
			case "bad-binding":
				m.b.Inputs[0] ^= 1
			}
			first, e := m.run(ctx)
			if !first.Permit.Consumed || (e == nil) != (mode == "accepted") {
				t.Fatal("entry attempt did not consume permit once", e)
			}
			calls := len(m.called)
			second, e := new(bootstrapAdmission).run(context.Background(), m.b, [4]string{}, m.ops)
			if e == nil || !strings.Contains(e.Error(), "already consumed") || second.Permit.Consumed || second.Permit.Projected || len(m.called) != calls {
				t.Fatal("another coordinator reused permit after completion/failure", e)
			}
		})
	}
}

func TestBootstrapPermitConcurrentConsumptionAndBusy(t *testing.T) {
	m := newAdmissionModel(t)
	m.preparePermit()
	p := m.ops.Permit
	p.mu.Lock()
	r, e := p.consume(m.b, m.ops.Inventory, m.ops.Entry)
	p.mu.Unlock()
	if e == nil || r.Consumed || r.Projected || !strings.Contains(e.Error(), "busy") {
		t.Fatal("busy permit authorized projection", e)
	}
	results := make(chan bootstrapPermitReceipt, 16)
	var group sync.WaitGroup
	for i := 0; i < 16; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			r, _ := p.consume(m.b, m.ops.Inventory, m.ops.Entry)
			results <- r
		}()
	}
	group.Wait()
	close(results)
	consumed, projected := 0, 0
	for r := range results {
		if r.Consumed {
			consumed++
		}
		if r.Projected {
			projected++
		}
	}
	if consumed != 1 || projected != 1 {
		t.Fatal("shared permit was not single-use", consumed, projected)
	}
}

func TestBootstrapPermitFrozenValuesAndMonotonicEpoch(t *testing.T) {
	m := newAdmissionModel(t)
	m.preparePermit()
	facts, entry := m.ops.Permit.facts, m.ops.Entry
	p := newBootstrapRunPermit(facts, entry)
	facts.Binding.VM = [32]byte{}
	facts.HostRemaining = 0
	r, e := p.consume(m.b, m.ops.Inventory, entry)
	if e != nil || r.Original.Binding != m.b || r.Original.HostRemaining != 1800*time.Second {
		t.Fatal("caller values changed frozen permit", e)
	}
	r.Original.Binding.Controller = [32]byte{}
	if p.facts.Binding != m.b {
		t.Fatal("receipt owns permit backing storage")
	}
	// Actual host monotonic Time value, not a native VM/time qualification. An
	// equal wall timestamp stripped of its monotonic component is a changed epoch.
	now := time.Now()
	p = newBootstrapRunPermit(m.ops.Permit.facts, now)
	if now == now.Round(0) {
		t.Fatal("host clock lacks monotonic test premise")
	}
	if r, e := p.consume(m.b, m.ops.Inventory, now.Round(0)); e == nil || !r.Consumed || r.Projected {
		t.Fatal("wall-time reconstruction renewed entry", e)
	}
}

func TestBootstrapPermitCallerMutationCannotExtendProjection(t *testing.T) {
	m := newAdmissionModel(t)
	m.preparePermit()
	original := m.ops.Permit.facts
	clock := m.ops.Now
	m.ops.Now = func() time.Time {
		m.ops.Entry = m.now.Add(time.Hour)
		m.ops.Permit = newBootstrapRunPermit(bootstrapPermitFacts{}, m.ops.Entry)
		return clock()
	}
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted || r.Permit.Original != original || r.Permit.Entry != time.Unix(1000, 0) || r.Permit.HostGuardDeadline != m.hostGuard {
		t.Fatal("caller mutation changed consumed projection", e)
	}
}

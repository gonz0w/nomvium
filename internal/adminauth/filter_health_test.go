// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func filterHealthPending(updating filterState) filterState {
	next := updating
	next.Phase, next.Manual = "Pending", publisherDigest(nil)
	next.Pending = &filtering.Candidate{Generation: next.MaxGeneration, Catalog: next.Catalog, RPZ: next.RPZ}
	next.Manifest = &filtering.Manifest{Sources: slices.Clone(next.Sources)}
	if next.Operation == "" {
		next.Manual = next.AckManual
		next.Manifest.Runs = []filtering.RunReceipt{{Bytes: 7, Rows: 1, SHA256: publisherDigest([]byte("a.b.\t0\n"))}}
	}
	return next
}

func TestFilterFeedHealthStartup(t *testing.T) {
	for _, tc := range []struct {
		name, phase, operation, failure string
		attempt, success                uint64
		valid                           bool
	}{
		{"initial", "Clean", "", "", 0, 0, true},
		{"success", "Clean", "", "", 100000, 100000, true},
		{"first-rejection", "Clean", "", "source-rejected", 1, 0, true},
		{"missing-attempt", "Clean", "", "source-rejected", 0, 0, false},
		{"rejected-success", "Clean", "", "source-rejected", 100000, 100000, false},
		{"future-success", "Clean", "", "", 100000, 100001, false},
		{"first-reservation", "Updating", "", "", 1, 0, true},
		{"missing-reservation-time", "Updating", "", "", 0, 0, false},
		{"early-success", "Updating", "", "", 100000, 100000, false},
		{"previous-success", "Pending", "", "", 100000, 10000, true},
		{"missing-pending-time", "Pending", "", "", 0, 0, false},
		{"unsettled-success", "Pending", "", "", 100000, 100000, false},
		{"manual-before-feed", "Updating", "Manual", "", 0, 0, true},
		{"manual-after-success", "Pending", "Manual", "", 100000, 100000, true},
		{"manual-after-rejection", "Pending", "Manual", "source-rejected", 100000, 10000, true},
		{"manual-missing-attempt", "Updating", "Manual", "source-rejected", 0, 0, false},
		{"manual-rejected-success", "Pending", "Manual", "source-rejected", 100000, 100000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, files := filterStoreWithRoles(t, true)
			s.disk.closeLock()
			state := *s.state
			state.Phase, state.Operation = tc.phase, tc.operation
			state.LastAttempt, state.LastSuccess, state.Failure = tc.attempt, tc.success, tc.failure
			if tc.phase != "Clean" {
				state.MaxGeneration++
			}
			if tc.phase == "Pending" {
				state = filterHealthPending(state)
			}
			data, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			node := files.nodes[filterNames()[8]]
			node.data, node.facts.size = bytes.Clone(data), int64(len(data))
			got, err := openFilterStore(files)
			defer got.disk.closeLock()
			defer got.disk.closeStartup()
			if tc.valid && (err != nil || got.ready() != (tc.phase == "Clean")) || !tc.valid && err != ErrConfiguration {
				t.Fatalf("unexpected admission: %v", err)
			}
			if len(files.trace) != 0 || !bytes.Equal(node.data, data) {
				t.Fatal("startup changed the stored evidence")
			}
		})
	}
}

func TestFilterManualPreservesFeedEvidence(t *testing.T) {
	for _, step := range []string{"reserve", "reject", "complete"} {
		for _, change := range []string{"attempt", "success", "failure", "receipt"} {
			t.Run(step+"/"+change, func(t *testing.T) {
				s, f := filterStoreWithRoles(t, true)
				defer s.disk.closeLock()
				clean := *s.state
				clean.LastAttempt, clean.LastSuccess, clean.Failure = 100000, 10000, "source-rejected"
				if err := s.put(clean); err != nil {
					t.Fatal(err)
				}
				clean.MaxGeneration++
				next := clean
				next.Phase, next.Operation = "Updating", "Manual"
				if step != "reserve" {
					if err := s.put(next); err != nil {
						t.Fatal(err)
					}
					if step == "complete" {
						pending := filterHealthPending(next)
						if err := s.put(pending); err != nil {
							t.Fatal(err)
						}
						clean.Previous = &filterPrevious{Generation: clean.AckGeneration, Catalog: clean.Catalog, RPZ: clean.RPZ, Manual: clean.AckManual}
						clean.AckGeneration, clean.AckManual = clean.MaxGeneration, pending.Manual
					}
					next = clean
				}
				switch change {
				case "attempt":
					next.LastAttempt++
				case "success":
					next.LastSuccess++
				case "failure":
					next.Failure = ""
				case "receipt":
					next.Sources = slices.Clone(next.Sources)
					next.Sources[0].SHA256 = publisherDigest([]byte("other.test"))
				}
				if !next.validate(s.policy, s.policyHash) {
					t.Fatal("fixture must be valid in isolation")
				}
				prior, writes, current := s.state, len(f.trace), f.nodes[filterNames()[8]]
				if err := s.put(next); err != ErrUnavailable || len(f.trace) != writes || s.state != prior ||
					!f.lockHeld || f.nodes[filterNames()[8]] != current || f.nodes[filterNext] != nil {
					t.Fatalf("manual write changed feed evidence: %v %v", err, f.trace)
				}
			})
		}
	}
}

func TestFilterPendingCompletion(t *testing.T) {
	for _, change := range []string{"none", "updating", "old", "maximum", "catalog", "rpz", "manual", "receipt",
		"missing-previous", "previous", "attempt", "success", "failure"} {
		t.Run(change, func(t *testing.T) {
			s, f := newFilterStoreFixture(t)
			defer s.disk.closeLock()
			old := *s.state
			updating := old
			updating.Phase, updating.MaxGeneration, updating.LastAttempt = "Updating", 8, 100000
			if err := s.put(updating); err != nil {
				t.Fatal(err)
			}
			pending := filterHealthPending(updating)
			pending.Pending.Catalog.SHA256 = publisherDigest([]byte("catalog"))
			pending.Pending.RPZ.SHA256 = publisherDigest([]byte("rpz"))
			pending.Manifest.Sources[0].SHA256 = publisherDigest([]byte("fresh"))
			if err := s.put(pending); err != nil {
				t.Fatal(err)
			}
			next := updating
			next.Phase, next.AckGeneration, next.LastSuccess = "Clean", 8, 100000
			next.Catalog, next.RPZ = pending.Pending.Catalog, pending.Pending.RPZ
			next.Sources = slices.Clone(pending.Manifest.Sources)
			next.Settlement = publisherDigest([]byte("settled"))
			next.Previous = &filterPrevious{Generation: old.AckGeneration, Catalog: old.Catalog, RPZ: old.RPZ, Manual: old.AckManual}
			switch change {
			case "updating":
				next = updating
			case "old":
				next = old
			case "maximum":
				next.MaxGeneration++
			case "catalog":
				next.Catalog = old.Catalog
			case "rpz":
				next.RPZ = old.RPZ
			case "manual":
				next.AckManual = publisherDigest(nil)
			case "receipt":
				next.Sources = old.Sources
			case "missing-previous":
				next.Previous = nil
			case "previous":
				next.Previous.Catalog = next.Catalog
			case "attempt":
				next.LastAttempt++
			case "success":
				next.LastSuccess--
			case "failure":
				next.LastSuccess, next.Failure = 0, "source-rejected"
			}
			if !next.validate(s.policy, s.policyHash) {
				t.Fatal("fixture must be valid in isolation")
			}
			ledger := f.nodes[filterNames()[8]]
			err := s.put(next)
			if change == "none" {
				if err != nil || !s.ready() || !s.matchesCommit(next) {
					t.Fatalf("completion refused: %v", err)
				}
			} else if err != ErrUnavailable || len(f.trace) != 2 || !f.lockHeld || f.nodes[filterNames()[8]] != ledger ||
				f.nodes[filterNext] != nil || !s.pendingCurrent() {
				t.Fatalf("unrelated completion: err=%v writes=%v", err, f.trace)
			}
		})
	}
}

func TestFilterDailyFeedHealth(t *testing.T) {
	s, f := newFilterStoreFixture(t)
	s.disk.closeLock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		now              uint64
		fault            string
		want             error
		attempt, success uint64
		failure          string
		ack              uint32
	}{
		{100000, "", nil, 100000, 100000, "", 8},
		{99999, "", ErrUnavailable, 100000, 100000, "", 8},
		{186399, "", ErrUnavailable, 100000, 100000, "", 8},
		{186400, "source", ErrInput, 186400, 100000, "source-rejected", 8},
		{272799, "", ErrUnavailable, 186400, 100000, "source-rejected", 8},
		{272800, "", nil, 272800, 272800, "", 10},
	} {
		store, err := openFilterStore(f)
		if err != nil {
			t.Fatal(err)
		}
		f.trace = nil
		job, native := &filterJobFixture{store: store, fault: tc.fault}, &filterNativeFixture{}
		err = runFilterRefresh(ctx, store, job, native, tc.now)
		if tc.want == ErrUnavailable {
			// The caller still owns the unopened job on a clock refusal.
			store.disk.closeLock()
			if len(job.trace) != 0 || len(f.trace) != 0 {
				t.Fatalf("early attempt started work at %d: %v", tc.now, f.trace)
			}
		}
		wantCalls := 0
		if tc.want == nil {
			wantCalls = 1
		}
		var durable filterState
		if json.Unmarshal(f.nodes[filterNames()[8]].data, &durable) != nil || err != tc.want || durable.Phase != "Clean" ||
			durable.LastAttempt != tc.attempt || durable.LastSuccess != tc.success || durable.Failure != tc.failure ||
			durable.AckGeneration != tc.ack || native.calls != wantCalls || f.lockHeld {
			t.Fatalf("time=%d err=%v trace=%v ack=%d native=%d locked=%t", tc.now, err, f.trace, durable.AckGeneration, native.calls, f.lockHeld)
		}
	}
}

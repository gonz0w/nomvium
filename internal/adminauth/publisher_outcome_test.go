// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func publisherOutcomeGoldens(t *testing.T) (string, string) {
	t.Helper()
	data, err := os.ReadFile("testdata/publisher-outcome-freeze.json")
	if err != nil {
		t.Fatal(err)
	}
	var freeze struct {
		Applied string `json:"golden_applied"`
		NoApply string `json:"golden_no_apply_after_applied_history"`
	}
	if json.Unmarshal(data, &freeze) != nil || len(freeze.Applied) != 177 || len(freeze.NoApply) != 177 {
		t.Fatal("independent pre-code literals missing")
	}
	return freeze.Applied, freeze.NoApply
}

func TestPublisherOutcomeCannotRetryDelivery(t *testing.T) {
	applied, _ := publisherOutcomeGoldens(t)
	r, _ := parsePublisherOutcomeRecord([]byte(applied))
	for _, mode := range []string{"success", "nil", "partial", "error", "panic"} {
		t.Run(mode, func(t *testing.T) {
			o := &publisherOutcome{record: r, stamp: &publisherAppliedStamp, delivery: new(atomic.Bool)}
			copy := *o
			calls := 0
			var first io.Writer = publisherOutcomeWriterFunc(func(p []byte) (int, error) {
				calls++
				switch mode {
				case "partial":
					return len(p) - 1, nil
				case "error":
					return len(p), errors.New("synthetic")
				case "panic":
					panic("synthetic")
				}
				return len(p), nil
			})
			if mode == "nil" {
				first = nil
			}
			err := o.write(first)
			if (err == nil) != (mode == "success") {
				t.Fatal("wrong initial result", err)
			}
			wantCalls := 1
			if mode == "nil" {
				wantCalls = 0
			}
			retry := publisherOutcomeWriterFunc(func(p []byte) (int, error) { calls++; return len(p), nil })
			sameErr, copyErr := o.write(retry), copy.write(retry)
			if sameErr != ErrUnavailable || copyErr != ErrUnavailable || calls != wantCalls {
				t.Fatalf("outcome delivery retried: mode=%s calls=%d", mode, calls)
			}
		})
	}
}

func TestPublisherOutcomeConcurrentCopiesShareAttempt(t *testing.T) {
	applied, _ := publisherOutcomeGoldens(t)
	r, _ := parsePublisherOutcomeRecord([]byte(applied))
	o := &publisherOutcome{record: r, stamp: &publisherAppliedStamp, delivery: new(atomic.Bool)}
	var calls, successes atomic.Int32
	var workers sync.WaitGroup
	start := make(chan struct{})
	writer := publisherOutcomeWriterFunc(func(p []byte) (int, error) { calls.Add(1); return len(p), nil })
	for range 16 {
		copy := *o
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			if copy.write(writer) == nil {
				successes.Add(1)
			}
		}()
	}
	close(start)
	workers.Wait()
	if calls.Load() != 1 || successes.Load() != 1 {
		t.Fatalf("copies emitted repeated results: calls=%d successes=%d", calls.Load(), successes.Load())
	}
}

func TestPublisherOutcomeCanonicalRecord(t *testing.T) {
	applied, noApply := publisherOutcomeGoldens(t)
	for _, golden := range []string{applied, noApply} {
		r, err := parsePublisherOutcomeRecord([]byte(golden))
		if err != nil {
			t.Fatal("independent literal refused", err)
		}
		encoded, err := r.bytes()
		if err != nil || string(encoded) != golden {
			t.Fatal("literal changed", err)
		}
	}
	for _, epoch := range []string{"1", "18446744073709551615"} {
		if _, err := parsePublisherOutcomeRecord([]byte(strings.Replace(applied, " 4 ", " "+epoch+" ", 1))); err != nil {
			t.Fatal("positive uint64 boundary", err)
		}
	}
	maximum := strings.Replace(strings.Replace(applied, " 4 ", " 18446744073709551615 ", 1), " owner-a ", " "+strings.Repeat("z", 32)+" ", 1)
	if len(maximum) != 221 {
		t.Fatal("independent maximum changed")
	}
	if _, err := parsePublisherOutcomeRecord([]byte(maximum)); err != nil {
		t.Fatal("maximum canonical record", err)
	}
	bad := []string{"", strings.Repeat("x", 513), strings.Replace(applied, publisherOutcomeDomain, "nomvium1", 1), strings.Replace(applied, "Applied", "applied", 1), strings.Replace(applied, "Applied", "Clean", 1), strings.Replace(applied, " ", "\t", 1), strings.Replace(applied, " ", "  ", 1), strings.TrimSuffix(applied, "\n"), strings.Replace(applied, "\n", "\r\n", 1), strings.Replace(applied, "\n", " \n", 1), applied + "\n", applied + noApply, strings.TrimSuffix(applied, "\n") + " extra\n"}
	for _, epoch := range []string{"0", "04", "+4", "-4", "0x4", "18446744073709551616"} {
		bad = append(bad, strings.Replace(applied, " 4 ", " "+epoch+" ", 1))
	}
	for _, id := range []string{"", strings.Repeat("a", 33), "0owner", "-owner", "Owner", "owner_a", "ow ner", "ownér"} {
		bad = append(bad, strings.Replace(applied, " owner-a ", " "+id+" ", 1))
	}
	for _, hash := range []string{strings.Repeat("A", 64), strings.Repeat("0", 64), strings.Repeat("a", 63), "sha256:" + strings.Repeat("a", 64), strings.Repeat("g", 64)} {
		bad = append(bad, strings.Replace(applied, strings.Repeat("a", 64), hash, 1), strings.Replace(applied, strings.Repeat("b", 64), hash, 1))
	}
	for i, text := range bad {
		if _, err := parsePublisherOutcomeRecord([]byte(text)); err == nil {
			t.Fatalf("noncanonical data accepted at case%d", i)
		}
	}
}

type publisherOutcomeWriterFunc func([]byte) (int, error)

func (f publisherOutcomeWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestPublisherOutcomeDataCannotIssueBranch(t *testing.T) {
	applied, _ := publisherOutcomeGoldens(t)
	r, err := parsePublisherOutcomeRecord([]byte(applied))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	for _, candidate := range []*publisherOutcome{nil, {}, {record: r},
		{record: r, delivery: new(atomic.Bool)},
		{record: r, stamp: new(byte), delivery: new(atomic.Bool)},
		{record: r, stamp: &publisherNoApplyStamp, delivery: new(atomic.Bool)},
		{record: r, stamp: &publisherAppliedStamp}} {
		if candidate.write(&output) == nil || output.Len() != 0 {
			t.Fatal("plain/copied/incorrectly stamped data issued a branch")
		}
	}
}

func TestPublisherOutcomeOneWriteAndUncertainty(t *testing.T) {
	applied, _ := publisherOutcomeGoldens(t)
	r, err := parsePublisherOutcomeRecord([]byte(applied))
	if err != nil {
		t.Fatal(err)
	}
	// Package-private wire fixture only. Real production stamps are attached by
	// the coordinator's actual branches, never by parsing or configuration.
	for _, mode := range []string{"success", "zero", "partial", "negative", "oversize", "partial-error", "full-error", "panic"} {
		t.Run(mode, func(t *testing.T) {
			o := &publisherOutcome{record: r, stamp: &publisherAppliedStamp, delivery: new(atomic.Bool)}
			calls := 0
			writer := publisherOutcomeWriterFunc(func(p []byte) (int, error) {
				calls++
				if string(p) != applied {
					t.Fatal("noncanonical output")
				}
				switch mode {
				case "zero":
					return 0, nil
				case "partial":
					return len(p) - 1, nil
				case "negative":
					return -1, nil
				case "oversize":
					return len(p) + 1, nil
				case "partial-error":
					return 1, errors.New("fixture-only detail")
				case "full-error":
					return len(p), errors.New("fixture-only detail")
				case "panic":
					panic("fixture-only detail")
				}
				return len(p), nil
			})
			err := o.write(writer)
			if calls != 1 || (err == nil) != (mode == "success") || err != nil && err != ErrUnavailable {
				t.Fatal("write retried, leaked detail or promoted uncertainty", calls, err)
			}
			copy := *o
			if err := copy.write(writer); err != ErrUnavailable || calls != 1 {
				t.Fatal("completed or uncertain write refunded its attempt", calls, err)
			}
		})
	}
	o := &publisherOutcome{record: r, stamp: &publisherAppliedStamp, delivery: new(atomic.Bool)}
	if o.write(nil) == nil {
		t.Fatal("nil writer accepted")
	}
}

func TestPublisherOutcomeStalledWriterStaysOwned(t *testing.T) {
	applied, _ := publisherOutcomeGoldens(t)
	r, _ := parsePublisherOutcomeRecord([]byte(applied))
	o := &publisherOutcome{record: r, stamp: &publisherAppliedStamp, delivery: new(atomic.Bool)}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error("released writer failed", err)
		}
	}()
	go func() {
		done <- o.write(publisherOutcomeWriterFunc(func(p []byte) (int, error) {
			close(entered)
			<-release
			return len(p), nil
		}))
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("controlled writer not entered")
	}
	select {
	case err := <-done:
		done <- err // Preserve the one join for unconditional cleanup below.
		t.Fatal("stalled writer manufactured completion")
	default:
	}
	copy := *o
	calls := 0
	if err := copy.write(publisherOutcomeWriterFunc(func(p []byte) (int, error) { calls++; return len(p), nil })); err != ErrUnavailable || calls != 0 {
		t.Fatal("stalled delivery allowed a copied result to write again", err, calls)
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"math"
	"strings"
	"testing"
	"time"
)

type observedReads struct {
	ownerFiles
	read func(int, []byte, int64) (int, error)
}

func (f observedReads) pread(fd int, b []byte, off int64) (int, error) {
	return f.read(fd, b, off)
}

func TestRecordReadNodeBounds(t *testing.T) {
	t.Run("no-room-for-probe", func(t *testing.T) {
		var s recordStore
		s.facts[8].size = math.MaxInt
		if got, err := s.readNode(8, math.MaxInt); err != ErrConfiguration || got != nil {
			t.Fatalf("data=%q err=%v", got, err)
		}
	})
	for _, tc := range []struct {
		name          string
		size          int64
		first, second string
		wantCalls     int
		wantOK        bool
	}{
		{"negative", -1, "", "", 0, false},
		{"empty", 0, "", "", 0, false},
		{"over-limit", 5, "", "", 0, false},
		{"large", math.MaxInt64, "", "", 0, false},
		{"one", 1, "x", "x", 2, true},
		{"limit", 4, "abcd", "abcd", 2, true},
		{"first-growth", 2, "abcd", "", 1, false},
		{"second-growth", 2, "ab", "abcd", 2, false},
		{"limit-growth", 4, "abcd", "abcde", 2, false},
		{"first-short", 2, "a", "", 1, false},
		{"second-short", 2, "ab", "a", 2, false},
		{"first-error", 2, "ab!", "", 1, false},
		{"second-error", 2, "ab", "ab!", 2, false},
		{"changed", 2, "ab", "ac", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			s := recordStore{files: observedReads{read: func(fd int, b []byte, off int64) (int, error) {
				calls++
				if calls > tc.wantCalls || fd != 23 || off != 0 || int64(len(b)) != tc.size+1 || cap(b) != len(b) {
					t.Fatalf("read %d fd=%d off=%d len=%d cap=%d", calls, fd, off, len(b), cap(b))
				}
				// A trailing ! injects an error alongside the expected bytes.
				data := []string{tc.first, tc.second}[calls-1]
				if partial, fail := strings.CutSuffix(data, "!"); fail {
					return copy(b, partial), ErrUnavailable
				}
				return copy(b, data), nil
			}}}
			s.held[8], s.facts[8].size = 23, tc.size
			got, err := s.readNode(8, 4)
			if calls != tc.wantCalls || tc.wantOK && (err != nil || string(got) != tc.first) ||
				!tc.wantOK && (err != ErrConfiguration || got != nil) {
				t.Fatalf("reads=%d data=%q err=%v", calls, got, err)
			}
		})
	}
}

func TestFilterLedgerReadBudget(t *testing.T) {
	for _, tc := range []struct {
		name, fault, trace string
		ack                uint32
	}{
		{"refresh", "", "Updating,Pending,Clean", 8},
		{"reject", "source", "Updating,Clean", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial, f := newFilterStoreFixture(t)
			initial.disk.closeLock()
			var calls, requested, budget, mismatches int
			s, err := openFilterStore(observedReads{ownerFiles: f, read: func(fd int, b []byte, off int64) (int, error) {
				want := len(f.fd[fd].data) + 1
				calls++
				requested += len(b)
				budget += want
				if len(b) != want || cap(b) != want || off != 0 {
					mismatches++
				}
				return f.pread(fd, b, off)
			}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err = runFilterRefresh(ctx, s, &filterJobFixture{store: s, fault: tc.fault}, &filterNativeFixture{}, 100000)
			if (err != nil) != (tc.fault != "") || strings.Join(f.trace, ",") != tc.trace || f.lockHeld ||
				s.state.AckGeneration != tc.ack || !bytes.Equal(s.disk.staged, f.nodes[filterNames()[8]].data) {
				t.Fatalf("err=%v trace=%v ack=%d held=%t", err, f.trace, s.state.AckGeneration, f.lockHeld)
			}
			t.Logf("%d reads requested %d bytes, budget %d", calls, requested, budget)
			// Three startup files, then the three inputs, stage and committed file per write.
			if calls != 2*(3+5*len(f.trace)) || mismatches != 0 {
				t.Fatalf("%d reads outside the observed size plus one byte", mismatches)
			}
		})
	}
}

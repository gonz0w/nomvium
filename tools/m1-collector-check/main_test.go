// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"runtime"
	"testing"
	"time"
)

func TestAbsolutePacingAcrossStall(t *testing.T) {
	start := time.Unix(0, 0)
	now := start
	sleeps := 0
	result := measurePacing(func() time.Time { return now }, func(delay time.Duration) {
		now = now.Add(delay)
		sleeps++
		if sleeps == 1 {
			now = now.Add(3 * spacing)
		}
	})
	for i, stream := range result.Streams {
		want := streamTiming{Slots: 256}
		if i >= 1 && i <= 3 {
			want.Expired = 1
			want.MaxLagNS = int64(4-i) * spacing.Nanoseconds()
		}
		if stream != want {
			t.Errorf("stream %d = %+v, want %+v", i, stream, want)
		}
	}
	if elapsed := now.Sub(start); elapsed != (slotCount-1)*spacing {
		t.Fatalf("final slot drifted to %v", elapsed)
	}
}

func TestAvailableBytes(t *testing.T) {
	for _, tc := range []struct {
		size   uint32
		blocks int64
		want   uint64
		valid  bool
	}{
		{4096, 3, 12288, true}, {4096, 0, 0, true}, {4096, -1, 0, false},
		{0, 1, 0, false}, {2, math.MaxInt64, math.MaxUint64 - 1, true},
		{3, math.MaxInt64, 0, false},
	} {
		got, err := availableBytes(tc.size, tc.blocks)
		if (err == nil) != tc.valid || got != tc.want {
			t.Errorf("availableBytes(%d, %d) = %d, %v", tc.size, tc.blocks, got, err)
		}
	}
}

func TestCapacityReceiptOnShortfall(t *testing.T) {
	for _, tc := range []struct {
		bytes, files    uint64
		readOnly, valid bool
	}{
		{1024, 3, false, true}, {1023, 3, false, false},
		{1024, 2, false, false}, {1024, 3, true, false},
	} {
		snapshot := capacity{AvailableBytes: tc.bytes, AvailableFiles: tc.files,
			RequiredBytes: 1024, RequiredFiles: 3, ReadOnly: tc.readOnly, QuotasEnabled: true}
		var buf bytes.Buffer
		err := reportCapacity(json.NewEncoder(&buf), snapshot)
		var got capacity
		if (err == nil) != tc.valid || json.Unmarshal(buf.Bytes(), &got) != nil || got != snapshot {
			t.Errorf("snapshot %+v produced %q, %v", snapshot, buf.String(), err)
		}
	}
}

func TestCommandRefusals(t *testing.T) {
	cases := [][]string{nil, {"pace", "extra"}, {"capacity", "/", "0", "1"}, {"capacity", "/", "1", "-1"}}
	if runtime.GOOS != "openbsd" {
		cases = append(cases, []string{"capacity", "/example", "1000", "10"})
	}
	for _, args := range cases {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

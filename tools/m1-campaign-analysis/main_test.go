// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func wire(buf []byte, r record) []byte {
	q, a := 1, 1
	if r.status == timedOut {
		a = 0
	}
	if r.status == unsent {
		q, a = 0, 0
	}
	b := buf[:headerBytes+q+a]
	binary.BigEndian.PutUint32(b, r.slot)
	binary.BigEndian.PutUint32(b[4:], r.sent)
	binary.BigEndian.PutUint32(b[8:], r.ended)
	b[12] = r.status
	binary.BigEndian.PutUint16(b[13:], uint16(q))
	binary.BigEndian.PutUint16(b[15:], uint16(a))
	return b
}

func generated(slots, base uint32) chunkSource {
	return func(visit func([]byte) error) error {
		buf := make([]byte, chunkBytes)
		used := 0
		for slot := range slots {
			if len(buf)-used < headerBytes+2 {
				if err := visit(buf[:used]); err != nil {
					return err
				}
				used = 0
			}
			used += len(wire(buf[used:], record{slot: slot, ended: base + slot%100}))
		}
		return visit(buf[:used])
	}
}

func TestMinuteAndWholeAccounting(t *testing.T) {
	const n = minuteSlots + 2
	// Slot 29,999 can finish after the two slots in the following minute.
	source := func(visit func([]byte) error) error {
		buf := make([]byte, headerBytes+2)
		var data []byte
		for slot := range uint32(n) {
			if slot == minuteSlots-1 {
				continue
			}
			r := record{slot: slot, ended: slot % 100}
			switch slot {
			case minuteSlots:
				r.sent = 2500
				r.ended = 7000
			case minuteSlots + 1:
				r.status = unsent
				r.sent = math.MaxUint32
				r.ended = 0
			case 5:
				r.status = wrong
			}
			data = append(data, wire(buf, r)...)
			if len(data) > chunkBytes-2*(headerBytes+2) {
				if err := visit(data); err != nil {
					return err
				}
				data = data[:0]
			}
		}
		data = append(data, wire(buf, record{slot: minuteSlots - 1, status: timedOut, ended: deadlineUS})...)
		return visit(data)
	}
	var rows []intervalReport
	_, err := analyze(newMetrics(), intervalSpec{"test", n}, source, nil, nil, func(v any) error { rows = append(rows, v.(intervalReport)); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].End != minuteSlots || rows[1].First != minuteSlots || rows[1].End != n || rows[2].Kind != "interval_complete" {
		t.Fatal("bad interval boundaries")
	}
	first := rows[0].Groups
	last := rows[1].Groups
	whole := rows[2].Groups["aggregate"]
	if first["tcp6/private"].Timeout != 1 || last["udp4/cached"].Latency.P95 != 7000 || last["udp4/private"].Unsent != 1 || last["udp4/private"].Latency != nil || last["udp4/private"].MaxSend != nil {
		t.Fatal("bad cross-minute attribution")
	}
	if whole.Scheduled != n || whole.OK != n-3 || whole.Late != 1 || whole.Attempted != n-1 || whole.Replies != n-2 || whole.Wrong != 1 || whole.Timeout != 1 || whole.Unsent != 1 || *whole.MaxSend != 2500 || *whole.Latency != (latency{50, 95, 99, 7000}) {
		t.Fatalf("bad whole result %+v %+v", whole, whole.Latency)
	}
}

func TestRejectInvalidOrIncomplete(t *testing.T) {
	buf := make([]byte, headerBytes+2)
	m := newMetrics()
	for _, tc := range []struct {
		name    string
		slots   uint32
		records []record
	}{
		{"duplicate pending", 3, []record{{slot: 1}, {slot: 1}}},
		{"duplicate consumed", 2, []record{{}, {}}},
		{"late outside ring", 2000, []record{{slot: window}}},
		{"missing", 2, []record{{slot: 1}}},
		{"outside interval", 1, []record{{slot: 1}}},
		{"after deadline", 1, []record{{ended: deadlineUS + 1}}},
		{"send after terminal", 1, []record{{sent: 1}}},
		{"unsent sentinel", 1, []record{{status: unsent}}},
		{"timeout before deadline", 1, []record{{status: timedOut}}},
		{"unknown outcome", 1, []record{{status: 9}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data []byte
			for _, r := range tc.records {
				data = append(data, wire(buf, r)...)
			}
			var complete bool
			_, err := analyze(m, intervalSpec{"test", tc.slots}, func(v func([]byte) error) error { return v(data) }, nil, nil, func(v any) error { complete = complete || v.(intervalReport).Kind == "interval_complete"; return nil })
			if err == nil || complete {
				t.Fatal("invalid input accepted")
			}
		})
	}
	for _, data := range [][]byte{nil, buf[:headerBytes-1], wire(buf, record{})[:headerBytes]} {
		if _, _, err := decode(data); err == nil {
			t.Fatal("partial record accepted")
		}
	}
}

func TestDeadlineTieAndPartialOutput(t *testing.T) {
	const slots = window
	buf := make([]byte, 0, slots*(headerBytes+2))
	var scratch [headerBytes + 2]byte
	// The first slot times out just as slot 1,000 is scheduled.
	for slot := uint32(1); slot < slots; slot++ {
		buf = append(buf, wire(scratch[:], record{slot: slot})...)
	}
	buf = append(buf, wire(scratch[:], record{status: timedOut, ended: deadlineUS})...)
	m := newMetrics()
	read := func(visit func([]byte) error) error { return visit(buf) }
	result, err := analyze(m, intervalSpec{"tie", slots}, read, nil, nil, func(any) error { return nil })
	if err != nil || result["aggregate"].Scheduled != slots || result["aggregate"].Timeout != 1 {
		t.Fatal(result, err)
	}
	// A trailing partial header invalidates the interval after its last minute was emitted.
	buf = append(buf, 0)
	var kinds []string
	_, err = analyze(m, intervalSpec{"tie", slots}, read, nil, nil, func(v any) error {
		kinds = append(kinds, v.(intervalReport).Kind)
		return nil
	})
	if err == nil || len(kinds) != 1 || kinds[0] != "minute" {
		t.Fatal(kinds, err)
	}
}

func TestDirectoryAndDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "0000.bin")
	var capture []byte
	if err := generated(2048, 400)(func(b []byte) error { capture = append(capture, b...); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, capture, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"pilot", dir}, &out); err != nil {
		t.Fatal(err)
	}
	var final intervalReport
	rows := json.NewDecoder(&out)
	if err := rows.Decode(&final); err != nil {
		t.Fatal(err)
	}
	if err := rows.Decode(&final); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(capture)
	if final.Digest != hex.EncodeToString(h[:]) || final.Bytes != uint64(len(capture)) || final.Chunks != 1 {
		t.Fatal("bad identity")
	}
	if err := os.Rename(path, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	source := directorySource(dir, 2)
	if err := source(func([]byte) error { return nil }); err == nil {
		t.Fatal("missing numbered file accepted")
	}
	if err := os.Symlink("other", path); err != nil {
		t.Fatal(err)
	}
	if err := source(func([]byte) error { return nil }); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := run([]string{"campaign", dir, dir, dir, dir, dir, dir, dir}, io.Discard); err == nil {
		t.Fatal("reused campaign directory")
	}
}

func TestThresholdsAndRanks(t *testing.T) {
	for _, tc := range []struct {
		base, with uint32
		abs, rel   bool
	}{{10000, 11000, true, true}, {10000, 11001, true, false}, {20000, 20001, false, true}} {
		a := groups{"aggregate": {Latency: &latency{P95: tc.base}}}
		b := groups{"aggregate": {Latency: &latency{P95: tc.with}}}
		c := compare(a, b)["aggregate"]
		if *c.BothWithin20ms != tc.abs || *c.Within10Percent != tc.rel {
			t.Fatal(c)
		}
	}
	if compare(groups{"aggregate": {Latency: &latency{}}}, groups{"aggregate": {Latency: &latency{}}})["aggregate"].Within10Percent != nil || compare(nil, nil)["aggregate"].BothWithin20ms != nil {
		t.Fatal("undefined comparison")
	}
	if rank(43_200_000, 99) != 42_768_000 || rank(21, 95) != 20 {
		t.Fatal("rank rounding or overflow")
	}
	ioErr := errors.New("output failed")
	if _, err := analyze(newMetrics(), intervalSpec{"test", 2}, generated(2, 5), nil, nil, func(any) error { return ioErr }); !errors.Is(err, ioErr) {
		t.Fatal(err)
	}
}

var fullCampaign = flag.Bool("full-campaign", false, "exercise all campaign slots without saving capture files")

func TestGeneratedCampaign(t *testing.T) {
	specs := append([]intervalSpec(nil), campaign...)
	if !*fullCampaign {
		for i := range specs {
			specs[i].slots = 128
		}
	}
	var sources []chunkSource
	var total uint32
	for i, s := range specs {
		sources = append(sources, generated(s.slots, uint32(1000*(i+1))))
		total += s.slots
	}
	output, err := os.CreateTemp(t.TempDir(), "summary")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if err := runIntervals(specs, sources, "campaign", nil, nil, output); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	sc := bufio.NewScanner(io.TeeReader(output, h))
	var minutes, intervals, pairs int
	var covered uint32
	complete := false
	for sc.Scan() {
		var row struct {
			Kind     string
			Interval string
			End      uint32 `json:"end_slot_exclusive"`
			Groups   json.RawMessage
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if complete {
			t.Fatal("row after final marker")
		}
		switch row.Kind {
		case "minute":
			minutes++
		case "interval_complete":
			if intervals >= len(specs) || row.Interval != specs[intervals].name || row.End != specs[intervals].slots {
				t.Fatal("wrong interval")
			}
			var g groups
			if err := json.Unmarshal(row.Groups, &g); err != nil {
				t.Fatal(err)
			}
			if g["aggregate"].OK != row.End {
				t.Fatal("lost slots")
			}
			if *fullCampaign && g["aggregate"].Latency.P95 != uint32(1000*(intervals+1)+94) {
				t.Fatal("full interval p95")
			}
			covered += row.End
			intervals++
		case "paired_latency":
			var g map[string]comparison
			if err := json.Unmarshal(row.Groups, &g); err != nil {
				t.Fatal(err)
			}
			c := g["aggregate"]
			if (*c.Without > *c.With) != (pairs == 1) {
				t.Fatal("pair arm order")
			}
			pairs++
		case "campaign_complete":
			complete = true
		default:
			t.Fatal("unexpected output row")
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	wantMinutes := 0
	for _, s := range specs {
		wantMinutes += int((s.slots + minuteSlots - 1) / minuteSlots)
	}
	if !complete || intervals != 7 || pairs != 3 || minutes != wantMinutes || covered != total {
		t.Fatal("incomplete campaign")
	}
	t.Logf("slots=%d intervals=%d minutes=%d pairs=%d output_sha256=%x", total, intervals, minutes, pairs, h.Sum(nil))
}

func FuzzRecord(f *testing.F) {
	f.Add(wire(make([]byte, headerBytes+2), record{slot: 15, ended: 2500}))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, n, err := decode(data)
		if err == nil && (n < headerBytes || n > len(data) || r.ended > deadlineUS) {
			t.Fatalf("invalid accepted record %+v", r)
		}
	})
}

func TestBaselinePairsBeforeSoak(t *testing.T) {
	specs := append([]intervalSpec(nil), baselineArms...)
	var sources []chunkSource
	for i := range specs {
		specs[i].slots = 8
		var data []byte
		for slot := range uint32(8) {
			r := record{slot: slot, ended: uint32(i+1) * 100}
			if slot == 0 {
				switch i {
				case 1:
					r.sent = 1 // Fast successful response after a late send.
				case 2:
					r.status = wrong
				case 4:
					r.status, r.sent = unsent, math.MaxUint32
				}
			}
			data = append(data, wire(make([]byte, headerBytes+2), r)...)
		}
		sources = append(sources, func(visit func([]byte) error) error { return visit(data) })
	}
	var out bytes.Buffer
	if err := runIntervals(specs, sources, "baselines", nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	var intervals, pairs int
	var last string
	for dec.More() {
		var row struct {
			Kind       string
			Interval   string
			Pair       int
			OnTime     *bool `json:"both_arms_all_sent_on_time"`
			RecordedOK *bool `json:"both_arms_all_recorded_ok"`
			Groups     json.RawMessage
		}
		if err := dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		last = row.Kind
		switch row.Kind {
		case "interval_complete":
			if intervals >= len(specs) || row.Interval != specs[intervals].name {
				t.Fatal("wrong arm order", row.Interval)
			}
			intervals++
		case "paired_latency":
			pairs++
			if row.Pair != pairs || row.OnTime == nil || row.RecordedOK == nil || *row.OnTime != (pairs == 2) || *row.RecordedOK != (pairs == 1) {
				t.Fatal("incorrect pair outcomes", pairs)
			}
			var g map[string]comparison
			if err := json.Unmarshal(row.Groups, &g); err != nil {
				t.Fatal(err)
			}
			cmp := g["aggregate"]
			if len(g) != 9 || cmp.Without == nil || cmp.With == nil || (*cmp.Without > *cmp.With) != (pairs == 2) {
				t.Fatal("wrong stream count or pair orientation", pairs)
			}
		case "minute", "baselines_complete":
		default:
			t.Fatal("unexpected baseline row", row.Kind)
		}
	}
	if pairs != 3 || intervals != 6 || last != "baselines_complete" {
		t.Fatal("incomplete baseline report")
	}
	sources[5] = generated(7, 100)
	out.Reset()
	if err := runIntervals(specs, sources, "baselines", nil, nil, &out); err == nil || bytes.Contains(out.Bytes(), []byte("baselines_complete")) || bytes.Count(out.Bytes(), []byte("paired_latency")) != 2 {
		t.Fatal("incomplete last arm produced a comparison or completion")
	}
}

func TestBaselineDirectoryCount(t *testing.T) {
	dir := t.TempDir()
	args := []string{"baselines", dir, dir, dir, dir, dir, dir}
	for _, bad := range [][]string{args[:6], append(append([]string{}, args...), dir)} {
		if err := run(bad, io.Discard); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatal("wrong baseline arity", err)
		}
	}
	if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "reused") {
		t.Fatal("repeated baseline directory", err)
	}
}

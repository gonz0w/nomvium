// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Inputs are disposable portable C fixtures, not authenticated native evidence.
func compositionSummary(t *testing.T, data []byte) Summary {
	t.Helper()
	fields := strings.Fields(string(data))
	if len(fields) != 11 || fields[0] != "NV_UDP_SUMMARY" || fields[1] != "1" {
		t.Fatal("fixture summary shape changed", string(data))
	}
	values := make([]uint64, 9)
	for i := range values {
		value, err := strconv.ParseUint(fields[i+2], 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != fields[i+2] {
			t.Fatal("noncanonical summary", err)
		}
		values[i] = value
	}
	if string(data) != strings.Join(fields, " ")+"\n" {
		t.Fatal("noncanonical summary framing")
	}
	return Summary{Mode: Mode(values[0]), LastSequence: values[1], SuccessfulEmissions: values[2],
		ClockFaults: values[3], EmissionFaults: values[4], IdentityFaults: values[5], StackFaults: values[6],
		CapFaults: values[7], LiveObjects: values[8]}
}

func compositionReject(t *testing.T, records []Record, summary Summary) {
	t.Helper()
	if counts, err := CheckRecords(records, summary); err == nil || counts != (Counts{}) {
		t.Fatalf("mutated composition accepted partial counts %+v: %v", counts, err)
	}
}

func TestCompositionNativeBodyEmissions(t *testing.T) {
	root := os.Getenv("NOMVIUM_COMPOSITION_FIXTURES")
	if root == "" {
		t.Skip("explicit generated portable C emission directory required")
	}
	for index := 0; index < 2; index++ {
		for _, mode := range []string{"1", "2", "3", "4", "off-1", "off-2", "off-3", "off-4", "clock-fault", "trace-fault"} {
			t.Run(fmt.Sprintf("%d-%s", index, mode), func(t *testing.T) {
				name := fmt.Sprintf("%d-%s", index, mode)
				data, err := os.ReadFile(filepath.Join(root, name+".bin"))
				if err != nil {
					t.Fatal(err)
				}
				bytes, err := os.ReadFile(filepath.Join(root, name+".summary"))
				if err != nil {
					t.Fatal(err)
				}
				if len(data) > 64*RecordSize || len(data)%RecordSize != 0 || len(bytes) > 256 {
					t.Fatal("fixture bounds changed")
				}
				records := make([]Record, 0, len(data)/RecordSize)
				for offset := 0; offset < len(data); offset += RecordSize {
					r, err := Decode(data[offset : offset+RecordSize])
					if err != nil {
						t.Fatal(err)
					}
					records = append(records, r)
				}
				s := compositionSummary(t, bytes)
				// Actual portable C writer bytes join the no-query checker. The
				// constructed envelope is synthetic, never a native write receipt.
				if strings.HasPrefix(mode, "off-") {
					got, err := CheckControlSummary(bytes, Disabled)
					if err != nil || got != s {
						t.Fatal("C zero summary admission", got, err)
					}
					trace := []byte(controlWrite(2, bytes) + header("CALL", "exit(0)"))
					if _, err := CheckControlTrace(trace, bytes, controlScope(trace, bytes, Disabled)); err != nil {
						t.Fatal("C summary/synthetic write join", err)
					}
				} else if got, err := CheckControlSummary(bytes, Enabled); err == nil || got != (Summary{}) {
					t.Fatal("active/faulted C summary promoted to zero control", got, err)
				}
				if strings.HasSuffix(mode, "fault") {
					compositionReject(t, records, s)
					return
				}
				c, err := CheckRecords(records, s)
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(mode, "off-") {
					if c != (Counts{}) || s != (Summary{Mode: Disabled}) {
						t.Fatal(c, s)
					}
					return
				}
				want := Counts{Records: 32, Services: 1, Pending: 1, Timers: 2, Sockets: 1, Receives: 1, Callbacks: 4}
				if mode == "2" {
					want = Counts{Records: 64, Services: 1, Pending: 2, Timers: 3, Sockets: 2, Callbacks: 13, ResponseDispatches: 2, DelayDispatches: 2}
				}
				if mode == "3" {
					want.Records, want.Receives = 33, 2
				}
				if mode == "4" {
					want.WorkerConversions = 1
				}
				if c != want {
					t.Fatalf("emitted flow counts %+v != %+v", c, want)
				}
				// Every incomplete prefix and changed final receipt returns empty evidence.
				for cut := 1; cut < len(records); cut++ {
					part := records[:cut]
					compositionReject(t, part, summary(part))
				}
				for _, fn := range []func(*Summary){
					func(s *Summary) { s.LastSequence-- }, func(s *Summary) { s.SuccessfulEmissions++ },
					func(s *Summary) { s.Mode = Disabled }, func(s *Summary) { s.ClockFaults = 1 }, func(s *Summary) { s.EmissionFaults = 1 },
					func(s *Summary) { s.IdentityFaults = 1 }, func(s *Summary) { s.StackFaults = 1 }, func(s *Summary) { s.CapFaults = 1 }, func(s *Summary) { s.LiveObjects = 1 },
				} {
					bad := s
					fn(&bad)
					compositionReject(t, records, bad)
				}
				// Erasing outcome with contiguous sequences must not hide missing coverage.
				without := []Record{}
				for _, r := range records {
					if r.Event != WorkerOutcome {
						without = append(without, r)
					}
				}
				for i := range without {
					without[i].Sequence = uint64(i + 1)
				}
				compositionReject(t, without, summary(without))
				for _, tc := range []struct {
					event Event
					fn    func(*Record)
				}{
					{CallbackEnter, func(r *Record) { r.Parent++ }},
					{CallbackReturn, func(r *Record) { r.Service++ }},
					{ArmReturn, func(r *Record) { r.Arm++ }},
					{WorkerOutcome, func(r *Record) { r.Pending++ }},
					{WorkerOutcome, func(r *Record) { r.Result = 1 }},
				} {
					compositionReject(t, change(records, tc.event, 0, tc.fn), s)
				}
				if mode == "4" {
					compositionReject(t, change(records, WorkerOutcome, 0, func(r *Record) { r.Reason = Propagated }), s)
				}
				if mode == "2" {
					compositionReject(t, change(records, DispatchEnter, 6, func(r *Record) { r.Arm++ }), s)
				}
			})
		}
	}
	if !t.Failed() {
		t.Log("20 C emission/summary pairs joined; four complete flows per mode and rejection mutations passed")
		t.Log("8 portable C zero summaries joined to synthetic control writes; 12 active/fault summaries rejected")
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func header(kind, body string) string {
	return " 123/456  unbound 1791635470.616843 " + kind + "  " + body + "\n"
}

func display(data []byte) string {
	var out strings.Builder
	for len(data) > 0 {
		n := min(len(data), 32)
		out.WriteByte('\t')
		for i, b := range data[:n] {
			if i != 0 {
				out.WriteByte(' ')
			}
			out.WriteString(hex.EncodeToString([]byte{b}))
		}
		out.WriteByte('\n')
		data = data[n:]
	}
	return out.String()
}

func traceFixture(records []Record) []byte {
	var out strings.Builder
	out.WriteString(header("RET", "poll 1"))
	// Completed and unsuccessful I/O remain distinct, including displayed prefixes.
	out.WriteString(header("CALL", "recvfrom(19,1234,256,0,0,0)"))
	out.WriteString(header("GIO", "fd 19 read 129 bytes"))
	out.WriteString(display(bytes.Repeat([]byte{0xa5}, 128)))
	out.WriteString(header("RET", "recvfrom 129"))
	out.WriteString(header("CALL", "read(19,1234,1)"))
	out.WriteString(header("GIO", "fd 19 read 1 bytes"))
	out.WriteString(display([]byte{0x61}))
	out.WriteString(header("RET", "read -1 errno 14"))
	for _, r := range records {
		out.WriteString(header("CALL", "clock_gettime(3,1234)"))
		out.WriteString(header("RET", "clock_gettime 0"))
		out.WriteString(header("CALL", "utrace(1234,5678,128)"))
		out.WriteString(header("USER", "nv_udp: 128 bytes"))
		out.WriteString(display(encode(r)))
		out.WriteString(header("RET", "utrace 0"))
	}
	out.WriteString(header("CALL", "write(2,1234,4)"))
	out.WriteString(header("GIO", "fd 2 wrote 4 bytes"))
	out.WriteString(display([]byte("done")))
	out.WriteString(header("RET", "write 4"))
	out.WriteString(header("CALL", "exit(0)"))
	return []byte(out.String())
}

func traceScope(data []byte, caseID uint32) TraceScope {
	return TraceScope{PID: 123, TID: 456, Case: caseID, DecodedSHA256: sha256.Sum256(data)}
}

func requireTraceReject(t *testing.T, data []byte, scope TraceScope, s Summary) {
	t.Helper()
	out, err := CheckTrace(data, scope, s)
	if err == nil || !reflect.DeepEqual(out, TraceEvidence{}) {
		t.Fatalf("rejection returned partial evidence: %+v %v", out, err)
	}
}

func TestTraceCompleteCasesAndSeparatedIO(t *testing.T) {
	for _, records := range [][]Record{positive(1, false, false), silent(), positive(3, false, true), positive(4, true, false)} {
		data := traceFixture(records)
		out, err := CheckTrace(data, traceScope(data, records[0].Case), summary(records))
		if err != nil {
			t.Fatal(err)
		}
		want, _ := CheckRecords(records, summary(records))
		if out.Counts != want || len(out.Probes) != len(records) || out.InitialReturn == nil || *out.InitialReturn != (TraceReturn{Kind: NumericReturn, Value: 1}) || out.ExitUS != 1791635470616843 {
			t.Fatalf("unexpected envelope %+v", out)
		}
		for i, probe := range out.Probes {
			if probe.Record != records[i] || probe.CallUS > probe.UserUS || probe.UserUS > probe.ReturnUS {
				t.Fatalf("wrong probe %d %+v", i, probe)
			}
		}
		if len(out.Calls) != len(records)*2+3 || len(out.Calls[0].IO[0].Displayed) != 128 || out.Calls[0].IO[0].Bytes != 129 || !out.Calls[0].IO[0].Completed || out.Calls[1].IO[0].Completed || out.Calls[1].Return.Errno != 14 {
			t.Fatalf("I/O result/prefix lost: %+v", out.Calls[:2])
		}
	}
}

func TestTraceMutationsRejectOwnershipEmissionAndCompletion(t *testing.T) {
	records := positive(1, false, false)
	base := string(traceFixture(records))
	mutations := map[string][2]string{
		"pid":                    {"123/456", "124/456"},
		"tid":                    {"123/456", "123/457"},
		"pid overflow":           {"123/456", "4294967297/456"},
		"name":                   {" unbound ", " nsd "},
		"headerless":             {header("USER", "nv_udp: 128 bytes"), "nv_udp: 128 bytes\n"},
		"label":                  {"nv_udp:", "other:"},
		"USER length":            {"nv_udp: 128 bytes", "nv_udp: 127 bytes"},
		"call length":            {"utrace(1234,5678,128)", "utrace(1234,5678,127)"},
		"call arity":             {"utrace(1234,5678,128)", "utrace(1234,5678,128,0)"},
		"call pointer":           {"utrace(1234,5678,128)", "utrace(0x1234,5678,128)"},
		"pointer overflow":       {"utrace(1234,5678,128)", "utrace(18446744073709551616,5678,128)"},
		"failed utrace":          {"RET  utrace 0", "RET  utrace -1 errno 1"},
		"restart utrace":         {"RET  utrace 0", "RET  utrace RESTART"},
		"signal utrace":          {"RET  utrace 0", "RET  utrace JUSTRETURN"},
		"negative zero":          {"RET  utrace 0", "RET  utrace -0"},
		"mismatched return":      {"RET  utrace 0", "RET  write 0"},
		"missing return":         {header("RET", "utrace 0"), ""},
		"nested call":            {header("USER", "nv_udp: 128 bytes"), header("CALL", "poll(0,0,0)") + header("USER", "nv_udp: 128 bytes")},
		"missing call":           {header("CALL", "utrace(1234,5678,128)"), ""},
		"wrong syscall":          {"utrace(1234,5678,128)", "write(1234,5678,128)"},
		"duplicate payload line": {"\t4e 56 55 50", "\t00\n\t4e 56 55 50"},
		"payload corruption":     {"\t4e 56 55 50", "\t4f 56 55 50"},
		"ret overflow":           {"RET  utrace 0", "RET  utrace 9223372036854775808"},
		"errno overflow":         {"read -1 errno 14", "read -1 errno 4294967296"},
		"invalid error":          {"read -1 errno 14", "read 1 errno 14"},
		"missing errno":          {"read -1 errno 14", "read -1"},
		"fd":                     {"fd 19 read 129", "fd 20 read 129"},
		"direction":              {"fd 19 read 129", "fd 19 wrote 129"},
		"I/O count":              {"recvfrom 129", "recvfrom 128"},
		"I/O overflow":           {"read 129 bytes", "read 18446744073709551616 bytes"},
		"I/O fd overflow":        {"fd 19 read 129", "fd 4294967296 read 129"},
		"truncated display":      {"fd 19 read 129 bytes", "fd 19 read 127 bytes"},
		"missing exit":           {header("CALL", "exit(0)"), ""},
		"failed exit":            {"exit(0)", "exit(1)"},
		"unfinished call":        {"exit(0)", "poll(0,0,100)"},
		"orphan initial utrace":  {"RET  poll 1", "RET  utrace 0"},
		"orphan second return":   {header("RET", "poll 1"), header("RET", "poll 1") + header("RET", "poll 1")},
		"timestamp overflow":     {"1791635470.616843", "18446744073710.999999"},
		"backward clock":         {header("CALL", "exit(0)"), strings.ReplaceAll(header("CALL", "exit(0)"), "1791635470", "1791635469")},
		"partial timestamp":      {"1791635470.616843", "1791635470.61684"},
		"CR":                     {"CALL  exit(0)", "CALL  exit(0)\r"},
		"control":                {"CALL  exit(0)", "CALL  exit(\x000)"},
	}
	for name, change := range mutations {
		t.Run(name, func(t *testing.T) {
			data := []byte(strings.Replace(base, change[0], change[1], 1))
			if string(data) == base {
				t.Fatal("mutation did not change fixture")
			}
			requireTraceReject(t, data, traceScope(data, 1), summary(records))
		})
	}
	// A duplicate whole USER is rejected independently of payload byte caps.
	start := strings.Index(base, header("USER", "nv_udp: 128 bytes"))
	end := start + strings.Index(base[start:], header("RET", "utrace 0"))
	duplicate := []byte(base[:end] + base[start:end] + base[end:])
	requireTraceReject(t, duplicate, traceScope(duplicate, 1), summary(records))
	// Zero syscall success without a USER is never an emission.
	missing := []byte(base[:start] + base[end:])
	requireTraceReject(t, missing, traceScope(missing, 1), summary(records))
	// Full probes followed by incomplete I/O or post-exit records yield no result.
	for _, suffix := range []string{header("RET", "exit 0"), header("CALL", "read(0,0,1)"), "\n"} {
		data := []byte(base + suffix)
		requireTraceReject(t, data, traceScope(data, 1), summary(records))
	}
}

func TestTraceScopeSummaryAndLedgerAreAllRequired(t *testing.T) {
	records := positive(1, false, false)
	data := traceFixture(records)
	scope := traceScope(data, 1)
	for _, changed := range []TraceScope{{}, {PID: 123, TID: 456, Case: 1}, {PID: 0x80000000, TID: 456, Case: 1, DecodedSHA256: scope.DecodedSHA256}, {PID: 123, TID: 0, Case: 1, DecodedSHA256: scope.DecodedSHA256}, traceScope(data, 2), traceScope(data, 0), traceScope(data, 5)} {
		requireTraceReject(t, data, changed, summary(records))
	}
	changed := append([]byte(nil), data...)
	changed[0] = ' '
	changed[1] = ' '
	requireTraceReject(t, changed, scope, summary(records))
	for _, s := range []Summary{{}, {Mode: Disabled}, {Mode: Enabled, LastSequence: uint64(len(records)), SuccessfulEmissions: uint64(len(records) - 1)}, {Mode: Enabled, LastSequence: uint64(len(records)), SuccessfulEmissions: uint64(len(records)), EmissionFaults: 1}} {
		requireTraceReject(t, data, scope, s)
	}
	for _, bad := range [][]Record{records[:len(records)-1], change(records, ArmReturn, 2, func(r *Record) { r.Result = -1 }), change(records, ServiceEnd, 0, func(r *Record) { r.Service = 99 })} {
		input := traceFixture(bad)
		requireTraceReject(t, input, traceScope(input, 1), summary(bad))
	}
}

func TestTraceDisabledAndBoundaryRules(t *testing.T) {
	base := traceFixture(nil)
	for _, data := range [][]byte{base, bytes.Replace(base, []byte(header("RET", "poll 1")), nil, 1), bytes.Replace(base, []byte("RET  poll 1"), []byte("RET  kevent -1 errno 4"), 1)} {
		out, err := CheckTrace(data, traceScope(data, 1), Summary{Mode: Disabled})
		if err != nil || len(out.Probes) != 0 || out.Counts != (Counts{}) || out.ExitUS == 0 {
			t.Fatalf("disabled envelope: %+v %v", out, err)
		}
	}
	// Complete exit alone is an envelope, not disabled syscall/I/O capability.
	data := []byte(header("CALL", "exit(0)"))
	if _, err := CheckTrace(data, traceScope(data, 1), Summary{Mode: Disabled}); err != nil {
		t.Fatal(err)
	}
	requireTraceReject(t, data, traceScope(data, 1), Summary{Mode: Enabled})
}

func TestTraceRestartAndZeroByteIO(t *testing.T) {
	for _, result := range []string{"-1 errno 14", "RESTART", "JUSTRETURN", "1"} {
		data := []byte(header("CALL", "read(0,1234,1)") + header("GIO", "fd 0 read 1 bytes") + display([]byte{'a'}) + header("RET", "read "+result) + header("CALL", "exit(0)"))
		out, err := CheckTrace(data, traceScope(data, 1), Summary{Mode: Disabled})
		if err != nil || out.Calls[0].IO[0].Completed != (result == "1") {
			t.Fatalf("%s: %+v %v", result, out, err)
		}
	}
	data := []byte(header("CALL", "read(0,1234,1)") + header("GIO", "fd 0 read 0 bytes") + header("RET", "read 0") + header("CALL", "exit(0)"))
	out, err := CheckTrace(data, traceScope(data, 1), Summary{Mode: Disabled})
	if err != nil || !out.Calls[0].IO[0].Completed || len(out.Calls[0].IO[0].Displayed) != 0 {
		t.Fatalf("zero-byte I/O: %+v %v", out, err)
	}
}

func TestTraceBoundsAndEveryIncompletePrefix(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("\n"), bytes.Repeat([]byte{'a'}, MaxTraceBytes), []byte(strings.Repeat(" ", maxTraceLine+1) + "\n"), []byte(header("CALL", "exit(0)")[:len(header("CALL", "exit(0)"))-1])} {
		requireTraceReject(t, data, traceScope(data, 1), Summary{Mode: Disabled})
	}
	data := traceFixture(positive(1, false, false))
	for i, b := range data {
		if b == '\n' && i+1 < len(data) {
			prefix := data[:i+1]
			requireTraceReject(t, prefix, traceScope(prefix, 1), summary(positive(1, false, false)))
		}
	}
	var text strings.Builder
	for i := 0; i < MaxTraceHeaders/2; i++ {
		text.WriteString(header("CALL", "getpid()"))
		text.WriteString(header("RET", "getpid 123"))
	}
	text.WriteString(header("CALL", "exit(0)"))
	large := []byte(text.String())
	if len(large) >= MaxTraceBytes {
		t.Fatal("header-cap fixture exceeds byte cap")
	}
	requireTraceReject(t, large, traceScope(large, 1), Summary{Mode: Disabled})
	// Exactly the header cap, including the attach edge and exit, is accepted.
	large = append([]byte(header("RET", "poll 1")), large[len(header("CALL", "getpid()"))+len(header("RET", "getpid 123")):]...)
	out, err := CheckTrace(large, traceScope(large, 1), Summary{Mode: Disabled})
	if err != nil || out.Headers != MaxTraceHeaders {
		t.Fatalf("header boundary: %d %v", out.Headers, err)
	}
}

func TestTraceImmutableConcurrentAnalysis(t *testing.T) {
	records := positive(1, false, false)
	data := traceFixture(records)
	original := append([]byte(nil), data...)
	scope, s := traceScope(data, 1), summary(records)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 4; j++ {
				out, err := CheckTrace(data, scope, s)
				if err != nil || out.Counts.Records != uint64(len(records)) {
					t.Errorf("concurrent analysis: %v", err)
					return
				}
				// Results own their payload buffers; consumers cannot mutate input.
				out.Calls[0].IO[0].Displayed[0] ^= 0xff
			}
		})
	}
	wg.Wait()
	if !bytes.Equal(data, original) {
		t.Fatal("input mutated")
	}
}

func FuzzTrace(f *testing.F) {
	for _, records := range [][]Record{positive(1, false, false), silent(), positive(3, false, true), positive(4, true, false)} {
		f.Add(traceFixture(records), uint8(records[0].Case), uint16(len(records)), uint8(Enabled))
	}
	f.Add(traceFixture(nil), uint8(1), uint16(0), uint8(Disabled))
	f.Fuzz(func(t *testing.T, data []byte, caseID uint8, count uint16, mode uint8) {
		if len(data) > 64*1024 {
			t.Skip()
		}
		scope := traceScope(data, uint32(caseID))
		s := Summary{Mode: Mode(mode), LastSequence: uint64(count), SuccessfulEmissions: uint64(count)}
		before := sha256.Sum256(data)
		out, err := CheckTrace(data, scope, s)
		second, again := CheckTrace(data, scope, s)
		if sha256.Sum256(data) != before || !reflect.DeepEqual(out, second) || fmt.Sprint(err) != fmt.Sprint(again) {
			t.Fatal("mutable or nondeterministic trace analysis")
		}
		if err != nil {
			if !reflect.DeepEqual(out, TraceEvidence{}) {
				t.Fatal("partial evidence on error")
			}
			return
		}
		s.SuccessfulEmissions++
		requireTraceReject(t, data, scope, s)
	})
}

// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func controlLine(mode Mode) []byte {
	return []byte(fmt.Sprintf("NV_UDP_SUMMARY 1 %d 0 0 0 0 0 0 0 0\n", mode))
}

func controlWrite(fd uint32, data []byte) string {
	return header("CALL", fmt.Sprintf("write(%d,1234,%d)", fd, len(data))) + header("GIO", fmt.Sprintf("fd %d wrote %d bytes", fd, len(data))) + display(data) + header("RET", fmt.Sprintf("write %d", len(data)))
}

func controlFixture(mode Mode) ([]byte, []byte, ControlTraceScope) {
	line := controlLine(mode)
	log := []byte("stopping\n")
	stderr := append([]byte("started before attachment\n"), log...)
	stderr = append(stderr, line...)
	trace := []byte(header("RET", "poll -1 errno 4") + header("CALL", "close(19)") + header("RET", "close 0") + controlWrite(2, log) + controlWrite(2, line) + header("CALL", "exit(0)"))
	return trace, stderr, controlScope(trace, stderr, mode)
}

func controlScope(data, stderr []byte, mode Mode) ControlTraceScope {
	return ControlTraceScope{PID: 123, TID: 456, Mode: mode, DecodedSHA256: sha256.Sum256(data), StderrSHA256: sha256.Sum256(stderr)}
}

func rejectControl(t *testing.T, trace, stderr []byte, scope ControlTraceScope) {
	t.Helper()
	out, err := CheckControlTrace(trace, stderr, scope)
	if err == nil || !reflect.DeepEqual(out, ControlTraceEvidence{}) {
		t.Fatalf("partial or passing rejection: %+v %v", out, err)
	}
}

func TestControlCompleteZeroActivityModesKeepCapabilityGate(t *testing.T) {
	for _, mode := range []Mode{Disabled, Enabled} {
		trace, stderr, scope := controlFixture(mode)
		out, err := CheckControlTrace(trace, stderr, scope)
		if err != nil {
			t.Fatal(err)
		}
		if out.Summary != (Summary{Mode: mode}) || out.WriteCall != 2 || len(out.Envelope.Calls) != 3 || out.Envelope.InitialReturn == nil || out.Envelope.ExitUS == 0 || len(out.Envelope.Probes) != 0 || out.Envelope.Counts != (Counts{}) {
			t.Fatalf("wrong control evidence %+v", out)
		}
		write := out.Envelope.Calls[out.WriteCall]
		if write.Name != "write" || write.IO[0].FD != 2 || !write.IO[0].Completed || !bytes.Equal(write.IO[0].Displayed, controlLine(mode)) || write.StartedUS > write.IO[0].WallUS || write.IO[0].WallUS > write.FinishedUS {
			t.Fatal("summary not joined to complete native write")
		}
		// Text/trace consistency does not turn an empty enabled probe stream into
		// capability coverage, nor change the existing caller-summary contract.
		if _, err := CheckRecords(nil, Summary{Mode: Enabled}); err == nil {
			t.Fatal("enabled empty record coverage weakened")
		}
		if _, err := CheckTrace(trace, traceScope(trace, 1), Summary{Mode: Enabled}); err == nil {
			t.Fatal("enabled envelope capability weakened")
		}
	}
}

func TestControlSummarySchemaModeFaultsActivityAndDuplicates(t *testing.T) {
	base := controlLine(Disabled)
	bad := [][]byte{nil, []byte("ordinary log\n"), base[:len(base)-1], append(append([]byte(nil), base...), base...),
		append(append([]byte(nil), base...), []byte("NV_UDP_SU\n")...), append([]byte("prefix "), base...),
		bytes.Replace(base, []byte("SUMMARY 1"), []byte("SUMMARY 2"), 1), bytes.Replace(base, []byte(" 1 1 "), []byte(" 1 2 "), 1),
		bytes.Replace(base, []byte(" 1 1 "), []byte(" 1 0 "), 1), bytes.Replace(base, []byte(" "), []byte("\t"), 1),
		bytes.Replace(base, []byte(" 1 1 "), []byte("  1 1 "), 1), bytes.Replace(base, []byte("\n"), []byte("\r\n"), 1),
		append(append([]byte(nil), base...), []byte("incomplete diagnostic")...), bytes.Repeat([]byte{'x'}, MaxControlStderrBytes),
		[]byte("NV_UDP_SUMMARY 1 1 " + strings.Repeat("0", 256) + " 0 0 0 0 0 0 0\n")}
	for index := 3; index < 11; index++ {
		for _, value := range []string{"1", "00", "-0", "-1", "+0", "18446744073709551616", "0\x00"} {
			parts := strings.Split(strings.TrimSuffix(string(base), "\n"), " ")
			parts[index] = value
			bad = append(bad, []byte(strings.Join(parts, " ")+"\n"))
		}
	}
	for i, data := range bad {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			out, err := CheckControlSummary(data, Disabled)
			if err == nil || out != (Summary{}) {
				t.Fatalf("bad summary admitted %+v %v", out, err)
			}
		})
	}
	for _, mode := range []Mode{0, 3, 255} {
		if s, e := CheckControlSummary(base, mode); e == nil || s != (Summary{}) {
			t.Fatal("invalid expected mode admitted")
		}
	}
	boundary := append(bytes.Repeat([]byte{'\n'}, MaxControlStderrBytes-len(base)-1), base...)
	if _, err := CheckControlSummary(boundary, Disabled); err != nil {
		t.Fatal("bounded stderr boundary rejected", err)
	}
	boundary = append([]byte{'\n'}, boundary...)
	if _, err := CheckControlSummary(boundary, Disabled); err == nil {
		t.Fatal("exclusive stderr boundary admitted")
	}
}

func TestControlWriteFailuresPartialDisplaysDescriptorsAndExit(t *testing.T) {
	data, stderr, _ := controlFixture(Enabled)
	base := string(data)
	line := controlLine(Enabled)
	n := len(line)
	mutations := map[string][2]string{
		"failed":                  {header("RET", fmt.Sprintf("write %d", n)), header("RET", "write -1 errno 5")},
		"short":                   {header("RET", fmt.Sprintf("write %d", n)), header("RET", fmt.Sprintf("write %d", n-1))},
		"restart":                 {header("RET", fmt.Sprintf("write %d", n)), header("RET", "write RESTART")},
		"signal":                  {header("RET", fmt.Sprintf("write %d", n)), header("RET", "write JUSTRETURN")},
		"wrong fd":                {controlWrite(2, line), controlWrite(1, line)},
		"read":                    {controlWrite(2, line), strings.ReplaceAll(strings.ReplaceAll(controlWrite(2, line), "write", "read"), "wrote", "read")},
		"writev":                  {controlWrite(2, line), strings.ReplaceAll(controlWrite(2, line), "write", "writev")},
		"requested short":         {fmt.Sprintf("write(2,1234,%d)", n), fmt.Sprintf("write(2,1234,%d)", n-1)},
		"requested overflow":      {fmt.Sprintf("write(2,1234,%d)", n), "write(2,1234,18446744073709551616)"},
		"null pointer":            {fmt.Sprintf("write(2,1234,%d)", n), fmt.Sprintf("write(2,0,%d)", n)},
		"pointer overflow":        {fmt.Sprintf("write(2,1234,%d)", n), fmt.Sprintf("write(2,18446744073709551616,%d)", n)},
		"pointer leading zero":    {fmt.Sprintf("write(2,1234,%d)", n), fmt.Sprintf("write(2,01234,%d)", n)},
		"arity":                   {fmt.Sprintf("write(2,1234,%d)", n), fmt.Sprintf("write(2,1234,%d,0)", n)},
		"missing GIO":             {header("GIO", fmt.Sprintf("fd 2 wrote %d bytes", n)) + display(line), ""},
		"missing CALL":            {header("CALL", fmt.Sprintf("write(2,1234,%d)", n)), ""},
		"missing RET":             {header("RET", fmt.Sprintf("write %d", n)), ""},
		"missing summary":         {controlWrite(2, line), ""},
		"missing exit":            {header("CALL", "exit(0)"), ""},
		"failed exit":             {"exit(0)", "exit(1)"},
		"pid":                     {"123/456", "124/456"},
		"tid":                     {"123/456", "123/457"},
		"partial display":         {display(line), display(line[:len(line)-1])},
		"wrong mode payload":      {display(line), display(controlLine(Disabled))},
		"duplicate write":         {header("CALL", "exit(0)"), controlWrite(2, line) + header("CALL", "exit(0)")},
		"duplicate partial write": {header("CALL", "exit(0)"), controlWrite(2, line[:1]) + header("CALL", "exit(0)")},
		"unobserved second write": {header("CALL", "exit(0)"), header("CALL", fmt.Sprintf("write(2,1234,%d)", n)) + header("RET", fmt.Sprintf("write %d", n)) + header("CALL", "exit(0)")},
		"failed ordinary stderr":  {header("RET", "write 9"), header("RET", "write -1 errno 5")},
		"utrace attempt":          {header("CALL", "exit(0)"), header("CALL", "utrace(1234,5678,128)") + header("RET", "utrace 0") + header("CALL", "exit(0)")},
		"USER":                    {header("CALL", "exit(0)"), header("USER", "nv_udp: 128 bytes") + display(make([]byte, 128)) + header("CALL", "exit(0)")},
	}
	for name, pair := range mutations {
		t.Run(name, func(t *testing.T) {
			mutated := []byte(strings.Replace(base, pair[0], pair[1], 1))
			if bytes.Equal(mutated, data) {
				t.Fatal("mutation did not change fixture")
			}
			rejectControl(t, mutated, stderr, controlScope(mutated, stderr, Enabled))
		})
	}
	for _, suffix := range []string{header("RET", "exit 0"), header("CALL", "close(2)"), "\n"} {
		mutated := append(append([]byte(nil), data...), suffix...)
		rejectControl(t, mutated, stderr, controlScope(mutated, stderr, Enabled))
	}
	// These partial writes are internally consistent envelopes, not merely
	// mismatched RET lengths. Neither a short prefix nor split GIO is the
	// declared single complete summary write.
	for _, part := range [][]byte{line[:1], line[:n-1]} {
		partial := strings.Replace(controlWrite(2, part), fmt.Sprintf("write(2,1234,%d)", len(part)), fmt.Sprintf("write(2,1234,%d)", n), 1)
		mutated := []byte(strings.Replace(base, controlWrite(2, line), partial, 1))
		if _, err := CheckTrace(mutated, traceScope(mutated, 1), Summary{Mode: Disabled}); err != nil {
			t.Fatal("partial envelope fixture", err)
		}
		rejectControl(t, mutated, stderr, controlScope(mutated, stderr, Enabled))
	}
	first, last := line[:10], line[10:]
	split := header("CALL", fmt.Sprintf("write(2,1234,%d)", n)) + header("GIO", "fd 2 wrote 10 bytes") + display(first) + header("GIO", fmt.Sprintf("fd 2 wrote %d bytes", len(last))) + display(last) + header("RET", fmt.Sprintf("write %d", n))
	mutated := []byte(strings.Replace(base, controlWrite(2, line), split, 1))
	if _, err := CheckTrace(mutated, traceScope(mutated, 1), Summary{Mode: Disabled}); err != nil {
		t.Fatal("split envelope fixture", err)
	}
	rejectControl(t, mutated, stderr, controlScope(mutated, stderr, Enabled))
	for _, fd := range []string{"02", "+2", " 2"} {
		missing := header("CALL", fmt.Sprintf("write(%s,1234,%d)", fd, n)) + header("RET", fmt.Sprintf("write %d", n))
		mutated := []byte(strings.Replace(base, header("CALL", "exit(0)"), missing+header("CALL", "exit(0)"), 1))
		rejectControl(t, mutated, stderr, controlScope(mutated, stderr, Enabled))
	}
}

func TestControlScopeBindingsBoundsAndIncompletePrefixes(t *testing.T) {
	data, stderr, scope := controlFixture(Disabled)
	for _, changed := range []ControlTraceScope{{}, {PID: 123, TID: 456, Mode: Disabled},
		{PID: 124, TID: 456, Mode: Disabled, DecodedSHA256: scope.DecodedSHA256, StderrSHA256: scope.StderrSHA256},
		{PID: 123, TID: 456, Mode: Enabled, DecodedSHA256: scope.DecodedSHA256, StderrSHA256: scope.StderrSHA256}} {
		rejectControl(t, data, stderr, changed)
	}
	changed := scope
	changed.DecodedSHA256[0] ^= 1
	rejectControl(t, data, stderr, changed)
	changed = scope
	changed.StderrSHA256[0] ^= 1
	rejectControl(t, data, stderr, changed)
	for _, input := range [][]byte{nil, bytes.Repeat([]byte{'x'}, MaxTraceBytes), []byte(strings.Repeat(" ", maxTraceLine+1) + "\n"), []byte(header("CALL", "exit(0)"))} {
		rejectControl(t, input, stderr, controlScope(input, stderr, Disabled))
	}
	for i, b := range data {
		if b == '\n' && i+1 < len(data) {
			prefix := data[:i+1]
			rejectControl(t, prefix, stderr, controlScope(prefix, stderr, Disabled))
		}
	}
}

func TestControlImmutableConcurrentResults(t *testing.T) {
	data, stderr, scope := controlFixture(Enabled)
	a, b := sha256.Sum256(data), sha256.Sum256(stderr)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 4; j++ {
				out, err := CheckControlTrace(data, stderr, scope)
				if err != nil {
					t.Error(err)
					return
				}
				out.Envelope.Calls[out.WriteCall].IO[0].Displayed[0] ^= 1
			}
		})
	}
	wg.Wait()
	if sha256.Sum256(data) != a || sha256.Sum256(stderr) != b {
		t.Fatal("input mutated")
	}
}

func FuzzControlTrace(f *testing.F) {
	for _, mode := range []Mode{Disabled, Enabled} {
		data, stderr, _ := controlFixture(mode)
		f.Add(data, stderr, uint8(mode))
		f.Add(data[:len(data)-1], stderr, uint8(mode))
	}
	f.Fuzz(func(t *testing.T, data, stderr []byte, mode uint8) {
		if len(data) > 64*1024 || len(stderr) > 8192 {
			t.Skip()
		}
		scope := controlScope(data, stderr, Mode(mode))
		a, b := sha256.Sum256(data), sha256.Sum256(stderr)
		out, err := CheckControlTrace(data, stderr, scope)
		again, second := CheckControlTrace(data, stderr, scope)
		if !reflect.DeepEqual(out, again) || fmt.Sprint(err) != fmt.Sprint(second) || sha256.Sum256(data) != a || sha256.Sum256(stderr) != b {
			t.Fatal("mutable/nondeterministic analysis")
		}
		if err != nil {
			if !reflect.DeepEqual(out, ControlTraceEvidence{}) {
				t.Fatal("partial evidence")
			}
			return
		}
		if scope.Mode == Enabled {
			scope.Mode = Disabled
		} else {
			scope.Mode = Enabled
		}
		rejectControl(t, data, stderr, scope)
	})
}

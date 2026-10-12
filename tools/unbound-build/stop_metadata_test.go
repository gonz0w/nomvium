// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Explicit synthetic facts. No host or native header/account/state authentication.
var metadataTestABI = stopMetadataABI{32, 32, 64, 8, 16}

func metadataTestProfile() stopMetadataProfile {
	return stopMetadataProfile{ABI: metadataTestABI, PID: 123, Parent: 122, UID: 73, GID: 74, Thread: stopMetadataMask{1 << 31, 1 << 31}, Process: stopMetadataMask{3, 7}, Extra: stopMetadataMask{4, 4}, Pledge: 1, State: 6}
}
func metadataTestFields() []string {
	return []string{"NV_STOP_META", "1", "0", "0", "123", "122", "123", "123", "73", "73", "73", "74", "74", "74", "0", "-", "2147483648", "3", "4", "0", "1", "6"}
}
func metadataTestLine(f []string) []byte { return []byte(strings.Join(f, "\t") + "\n") }
func metadataTestFailure() []byte {
	f := metadataTestFields()
	f[2] = "-1"
	f[3] = "5"
	for i := 5; i < len(f); i++ {
		f[i] = "-"
	}
	return metadataTestLine(f)
}

func TestStopMetadataSuccessFailureAndIsolation(t *testing.T) {
	data := metadataTestLine(metadataTestFields())
	original := bytes.Clone(data)
	r, e := parseStopMetadata(data, 123, metadataTestABI)
	if e != nil || checkStopMetadata(r, metadataTestProfile()) != nil || r.Record != string(original) || r.Values.Flags.Thread != 1<<31 || r.Values.GroupCount != 0 || r.Values.Groups != nil {
		t.Fatalf("lost synthetic stopped record: %+v %v", r, e)
	}
	data[0] = 'X'
	if r.Record != string(original) || checkStopMetadata(r, metadataTestProfile()) != nil {
		t.Fatal("parsed data aliases input")
	}
	fail := metadataTestFailure()
	r, e = parseStopMetadata(fail, 123, metadataTestABI)
	if e != nil || r.Return != -1 || r.Errno != 5 || r.Values != nil || r.Record != string(fail) || checkStopMetadata(r, metadataTestProfile()) == nil {
		t.Fatalf("failed read repaired: %+v %v", r, e)
	}
	// Failed reads do not expose an all-zero identity/groups/flags structure.
	changed := r
	changed.Values = &stopMetadataValues{}
	if checkStopMetadata(changed, metadataTestProfile()) == nil {
		t.Fatal("failed metadata filled with zeros")
	}
}

func TestStopMetadataLosslessWidthsAndGroups(t *testing.T) {
	f := metadataTestFields()
	for i := 8; i <= 13; i++ {
		f[i] = "4294967295"
	}
	for i := 16; i <= 19; i++ {
		f[i] = "4294967295"
	}
	f[20] = "18446744073709551615"
	f[21] = "255"
	f[14] = "4"
	f[15] = "0,4294967295,73,73"
	r, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI)
	want := []uint32{0, math.MaxUint32, 73, 73}
	if e != nil || !reflect.DeepEqual(r.Values.Groups, want) || r.Values.GroupCount != 4 || r.Values.Identity.UIDs != [3]uint32{math.MaxUint32, math.MaxUint32, math.MaxUint32} || r.Values.Identity.GIDs != r.Values.Identity.UIDs || r.Values.Flags != (stopMetadataFlags{math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint64, math.MaxUint8}) || checkStopMetadata(r, metadataTestProfile()) == nil {
		t.Fatalf("lost/qualified diagnostic widths/groups: %+v %v", r, e)
	}
	abi := metadataTestABI
	abi.GroupCapacity = stopMetadataMaxGroups
	f[14] = strconv.Itoa(stopMetadataMaxGroups)
	f[15] = strings.TrimSuffix(strings.Repeat("4294967295,", stopMetadataMaxGroups), ",")
	r, e = parseStopMetadata(metadataTestLine(f), 123, abi)
	if e != nil || len(r.Values.Groups) != stopMetadataMaxGroups {
		t.Fatalf("policy capacity boundary rejected: %v", e)
	}
	f[14] = strconv.Itoa(stopMetadataMaxGroups + 1)
	f[15] += ",1"
	if _, e = parseStopMetadata(metadataTestLine(f), 123, abi); e == nil {
		t.Fatal("capacity exceeded")
	}
	// All positive PID observations retain their full signed32 domain, not a host PID.
	f = metadataTestFields()
	for i := 4; i <= 7; i++ {
		f[i] = "2147483647"
	}
	r, e = parseStopMetadata(metadataTestLine(f), math.MaxInt32, metadataTestABI)
	if e != nil || r.Values.Identity.Parent != math.MaxInt32 || r.Values.Identity.Session != math.MaxInt32 {
		t.Fatal("PID width lost")
	}
}

func TestStopMetadataRejectFramingAndTokens(t *testing.T) {
	good := string(metadataTestLine(metadataTestFields()))
	cases := map[string]string{"empty": "", "partial": strings.TrimSuffix(good, "\n"), "duplicate": good + good, "blank": "\n" + good, "crlf": strings.ReplaceAll(good, "\n", "\r\n"), "nul": good + "\x00", "nonascii": strings.Replace(good, "73", "７３", 1), "oversize": strings.Repeat("A", 4096) + "\n", "extra-field": strings.TrimSuffix(good, "\n") + "\textra\n", "missing-field": strings.Join(metadataTestFields()[:21], "\t") + "\n"}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			data := []byte(s)
			original := bytes.Clone(data)
			r, e := parseStopMetadata(data, 123, metadataTestABI)
			if e == nil || !reflect.DeepEqual(r, stopMetadataRecord{}) || !bytes.Equal(data, original) {
				t.Fatalf("bad envelope supplied trusted result/mutated input: %v", e)
			}
		})
	}
	for _, c := range []struct {
		name  string
		index int
		value string
	}{
		{"tag", 0, "OTHER"}, {"version", 1, "2"}, {"ret", 2, "1"}, {"ret-padding", 2, "00"}, {"errno-on-success", 3, "5"}, {"errno-signed", 3, "-1"}, {"errno-overflow", 3, "2147483648"}, {"pid", 4, "124"}, {"pid-padding", 4, "0123"}, {"parent-zero", 5, "0"}, {"parent-overflow", 5, "2147483648"}, {"pgid-zero", 6, "0"}, {"sid-zero", 7, "0"}, {"uid-overflow", 8, "4294967296"}, {"gid-overflow", 11, "4294967296"}, {"count-negative", 14, "-1"}, {"count-overflow", 14, "17"}, {"zero-empty", 15, ""}, {"zero-fabricated-gid", 15, "74"}, {"flags-negative", 16, "-2147483648"}, {"flags-overflow", 17, "4294967296"}, {"extra-hex", 18, "0x4"}, {"trace-plus", 19, "+0"}, {"pledge-overflow", 20, "18446744073709551616"}, {"state-overflow", 21, "256"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := metadataTestFields()
			f[c.index] = c.value
			if _, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI); e == nil {
				t.Fatal("bad scalar accepted")
			}
		})
	}
	// Exercise noncanonical numeric syntax in every observed numeric field.
	for i := 3; i < 22; i++ {
		if i == 15 {
			continue
		}
		for _, s := range []string{"", "00", "+1", "-1", "1.0", "1e2", " 1", "1 "} {
			f := metadataTestFields()
			f[i] = s
			if _, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI); e == nil {
				t.Fatalf("field %d accepted %q", i, s)
			}
		}
	}
}

func TestStopMetadataRejectGroupAndFailedReadShapes(t *testing.T) {
	for _, c := range []struct{ count, list string }{{"1", "-"}, {"1", ""}, {"1", "1,2"}, {"2", "1"}, {"2", "1,"}, {"2", ",1"}, {"1", "01"}, {"1", "-1"}, {"1", "4294967296"}, {"1", "1.0"}, {"1", " 1"}, {"1", "1 "}, {"1", "1;2"}} {
		t.Run(c.count+":"+c.list, func(t *testing.T) {
			f := metadataTestFields()
			f[14] = c.count
			f[15] = c.list
			if _, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI); e == nil {
				t.Fatal("group shape accepted")
			}
		})
	}
	for i := 5; i < 22; i++ {
		f := strings.Split(strings.TrimSuffix(string(metadataTestFailure()), "\n"), "\t")
		f[i] = "0"
		if _, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI); e == nil {
			t.Fatalf("failed read field %d replaced absence with zero", i)
		}
	}
	for _, s := range []string{"0", "00", "2147483648", "-5"} {
		f := strings.Split(strings.TrimSuffix(string(metadataTestFailure()), "\n"), "\t")
		f[3] = s
		if _, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI); e == nil {
			t.Fatal("invalid failure errno")
		}
	}
}

func TestStopMetadataABIAndExpectedProfile(t *testing.T) {
	good := metadataTestLine(metadataTestFields())
	for _, a := range []stopMetadataABI{{0, 32, 64, 8, 16}, {64, 32, 64, 8, 16}, {32, 64, 64, 8, 16}, {32, 32, 32, 8, 16}, {32, 32, 64, 16, 16}, {32, 32, 64, 8, 0}, {32, 32, 64, 8, -1}, {32, 32, 64, 8, 129}} {
		if _, e := parseStopMetadata(good, 123, a); e == nil {
			t.Fatal("unsupported/unbounded ABI accepted")
		}
	}
	for _, pid := range []int{-1, 0, math.MaxInt32 + 1} {
		if _, e := parseStopMetadata(good, pid, metadataTestABI); e == nil {
			t.Fatal("invalid expected PID")
		}
	}
	r, e := parseStopMetadata(good, 123, metadataTestABI)
	if e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(*stopMetadataProfile){"pid": func(p *stopMetadataProfile) { p.PID++ }, "parent": func(p *stopMetadataProfile) { p.Parent++ }, "parent-self": func(p *stopMetadataProfile) { p.Parent = p.PID }, "root-uid": func(p *stopMetadataProfile) { p.UID = 0 }, "root-gid": func(p *stopMetadataProfile) { p.GID = 0 }, "account": func(p *stopMetadataProfile) { p.UID++ }, "thread-missing": func(p *stopMetadataProfile) { p.Thread.Required = 1 }, "required-not-allowed": func(p *stopMetadataProfile) { p.Extra.Allowed = 0 }, "no-required-process": func(p *stopMetadataProfile) { p.Process.Required = 0 }, "no-required-extra": func(p *stopMetadataProfile) { p.Extra.Required = 0 }, "trace": func(p *stopMetadataProfile) { p.Trace = 1 }, "pledge": func(p *stopMetadataProfile) { p.Pledge = 2 }, "state": func(p *stopMetadataProfile) { p.State = 7 }, "zero-state": func(p *stopMetadataProfile) { p.State = 0 }, "zero-pledge": func(p *stopMetadataProfile) { p.Pledge = 0 }, "capacity-rebinding": func(p *stopMetadataProfile) { p.ABI.GroupCapacity++ }} {
		t.Run(name, func(t *testing.T) {
			p := metadataTestProfile()
			edit(&p)
			if checkStopMetadata(r, p) == nil {
				t.Fatal("wrong/invalid expected facts accepted")
			}
		})
	}
	// Both exact pre-attachment zero and post-attachment unsigned high trace bits.
	f := metadataTestFields()
	f[19] = "2147483649"
	r, e = parseStopMetadata(metadataTestLine(f), 123, metadataTestABI)
	p := metadataTestProfile()
	p.Trace = 1<<31 | 1
	if e != nil || checkStopMetadata(r, p) != nil || checkStopMetadata(r, metadataTestProfile()) == nil {
		t.Fatal("trace bits lost/zero baseline reused")
	}
}

func TestStopMetadataRejectProfileDriftAndSubstitution(t *testing.T) {
	// Shape-valid observations remain parseable diagnostics but fail profile checks.
	for _, c := range []struct {
		name  string
		index int
		value string
	}{{"parent", 5, "121"}, {"group", 6, "124"}, {"session", 7, "124"}, {"ruid", 8, "0"}, {"euid", 9, "74"}, {"suid", 10, "74"}, {"rgid", 11, "73"}, {"egid", 12, "73"}, {"sgid", 13, "73"}, {"thread", 16, "0"}, {"process-missing", 17, "1"}, {"process-extra", 17, "11"}, {"extra", 18, "12"}, {"trace", 19, "1"}, {"pledge", 20, "3"}, {"state", 21, "7"}} {
		t.Run(c.name, func(t *testing.T) {
			f := metadataTestFields()
			f[c.index] = c.value
			r, e := parseStopMetadata(metadataTestLine(f), 123, metadataTestABI)
			if e != nil || checkStopMetadata(r, metadataTestProfile()) == nil {
				t.Fatalf("diagnostic discarded/profile drift accepted: %v", e)
			}
		})
	}
	for _, edit := range []func(*stopMetadataRecord){func(r *stopMetadataRecord) { r.PID++ }, func(r *stopMetadataRecord) { r.Return = -1 }, func(r *stopMetadataRecord) { r.Errno = 5 }, func(r *stopMetadataRecord) { r.Values = nil }, func(r *stopMetadataRecord) { r.Values.Identity.UIDs[0]++ }, func(r *stopMetadataRecord) { r.Values.GroupCount = 1; r.Values.Groups = []uint32{74} }, func(r *stopMetadataRecord) { r.Values.Flags.Trace = 1 }, func(r *stopMetadataRecord) { r.Values.Flags.Pledge++ }, func(r *stopMetadataRecord) {
		r.Record = strings.Replace(r.Record, "\t73\t", "\t74\t", 1)
		r.Values.Identity.UIDs[0] = 74
	}} {
		r, _ := parseStopMetadata(metadataTestLine(metadataTestFields()), 123, metadataTestABI)
		edit(&r)
		if checkStopMetadata(r, metadataTestProfile()) == nil {
			t.Fatal("decoded record substituted")
		}
	}
	// Coordinate complete public record and decoded values with a different profile;
	// private original binding still rejects it instead of repairing provenance.
	r, _ := parseStopMetadata(metadataTestLine(metadataTestFields()), 123, metadataTestABI)
	f := metadataTestFields()
	for i := 8; i <= 10; i++ {
		f[i] = "75"
	}
	r.Record = string(metadataTestLine(f))
	r.Values.Identity.UIDs = [3]uint32{75, 75, 75}
	p := metadataTestProfile()
	p.UID = 75
	if checkStopMetadata(r, p) == nil {
		t.Fatal("coordinated original/value/profile substitution")
	}
	if checkStopMetadata(stopMetadataRecord{}, metadataTestProfile()) == nil {
		t.Fatal("zero unparsed record")
	}
	// Parsed group storage is not borrowed from caller bytes or another reader.
	f = metadataTestFields()
	f[14] = "2"
	f[15] = "73,74"
	data := metadataTestLine(f)
	a, _ := parseStopMetadata(data, 123, metadataTestABI)
	b, _ := parseStopMetadata(data, 123, metadataTestABI)
	a.Values.Groups[0] = 99
	if b.Values.Groups[0] != 73 || b.Record != string(data) {
		t.Fatal("parsed group storage shared")
	}
}

func TestStopMetadataConcurrentReaders(t *testing.T) {
	data := metadataTestLine(metadataTestFields())
	r, e := parseStopMetadata(data, 123, metadataTestABI)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 64 {
				got, e := parseStopMetadata(data, 123, metadataTestABI)
				if e != nil || !sameStopMetadata(got.Values, r.Values) || checkStopMetadata(r, metadataTestProfile()) != nil {
					t.Error("concurrent read mismatch")
				}
			}
		})
	}
	wg.Wait()
}

func FuzzStopMetadata(f *testing.F) {
	f.Add(metadataTestLine(metadataTestFields()))
	f.Add(metadataTestFailure())
	f.Add([]byte(""))
	g := metadataTestFields()
	g[14] = "2"
	g[15] = "0,4294967295"
	f.Add(metadataTestLine(g))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		original := bytes.Clone(data)
		r, e := parseStopMetadata(data, 123, metadataTestABI)
		if !bytes.Equal(data, original) {
			t.Fatal("input mutated")
		}
		if e != nil {
			if !reflect.DeepEqual(r, stopMetadataRecord{}) {
				t.Fatal("invalid record retained trusted result")
			}
			return
		}
		again, e := parseStopMetadata([]byte(r.Record), 123, metadataTestABI)
		if e != nil || r.Record != string(original) || len(data) > 4096 || r.PID != 123 || !sameStopMetadata(r.Values, again.Values) || r.Return != again.Return || r.Errno != again.Errno {
			t.Fatal("lossy/substituted parse")
		}
		if r.Return == -1 {
			if r.Values != nil || r.Errno == 0 || checkStopMetadata(r, metadataTestProfile()) == nil {
				t.Fatal("failed read repaired")
			}
		} else if r.Return != 0 || r.Errno != 0 || r.Values == nil || int(r.Values.GroupCount) != len(r.Values.Groups) {
			t.Fatal("invalid successful shape")
		}
		changed := r
		changed.Record = "x\n"
		if checkStopMetadata(changed, metadataTestProfile()) == nil {
			t.Fatal("record replacement")
		}
		if checkStopMetadata(r, metadataTestProfile()) == nil {
			v := r.Values
			if v.GroupCount != 0 || v.Identity.UIDs != [3]uint32{73, 73, 73} || v.Identity.GIDs != [3]uint32{74, 74, 74} || v.Flags.Trace != 0 || v.Flags.Pledge != 1 || v.Flags.State != 6 {
				t.Fatal(fmt.Sprintf("profile drift admitted: %+v", v))
			}
		}
	})
}

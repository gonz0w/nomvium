// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
)

// Synthetic header facts only. Distinct/aliased sentinels exercise classification
// without claiming any installed OpenBSD definition or actual native read.
var stopTestABI = stopLimitABI{64, math.MaxUint64, math.MaxUint64 - 1, math.MaxUint64 - 2}

func stopTestRecords(ret, errno, soft, hard string) []byte {
	return []byte("NV_STOP_BEGIN\t1\t123\t456\nNV_STOP_READ\t1\t123\t456\t" + ret + "\t" + errno + "\t" + soft + "\t" + hard + "\n")
}

func TestStopRecordsLosslessValuesAndFailedReads(t *testing.T) {
	for _, c := range []struct{ name, soft, hard string }{
		{"zero", "F:0", "F:0"}, {"finite", "F:6144", "F:6144"},
		{"large", "F:18446744073709551612", "I:18446744073709551615"},
		{"infinite", "I:18446744073709551615", "I:18446744073709551615"},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := stopTestRecords("0", "0", c.soft, c.hard)
			original := bytes.Clone(data)
			r, e := parseStopRecords(data, 123, 456, stopTestABI)
			if e != nil || checkStopRead(r, stopTestABI) != nil || r.Begin+r.Read != string(original) {
				t.Fatalf("lost valid record: %+v %v", r, e)
			}
			if fmt.Sprintf("%c:%d", r.Soft.Class, r.Soft.Value) != c.soft || fmt.Sprintf("%c:%d", r.Hard.Class, r.Hard.Value) != c.hard {
				t.Fatal("values changed")
			}
			data[0] = 'X'
			if r.Begin+r.Read != string(original) || checkStopRead(r, stopTestABI) != nil {
				t.Fatal("parsed originals alias input")
			}
		})
	}
	data := stopTestRecords("-1", "5", "-", "-")
	r, e := parseStopRecords(data, 123, 456, stopTestABI)
	if e != nil || r.Return != -1 || r.Errno != 5 || r.Soft != nil || r.Hard != nil || r.Begin+r.Read != string(data) || checkStopRead(r, stopTestABI) == nil {
		t.Fatalf("failed read repaired: %+v %v", r, e)
	}
}

func TestStopRecordsRejectCorruptEnvelope(t *testing.T) {
	good := string(stopTestRecords("0", "0", "F:6144", "F:6144"))
	cases := map[string]string{
		"missing": strings.Split(good, "\n")[0] + "\n", "partial": strings.TrimSuffix(good, "\n"),
		"duplicate": good + good, "blank": "\n" + good, "crlf": strings.ReplaceAll(good, "\n", "\r\n"),
		"reorder":      strings.Split(good, "\n")[1] + "\n" + strings.Split(good, "\n")[0] + "\n",
		"unknown":      strings.Replace(good, "NV_STOP_READ", "NV_OTHER", 1),
		"borrowed-pid": strings.Replace(good, "123", "124", 1), "borrowed-tid": strings.Replace(good, "456", "457", 1),
		"leading-zero-pid": strings.Replace(good, "123", "0123", 1), "version": strings.Replace(good, "\t1\t", "\t2\t", 1),
		"nul": good + "\x00", "unicode": strings.Replace(good, "6144", "６１４４", 1),
		"extra-field": strings.Replace(good, "F:6144\n", "F:6144\textra\n", 1),
		"space":       strings.Replace(good, "F:6144", "F: 6144", 1), "oversize-line": strings.Repeat("X", 128) + "\n" + strings.Split(good, "\n")[1] + "\n",
		"oversize-total": strings.Repeat("X", 257),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			data := []byte(s)
			original := bytes.Clone(data)
			if _, e := parseStopRecords(data, 123, 456, stopTestABI); e == nil {
				t.Fatal("corrupt envelope accepted")
			}
			if !bytes.Equal(data, original) {
				t.Fatal("failed original changed")
			}
		})
	}
}

func TestStopRecordsRejectNumbersAndReadStatus(t *testing.T) {
	for _, c := range []struct{ name, ret, errno, soft, hard string }{
		{"negative", "0", "0", "F:-1", "F:2"}, {"float", "0", "0", "F:1.0", "F:2"},
		{"overflow", "0", "0", "F:18446744073709551616", "F:2"}, {"leading-zero", "0", "0", "F:01", "F:2"},
		{"plus", "0", "0", "F:+1", "F:2"}, {"exponent", "0", "0", "F:1e2", "F:2"},
		{"wrong-tag", "0", "0", "X:1", "F:2"}, {"finite-sentinel", "0", "0", "F:18446744073709551615", "F:2"},
		{"wrong-sentinel", "0", "0", "I:1", "F:2"}, {"missing-atom", "0", "0", "-", "-"},
		{"success-errno", "0", "5", "F:1", "F:2"}, {"bad-return", "1", "0", "F:1", "F:2"},
		{"errno-padding", "0", "00", "F:1", "F:2"}, {"errno-overflow", "-1", "2147483648", "-", "-"},
		{"fail-no-errno", "-1", "0", "-", "-"}, {"fail-values", "-1", "5", "F:0", "F:0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, e := parseStopRecords(stopTestRecords(c.ret, c.errno, c.soft, c.hard), 123, 456, stopTestABI); e == nil {
				t.Fatal("invalid value/status accepted")
			}
		})
	}
}

func TestStopRecordsSentinelsAndSemanticFailures(t *testing.T) {
	for _, pair := range [][2]string{{"C:18446744073709551614", "I:18446744073709551615"}, {"F:1", "M:18446744073709551613"}, {"F:3", "F:2"}, {"I:18446744073709551615", "F:2"}} {
		r, e := parseStopRecords(stopTestRecords("0", "0", pair[0], pair[1]), 123, 456, stopTestABI)
		if e != nil || checkStopRead(r, stopTestABI) == nil {
			t.Fatalf("syntax/known-value boundary lost: %+v %v", r, e)
		}
	}
	alias := stopLimitABI{64, math.MaxUint64, math.MaxUint64, math.MaxUint64}
	r, e := parseStopRecords(stopTestRecords("0", "0", "F:0", "I:18446744073709551615"), 123, 456, alias)
	if e != nil || r.Hard.Class != 'I' || checkStopRead(r, alias) == nil {
		t.Fatal("canonical alias lost or ambiguous sentinel admitted")
	}
	for _, tag := range []string{"C", "M"} {
		if _, e := parseStopRecords(stopTestRecords("0", "0", "F:0", tag+":18446744073709551615"), 123, 456, alias); e == nil {
			t.Fatal("alias given unsupported semantic distinction")
		}
	}
	alias = stopLimitABI{64, math.MaxUint64, 9, 9}
	r, e = parseStopRecords(stopTestRecords("0", "0", "F:0", "C:9"), 123, 456, alias)
	if e != nil || checkStopRead(r, alias) == nil {
		t.Fatal("saved alias incorrectly known")
	}
	if _, e := parseStopRecords(stopTestRecords("0", "0", "F:0", "M:9"), 123, 456, alias); e == nil {
		t.Fatal("saved alias precedence ignored")
	}
	low := stopLimitABI{64, 100, 101, 102}
	r, e = parseStopRecords(stopTestRecords("0", "0", "F:103", "I:100"), 123, 456, low)
	if e != nil || r.Soft.Value != 103 || checkStopRead(r, low) == nil {
		t.Fatal("out-of-infinity value lost or admitted")
	}
}

func TestStopRecordsExpectedFactsAndOriginalBinding(t *testing.T) {
	data := stopTestRecords("0", "0", "F:1", "F:2")
	for _, abi := range []stopLimitABI{{}, {32, 9, 9, 9}, {64, 0, 9, 9}, {64, 9, 0, 9}, {64, 9, 9, 0}} {
		if _, e := parseStopRecords(data, 123, 456, abi); e == nil {
			t.Fatal("invalid trusted facts accepted")
		}
	}
	for _, ids := range [][2]int{{0, 456}, {123, -1}, {math.MaxInt32 + 1, 456}, {123, math.MaxInt32 + 1}} {
		if _, e := parseStopRecords(data, ids[0], ids[1], stopTestABI); e == nil {
			t.Fatal("invalid expected identity accepted")
		}
	}
	if checkStopRead(stopReadRecords{}, stopTestABI) == nil {
		t.Fatal("unparsed record accepted")
	}
	for _, mutate := range []func(*stopReadRecords){
		func(r *stopReadRecords) { r.Soft.Value = 0 }, func(r *stopReadRecords) { r.Errno = 5 },
		func(r *stopReadRecords) { r.Return = -1 }, func(r *stopReadRecords) { r.Begin = "" },
		func(r *stopReadRecords) { r.PID++ }, func(r *stopReadRecords) { r.Hard = nil },
	} {
		r, e := parseStopRecords(data, 123, 456, stopTestABI)
		if e != nil {
			t.Fatal(e)
		}
		mutate(&r)
		if checkStopRead(r, stopTestABI) == nil {
			t.Fatal("mutated parsed observation repaired original")
		}
	}
}

func TestStopRecordsCannotRebindHeaderFacts(t *testing.T) {
	abi := stopLimitABI{64, 100, 101, 102}
	r, e := parseStopRecords(stopTestRecords("0", "0", "F:103", "F:104"), 123, 456, abi)
	if e != nil || checkStopRead(r, abi) == nil {
		t.Fatal("original unknown range admitted")
	}
	if checkStopRead(r, stopLimitABI{64, 200, 201, 202}) == nil {
		t.Fatal("changed header facts repaired failed values")
	}
}

func TestStopRecordsConcurrentOriginals(t *testing.T) {
	data := stopTestRecords("0", "0", "F:1", "F:2")
	original := bytes.Clone(data)
	var workers sync.WaitGroup
	failures := make(chan error, 16)
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 16; j++ {
				r, e := parseStopRecords(data, 123, 456, stopTestABI)
				if e != nil {
					failures <- e
					return
				}
				if e = checkStopRead(r, stopTestABI); e != nil {
					failures <- e
					return
				}
				r.Soft.Value = 0
				r.Read = strings.Replace(r.Read, "F:1", "F:0", 1)
				if checkStopRead(r, stopTestABI) == nil {
					failures <- fmt.Errorf("changed record/value repaired original")
					return
				}
			}
		}()
	}
	workers.Wait()
	close(failures)
	for e := range failures {
		t.Error(e)
	}
	if !bytes.Equal(data, original) {
		t.Fatal("shared original changed")
	}
}

func FuzzStopRecords(f *testing.F) {
	for _, data := range [][]byte{stopTestRecords("0", "0", "F:6144", "F:6144"), stopTestRecords("-1", "5", "-", "-"), stopTestRecords("0", "0", "I:18446744073709551615", "I:18446744073709551615"), []byte("NV_STOP_BEGIN\t1\t123\t456\n")} {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		before := bytes.Clone(data)
		r, e := parseStopRecords(data, 123, 456, stopTestABI)
		if !bytes.Equal(data, before) {
			t.Fatal("parser changed input")
		}
		if e == nil {
			if r.Begin+r.Read != string(data) || r.PID != 123 || r.TID != 456 {
				t.Fatal("parser substituted evidence")
			}

			first := checkStopRead(r, stopTestABI)
			again, second := parseStopRecords(data, 123, 456, stopTestABI)
			if second != nil || again.Begin != r.Begin || again.Read != r.Read || again.Return != r.Return || again.Errno != r.Errno || !sameStopValue(again.Soft, r.Soft) || !sameStopValue(again.Hard, r.Hard) {
				t.Fatal("reparse changed observation")
			}
			repeat := checkStopRead(again, stopTestABI)
			if (first == nil) != (repeat == nil) || r.Return != 0 && first == nil {
				t.Fatal("repeated qualification repaired failed read")
			}
		}
	})
}

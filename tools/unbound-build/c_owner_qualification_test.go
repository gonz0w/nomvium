// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Synthetic source/ABI/raw expectations, not installed/native measurements.
func coQualificationTestFacts() cOwnerQualificationFacts {
	f := cOwnerQualificationFacts{Owner: coTestABI, Killed: 2, KillSignal: 9}
	for _, job := range []int{1, 2, 3, 5, 6, 7, 8, 9} {
		f.Raw[job-1].Known = true
		switch job {
		case 2:
			f.Raw[job-1].Value = 4352
		case 5, 7:
			f.Raw[job-1].Value = 0xffffff00
		case 9:
			f.Raw[job-1].Value = 9
		}
	}
	return f
}

// Independently serialized Go model for the actual Go outer handoff. Native
// clocks and inner lifecycle remain synthetic; no scaled-duration native claim.
func coQualificationSeed(b cOwnerBinding) ([]byte, []byte) {
	data, summary := coTestSeed()
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	facts := coQualificationTestFacts()
	expected, err := facts.expectation(b)
	if err != nil {
		return nil, nil
	}
	lines[0] = b.header() + fmt.Sprintf("\t1000000\t%d", b.ExecEnd)
	change := func(index int, values map[int]string) {
		fields := strings.Split(lines[index], "\t")
		for key, value := range values {
			fields[key] = value
		}
		lines[index] = strings.Join(fields, "\t")
	}
	change(7, map[int]string{26: fmt.Sprint(int64(int32(expected.raw)))})
	change(9, map[int]string{18: fmt.Sprint(b.UID), 19: fmt.Sprint(expected.code), 20: fmt.Sprint(expected.status)})
	change(11, map[int]string{14: fmt.Sprint(expected.raw)})
	end := strings.Split(lines[len(lines)-1], "\t")
	end[2], end[3] = fmt.Sprint(b.Outer), fmt.Sprint(b.Ordinal)
	if expected.failed {
		end[9] = "1"
	}
	if expected.pending {
		change(7, map[int]string{25: "1", 26: "0"})
		change(9, map[int]string{16: "0", 17: "0", 18: "-", 19: "-", 20: "-"})
		fields := strings.Split(lines[7], "\t")
		fields[2], fields[4], fields[5] = "10", "0", fmt.Sprint(b.ExecEnd)
		for i := 6; i < len(fields); i++ {
			fields[i] = "-"
		}
		fields[13] = "123"
		lines = append(lines[:10], append([]string{strings.Join(fields, "\t")}, lines[10:]...)...)
		for i := 11; i <= 14; i++ {
			change(i, map[int]string{2: fmt.Sprint(i), 5: fmt.Sprint(b.ExecEnd + uint64(i-10)*2000000), 10: fmt.Sprint(b.ExecEnd + uint64(i-10)*2000000 + 1000000)})
		}
		end[4], end[6], end[8] = "14", "14", "0"
		summary = nil
	} else {
		fields := strings.Split(strings.TrimSuffix(string(summary), "\n"), "\t")
		fields[7], fields[8], fields[9], fields[14] = fmt.Sprint(b.UID), fmt.Sprint(expected.code), fmt.Sprint(expected.status), fmt.Sprint(expected.raw)
		summary = []byte(strings.Join(fields, "\t") + "\n")
	}
	lines[len(lines)-1] = strings.Join(end, "\t")
	return []byte(strings.Join(lines, "\n") + "\n"), summary
}

func coQualificationBinding(job int) cOwnerBinding {
	b := coTestBinding()
	b.Version, b.Job, b.Kind, b.ExecEnd = 2, job, cOwnerKind(job), 1001000000
	if job == 11 {
		b.ExecEnd = 30001000000
	}
	if job == 8 {
		b.UID = 77
	}
	b.Vector, _ = cOwnerVectorDigest(job)
	return b
}

func TestCOwnerQualificationSharedCHistory(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "c-supervisor-owner-test.c")
	facts := coQualificationTestFacts()
	for _, item := range []struct {
		mode string
		job  int
	}{{"qual-zero", 1}, {"qual-17", 2}, {"qual-alias", 3}, {"qual-negative", 5}, {"qual-minimum", 6}, {"qual-maximum", 7}, {"qual-uid", 8}, {"qual-signal", 9}, {"qual-pending", 10}, {"qual-compile-pending", 11}, {"qual-pending-early", 10}} {
		t.Run(item.mode, func(t *testing.T) {
			b := coQualificationBinding(item.job)
			cmd := exec.Command(binary, item.mode, fmt.Sprintf("%x", b.Vector))
			cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
			owner := runTraceHelper(cmd, filepath.Join(t.TempDir(), "model.log"), time.Second)
			failed := item.job != 1 && item.job != 8
			want := 0
			if failed {
				want = 1
			}
			if owner.Error != "" || owner.Exit != want || !owner.Reaped || !owner.GroupAbsent || !metadataProducerAbsent(owner.PID) {
				t.Fatalf("actual host C model cleanup: %+v", owner)
			}
			h, err := parseCOwnerHistory(owner.Stdout, b)
			if err != nil {
				t.Fatalf("C original: %s %v", owner.Stdout, err)
			}
			original := bytes.Clone(owner.Stdout)
			r, err := checkCOwnerQualification(h, owner.Stderr, b, facts)
			if item.mode == "qual-pending-early" {
				if err == nil || r.Matched {
					t.Fatal("early poll exhaustion promoted to full deadline qualification")
				}
				return
			}
			if err != nil || !r.Matched || r.CommandFailed != failed || h.Failed != failed || !bytes.Equal(original, h.original) {
				t.Fatalf("qualification changed/failed original: %+v %v", r, err)
			}
			if (checkCOwnerHistory(h, owner.Stderr, b, facts.Owner) == nil) == failed {
				t.Fatal("ordinary zero-only admission changed")
			}
			if item.job >= 10 && (h.Summary || len(owner.Stderr) != 0 || !r.Pending) {
				t.Fatal("pending fabricated command summary")
			}
			data, summary := coQualificationSeed(b)
			seed, e := parseCOwnerHistory(data, b)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := checkCOwnerQualification(seed, summary, b, facts); e != nil {
				t.Fatal("independent Go seed", e)
			}
		})
	}
}

func TestCOwnerQualificationRejectsRepairs(t *testing.T) {
	for _, job := range []int{2, 3, 5, 6, 7, 8, 9, 10, 11} {
		for _, mode := range []string{"failed-flag", "guard", "status", "raw", "foreign-pid", "early-cleanup", "earlier-time", "late-envelope", "invent-summary", "missing-step", "parsed-mutation", "raw-profile", "vector", "unknown-raw"} {
			t.Run(fmt.Sprintf("%d/%s", job, mode), func(t *testing.T) {
				b := coQualificationBinding(job)
				facts := coQualificationTestFacts()
				data, summary := coQualificationSeed(b)
				lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
				row := strings.Split(lines[9], "\t")
				end := strings.Split(lines[len(lines)-1], "\t")
				switch mode {
				case "failed-flag":
					if end[9] == "1" {
						end[9] = "0"
					} else {
						end[9] = "1"
					}
				case "guard":
					row[6] = "-1"
				case "status":
					row[20] = "0"
					if job == 8 {
						row[18] = "0"
					}
					if job >= 10 {
						row[16], row[17], row[18], row[19] = "123", "20", "0", "1"
					}
				case "raw":
					for i := range lines {
						f := strings.Split(lines[i], "\t")
						if len(f) == 28 && f[3] == "11" {
							f[14] = "17"
							lines[i] = strings.Join(f, "\t")
						}
					}
				case "foreign-pid":
					row[13] = "124"
				case "early-cleanup":
					lines[8], lines[10] = lines[10], lines[8]
				case "earlier-time":
					row[5] = "1"
				case "late-envelope":
					row[10] = "50000000000"
				case "invent-summary":
					summary = append(summary, 'X')
				case "missing-step":
					lines[8] = ""
				case "raw-profile":
					facts.Raw[job-1].Value++
					if job >= 10 {
						facts.Raw[8].Value++
					}
				case "vector":
					b.Vector[0] ^= 1
				case "unknown-raw":
					facts.Raw[job-1].Known = false
					if job >= 10 {
						facts.Raw[8].Known = false
					}
				case "parsed-mutation":
					h, e := parseCOwnerHistory(data, b)
					if e != nil {
						t.Fatal(e)
					}
					h.Steps[0].Op = 9
					if r, e := checkCOwnerQualification(h, summary, b, facts); e == nil || r.Matched {
						t.Fatal("mutated parsed history accepted")
					}
					return
				}
				lines[9], lines[len(lines)-1] = strings.Join(row, "\t"), strings.Join(end, "\t")
				h, e := parseCOwnerHistory([]byte(strings.Join(lines, "\n")+"\n"), b)
				if e == nil {
					if r, e := checkCOwnerQualification(h, summary, b, facts); e == nil || r.Matched {
						t.Fatal("repaired original admitted")
					}
				}
			})
		}
	}
}

func TestCOwnerQualificationActualOuter(t *testing.T) {
	for _, job := range []int{1, 2, 3, 5, 6, 7, 8, 9, 10, 11} {
		t.Run(strconv.Itoa(job), func(t *testing.T) {
			s := coBootstrapSpecJob(t, job)
			s.Outer.Launch.Args[4] = "v2-qualification"
			facts := coQualificationTestFacts()
			snapshot := facts
			proof := s.Provenance
			s.Provenance = func(pid int) error { facts.Raw[0].Known = false; return proof(pid) }
			var runner completionRunner
			r, e := runner.runCOwnerQualification(context.Background(), s, snapshot)
			if e != nil || !r.Qualification.Matched || r.Qualification.CommandFailed != (job != 1 && job != 8) {
				t.Fatalf("actual outer, modeled inner: %+v %v", r, e)
			}
			if !r.Outer.Outer.Reaped || !r.Outer.Outer.Absent || r.Outer.Outer.Resumed || r.Outer.Outer.TerminalRaw != uint32(syscall.SIGKILL) || !metadataProducerAbsent(r.Outer.Outer.PID) {
				t.Fatal("independent outer cleanup lost")
			}
			if job >= 10 && (len(r.Outer.Output) == 0 || r.Completion.SummaryLength != 0) {
				t.Fatal("pending summary invented")
			}
		})
	}
	for _, mode := range []string{"unqualified-facts", "compiler-job", "wrong-abi", "drift", "late-cancel", "ordinary-empty-override"} {
		t.Run(mode, func(t *testing.T) {
			job := 3
			if mode == "compiler-job" {
				job = 4
			}
			s := coBootstrapSpecJob(t, job)
			s.Outer.Launch.Args[4] = "v2-qualification"
			facts := coQualificationTestFacts()
			launched := false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.Provenance = func(pid int) error { launched = launched || pid > 0; return nil }
			switch mode {
			case "unqualified-facts":
				facts.Raw[2].Known = false
			case "wrong-abi":
				facts.Owner.Stop++
			case "drift":
				guard := s.Outer.Launch.Guard
				s.Outer.Launch.Guard = func(stage string) error {
					if stage == "C-history-checked" {
						_, e := s.Files[3].WriteAt([]byte{'X'}, 0)
						return e
					}
					return guard(stage)
				}
			case "late-cancel":
				guard := s.Outer.Launch.Guard
				s.Outer.Launch.Guard = func(stage string) error {
					if stage == "C-history-checked" {
						cancel()
					}
					return guard(stage)
				}
			case "ordinary-empty-override":
				s.Outer.diagnosticEmptyOutput = true
			}
			var runner completionRunner
			r, e := runner.runCOwnerQualification(ctx, s, facts)
			if e == nil || r.Qualification.Matched {
				t.Fatal("incomplete qualification promoted", mode)
			}
			if mode == "drift" || mode == "late-cancel" {
				if !launched || len(r.History) == 0 {
					t.Fatal("failed original lost")
				}
				if !r.Outer.Outer.Reaped || !r.Outer.Outer.Absent || !metadataProducerAbsent(r.Outer.Outer.PID) {
					t.Fatal("failed comparison outer cleanup incomplete")
				}
			} else if launched || r.Outer.Outer.PID != 0 {
				t.Fatal("bad qualification allocated child")
			}
		})
	}
}

func TestCOwnerQualificationDeadlineCause(t *testing.T) {
	for _, mode := range []string{"before", "after", "early", "guard-denied", "call-failed", "invent-exit", "missing-exec", "missing-eof"} {
		t.Run(mode, func(t *testing.T) {
			b := coQualificationBinding(10)
			facts := coQualificationTestFacts()
			data, summary := coQualificationSeed(b)
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			failed := strings.Split(lines[10], "\t")
			end := strings.Split(lines[len(lines)-1], "\t")
			if mode == "after" || mode == "call-failed" {
				failed[4], failed[5], failed[6], failed[7], failed[8], failed[9], failed[10] = "1", fmt.Sprint(b.ExecEnd-1), "0", "99", "0", "99", fmt.Sprint(b.ExecEnd)
				end[5] = "14"
			}
			switch mode {
			case "early":
				failed[5] = fmt.Sprint(b.ExecEnd - 1)
			case "guard-denied":
				failed[6], failed[7] = "-1", "13"
			case "call-failed":
				failed[8], failed[9] = "-1", "13"
			case "invent-exit":
				f := strings.Split(lines[7], "\t")
				f[25] = "3"
				lines[7] = strings.Join(f, "\t")
			case "missing-exec":
				f := strings.Split(lines[7], "\t")
				f[25] = "2"
				lines[7] = strings.Join(f, "\t")
			case "missing-eof":
				f := strings.Split(lines[8], "\t")
				f[8], f[9] = "-1", "35"
				lines[8] = strings.Join(f, "\t")
			}
			lines[10], lines[len(lines)-1] = strings.Join(failed, "\t"), strings.Join(end, "\t")
			h, e := parseCOwnerHistory([]byte(strings.Join(lines, "\n")+"\n"), b)
			if e != nil {
				t.Fatal("syntax-valid cause test", e)
			}
			r, e := checkCOwnerQualification(h, summary, b, facts)
			if (e == nil) != (mode == "before" || mode == "after") || r.Matched != (e == nil) {
				t.Fatal("wrong failure classified as deadline", mode, r, e)
			}
		})
	}
}

func TestCOwnerQualificationNeverAdmitsFailedCommand(t *testing.T) {
	for _, job := range []int{3, 10} {
		s := coBootstrapSpecJob(t, job)
		s.Outer.Launch.Args[4] = "v2-qualification"
		var runner completionRunner
		r, e := runner.runCOwner(context.Background(), s)
		if e == nil || r.Qualification.Matched || !r.Outer.Outer.Reaped || !r.Outer.Outer.Absent || len(r.History) == 0 || !metadataProducerAbsent(r.Outer.Outer.PID) {
			t.Fatal("qualification escaped ordinary zero-only gate", job, e)
		}
	}
}

func FuzzCOwnerQualification(f *testing.F) {
	facts := coQualificationTestFacts()
	jobs := []int{1, 2, 3, 5, 6, 7, 8, 9, 10, 11}
	for i, job := range jobs {
		seed, summary := coQualificationSeed(coQualificationBinding(job))
		f.Add(uint8(i), seed, summary)
	}
	f.Fuzz(func(t *testing.T, selector uint8, data, summary []byte) {
		b := coQualificationBinding(jobs[int(selector)%len(jobs)])
		if len(data) > cOwnerHistoryMax || len(summary) > commandOwnerMaxBytes {
			return
		}
		original := bytes.Clone(data)
		h, e := parseCOwnerHistory(data, b)
		if e == nil {
			_, _ = checkCOwnerQualification(h, summary, b, facts)
		}
		if !bytes.Equal(data, original) {
			t.Fatal("failed/qualification original changed")
		}
	})
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Actual disposable Go outer process, entirely synthetic inner C history.
func TestCOwnerCompletionFixture(t *testing.T) {
	index := -1
	for i, a := range os.Args {
		if a == "--C-owner-fixture" {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	if len(os.Args) != index+5 {
		os.Exit(91)
	}
	history, summary := coTestSeed()
	lines := strings.Split(string(history), "\n")
	b := coTestBinding()
	b.Outer = os.Getpid()
	for i, s := range []string{os.Args[index+2], os.Args[index+3], os.Args[index+4]} {
		d, e := hex.DecodeString(s)
		if e != nil || len(d) != 32 {
			os.Exit(92)
		}
		switch i {
		case 0:
			copy(b.Artifact[:], d)
		case 1:
			copy(b.Vector[:], d)
		case 2:
			copy(b.Input[:], d)
		}
	}
	var transportCapsule bootstrapCapsule
	if strings.HasPrefix(os.Args[index+1], "v2-") {
		// Real inherited FD11/12, synthetic native expectations and C history. This
		// Go child cannot establish a native C runtime's thread/descriptor profile.
		capsuleFile := os.NewFile(11, "capsule")
		data, e := cOwnerControlBytes(capsuleFile, func() int64 {
			info, e := capsuleFile.Stat()
			if e != nil {
				os.Exit(101)
			}
			return info.Size()
		}(), bootstrapCapsuleMax, func() error { return nil })
		if e != nil {
			os.Exit(102)
		}
		capsule, e := parseBootstrapCapsule(data)
		if e != nil || capsule.Parent != os.Getppid() || capsule.Image != b.Artifact || capsule.Source != b.Input || capsule.Vector != b.Vector || capsule.Role != "COMMAND" {
			os.Exit(103)
		}
		transportCapsule = capsule
		image := os.NewFile(12, "supervisor-image")
		digest, e := bootstrapDigest(image, 64<<20, installedNoDeadline)
		if e != nil || digest != b.Artifact {
			os.Exit(104)
		}
		for _, file := range []*os.File{capsuleFile, image} {
			access, e := bootstrapAccess(file)
			flags, fe := bootstrapDescriptorFlags(file)
			if e != nil || fe != nil || access != syscall.O_RDONLY || flags != 0 {
				os.Exit(105)
			}
			syscall.CloseOnExec(int(file.Fd()))
			flags, e = bootstrapDescriptorFlags(file)
			if e != nil || flags != syscall.FD_CLOEXEC {
				os.Exit(106)
			}
		}
		b.Version = 2
		b.ExecEnd = capsule.ExecEnd
		b.Ordinal = capsule.Ordinal
		b.Job = capsule.Job
		b.Kind = cOwnerKind(b.Job)
		b.UID = *capsule.ChildEUID
		if b.Job == 8 {
			observed := b.UID
			if os.Args[index+1] == "v2-root-uid" {
				observed = 0
			}
			status := strings.Split(string(summary), "\t")
			status[7] = strconv.FormatUint(uint64(observed), 10)
			summary = []byte(strings.Join(status, "\t"))
			row := strings.Split(lines[9], "\t")
			row[18] = strconv.FormatUint(uint64(observed), 10)
			lines[9] = strings.Join(row, "\t")
		}

	}
	lines[0] = b.header() + "\t1000000\t1001000000"
	end := strings.Split(lines[len(lines)-2], "\t")
	end[2] = strconv.Itoa(b.Outer)
	lines[len(lines)-2] = strings.Join(end, "\t")
	switch os.Args[index+1] {
	case "v2-qualification":
		history, modeledSummary := coQualificationSeed(b)
		if history == nil {
			os.Exit(107)
		}
		lines = strings.Split(string(history), "\n")
		summary = modeledSummary
	case "alias":
		summary = []byte(strings.Replace(string(summary), "\t1\t0\t0\t0\t123", "\t1\t256\t0\t0\t123", 1))
		row := strings.Split(lines[9], "\t")
		row[20] = "256"
		lines[9] = strings.Join(row, "\t")
	case "foreign-header":
		lines[0] = strings.Replace(lines[0], fmt.Sprint("\t", b.Outer, "\t"), "\t1\t", 1)
	case "missing-end":
		lines = lines[:len(lines)-2]
		lines = append(lines, "")
	case "command-error":
		if _, e := os.NewFile(7, "command-error").WriteString("synthetic compile failure\n"); e != nil {
			os.Exit(93)
		}
	case "normal", "v2-normal", "v2-root-uid", "v2-packet-corrupt", "v2-packet-counter":
	default:
		os.Exit(94)
	}
	if _, e := os.NewFile(8, "history").WriteString(strings.Join(lines, "\n")); e != nil {
		os.Exit(95)
	}
	if b.Version == 2 {
		source := os.NewFile(10, "source")
		image := os.NewFile(12, "image")
		si, se := source.Stat()
		ii, ie := image.Stat()
		if se != nil || ie != nil {
			os.Exit(108)
		}
		digest, de := bootstrapDigest(source, 64<<20, installedNoDeadline)
		if de != nil {
			os.Exit(109)
		}
		s := cOwnerCompletionSpec{Binding: b, ABI: coTestABI, Bootstrap: &cOwnerBootstrapHandoff{Expected: transportCapsule, SourceFile: digest}}
		p := coTransportPacket(s, b, []byte(strings.Join(lines, "\n")), summary, si.Size(), ii.Size(), os.Args[index+1] == "v2-qualification")
		if os.Args[index+1] == "v2-packet-counter" {
			p.Numbers[3][7]++
		}
		var err error
		summary, err = p.marshal()
		if err != nil {
			os.Exit(110)
		}
		if os.Args[index+1] == "v2-packet-corrupt" {
			summary[0] = 'X'
		}
	}
	if _, e := os.Stdout.Write(summary); e != nil {
		os.Exit(96)
	}
	if e := syscall.Kill(os.Getpid(), syscall.SIGSTOP); e != nil {
		os.Exit(97)
	}
	os.Exit(98)
}
func coCompletionSpec(t *testing.T, mode string) cOwnerCompletionSpec {
	t.Helper()
	outer := completionFixtureSpec(t, "unused")
	b := coTestBinding()
	b.Outer = 0
	b.Artifact = outer.Expected
	b.Vector, _ = cOwnerVectorDigest(1)
	names := []string{"command-input", "command-output", "command-error", "history", "fixture", "supervisor.c"}
	var files [6]*os.File
	for i, n := range names {
		data := []byte(nil)
		perm := os.FileMode(0600)
		access := os.O_RDWR
		if i >= 4 {
			data = []byte("synthetic " + n + "\n")
			access = os.O_RDONLY
		}
		if i == 0 {
			access = os.O_RDONLY
		}
		if i == 4 {
			perm = 0700
		}
		p := filepath.Join(outer.Launch.Dir, n)
		if e := os.WriteFile(p, data, perm); e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(p, access, 0)
		if e != nil {
			t.Fatal(e)
		}
		files[i] = f
		t.Cleanup(func() { _ = f.Close() })
		if i == 5 {
			b.Input = sha256.Sum256(data)
		}
	}
	exe, _ := bootstrapDigest(files[4], 64<<20, installedNoDeadline)
	outer.Launch.Args = []string{outer.Launch.Path, "-test.run=^TestCOwnerCompletionFixture$", "--", "--C-owner-fixture", mode, fmt.Sprintf("%x", b.Artifact), fmt.Sprintf("%x", b.Vector), fmt.Sprintf("%x", b.Input)}
	return cOwnerCompletionSpec{Outer: outer, Binding: b, ABI: coTestABI, Files: files, Executable: exe, Provenance: func(int) error { return nil }, ReserveBytes: func(int64) error { return nil }}
}
func TestCOwnerCompletionActualHandoff(t *testing.T) {
	for _, mode := range []string{"normal", "alias", "foreign-header", "missing-end", "command-error", "proof-denied", "same-size-history", "route-swap"} {
		t.Run(mode, func(t *testing.T) {
			s := coCompletionSpec(t, mode)
			if mode == "proof-denied" || mode == "same-size-history" || mode == "route-swap" {
				s.Outer.Launch.Args[4] = "normal"
			}
			proofs, reserves := []int{}, 0
			s.ReserveBytes = func(n int64) error {
				reserves++
				if n != cOwnerHistoryMax+1+4*((64<<10)+1) {
					return errors.New("missing output reservation")
				}
				return nil
			}
			s.Provenance = func(pid int) error {
				proofs = append(proofs, pid)
				if mode == "proof-denied" && pid > 0 {
					return errors.New("producer unqualified")
				}
				return nil
			}
			guard := s.Outer.Launch.Guard
			swapped := false
			s.Outer.Launch.Guard = func(stage string) error {
				if stage == "C-history-checked" {
					if mode == "same-size-history" {
						if _, e := s.Files[3].WriteAt([]byte{'X'}, 0); e != nil {
							return e
						}
					}
					if mode == "route-swap" && !swapped {
						swapped = true
						p := filepath.Join(s.Outer.Launch.Dir, "history")
						if e := os.Rename(p, p+"-old"); e != nil {
							return e
						}
						if e := os.WriteFile(p, nil, 0600); e != nil {
							return e
						}
					}
				}
				return guard(stage)
			}
			var runner completionRunner
			out, e := runner.runCOwner(context.Background(), s)
			if (e == nil) != (mode == "normal") {
				t.Fatalf("handoff %s: %+v %v", mode, out, e)
			}
			if !out.Outer.Outer.Reaped || !out.Outer.Outer.Absent || out.Outer.Outer.Resumed || out.Outer.Outer.TerminalRaw != uint32(syscall.SIGKILL) || !metadataProducerAbsent(out.Outer.Outer.PID) {
				t.Fatalf("lost independent outer cleanup: %+v %v", out, e)
			}
			if len(proofs) != 2 || proofs[0] != 0 || proofs[1] != out.Outer.Outer.PID || reserves != 1 {
				t.Fatal("authority learned from header or missing reservation", proofs, reserves)
			}
			if len(out.History) == 0 || mode != "normal" && out.HistoryError == "" {
				t.Fatal("lost original failed evidence")
			}
			for _, f := range s.Files {
				if _, e := f.Stat(); e != nil {
					t.Fatal("closed caller evidence descriptor")
				}
			}
		})
	}
}
func TestCOwnerCompletionDeniesBeforeLaunch(t *testing.T) {
	for _, mode := range []string{"unknown-job", "wrong-vector", "self-outer", "missing-proof", "missing-budget", "denied-budget", "denied-proof", "alias", "dirty", "source-drift"} {
		t.Run(mode, func(t *testing.T) {
			s := coCompletionSpec(t, "normal")
			switch mode {
			case "unknown-job":
				s.Binding.Job = 5
			case "wrong-vector":
				s.Binding.Vector[0] ^= 1
			case "self-outer":
				s.Binding.Outer = os.Getpid()
			case "missing-proof":
				s.Provenance = nil
			case "missing-budget":
				s.ReserveBytes = nil
			case "denied-budget":
				s.ReserveBytes = func(int64) error { return errors.New("aggregate full") }
			case "denied-proof":
				s.Provenance = func(int) error { return errors.New("unqualified") }
			case "alias":
				s.Files[1] = s.Outer.Launch.Files[1]
			case "dirty":
				_, _ = s.Files[3].WriteString("old run")
			case "source-drift":
				_ = os.WriteFile(filepath.Join(s.Outer.Launch.Dir, "supervisor.c"), []byte("changed"), 0600)
			}
			var runner completionRunner
			out, e := runner.runCOwner(context.Background(), s)
			if e == nil || out.Outer.Outer.PID != 0 {
				t.Fatalf("launched denied capability %+v %v", out, e)
			}
		})
	}
}

func TestCOwnerCompletionRefusesUnreservedFailureSentinels(t *testing.T) {
	for _, bootstrap := range []bool{false, true} {
		t.Run(fmt.Sprint(bootstrap), func(t *testing.T) {
			var s cOwnerCompletionSpec
			if bootstrap {
				s = coBootstrapSpec(t)
			} else {
				s = coCompletionSpec(t, "normal")
			}
			// Historical allowance excluded failed stream/history sentinels and
			// one of the two capsule sentinels. Refuse before provenance or birth.
			oldAllowance := int64(cOwnerHistoryMax + 4*(64<<10))
			if bootstrap {
				oldAllowance += 2*bootstrapCapsuleMax + 1
			}
			full := errors.New("failure originals exceed remaining export allowance")
			reserves, proofs := 0, 0
			s.ReserveBytes = func(n int64) error {
				reserves++
				if n > oldAllowance {
					return full
				}
				return nil
			}
			s.Provenance = func(int) error { proofs++; return nil }
			r, e := new(completionRunner).runCOwner(context.Background(), s)
			if !errors.Is(e, full) || reserves != 1 || proofs != 0 || r.Outer.Outer.PID != 0 || r.Outer.OutputReadAttempted || r.Outer.StderrReadAttempted {
				t.Fatal("unreserved failure evidence birthed child", reserves, proofs, e)
			}
		})
	}
}

func TestCOwnerCompletionSerializesBeforeProof(t *testing.T) {
	s := coCompletionSpec(t, "normal")
	var runner completionRunner
	denials := 0
	s.Provenance = func(pid int) error {
		if pid == 0 {
			_, e := runner.runCOwner(context.Background(), s)
			if e == nil || !strings.Contains(e.Error(), "busy") {
				return errors.New("reentrant C capability ran")
			}
			denials++
			_, e = runner.run(context.Background(), completionOrdinary, s.Outer, completionCheck)
			if e == nil || !strings.Contains(e.Error(), "busy") {
				return errors.New("nested ordinary completion ran")
			}
			denials++
		}
		return nil
	}
	out, e := runner.runCOwner(context.Background(), s)
	if e != nil || denials != 2 || !out.Outer.Outer.Absent {
		t.Fatalf("serialization/cleanup: %+v %v", out, e)
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func capsuleTestCommand(job int) bootstrapCapsule {
	uid := uint32(0)
	if job == 8 {
		uid = 77
	}
	c := bootstrapCapsule{Role: "COMMAND", Job: job, Ordinal: 1, Parent: 456, ChildEUID: &uid, Phase: "QUALIFICATION", ExecEnd: 900000000, StageEnd: 8000000000}
	if job == 4 {
		c.Phase = "REPLAY"
	}
	if job == 12 {
		c.Phase = "ADMITTED"
	}
	for i, d := range []*[32]byte{&c.Image, &c.Source, &c.Vector, &c.Inputs, &c.Namespace, &c.ABI, &c.VM} {
		*d = sha256.Sum256([]byte(fmt.Sprint("synthetic-not-authority-", i)))
	}
	return c
}
func capsuleTestCases(t *testing.T) map[string][]byte {
	t.Helper()
	c := capsuleTestCommand(1)
	seed, e := c.marshal()
	if e != nil {
		t.Fatal(e)
	}
	cases := map[string][]byte{}
	change := func(name, from, to string) { cases[name] = bytes.Replace(seed, []byte(from), []byte(to), 1) }
	change("version", "CAPSULE\t1", "CAPSULE\t2")
	change("crlf", "\n", "\r\n")
	change("nul", "COMMAND", "COMM\x00AND")
	change("unknown", "role\t", "unknown\t")
	change("duplicate", "job\t1", "role\tCOMMAND")
	change("order", "role\tCOMMAND\njob\t1", "job\t1\nrole\tCOMMAND")
	change("extra-tab", "role\tCOMMAND", "role\tCOMMAND\t")
	change("unknown-role", "COMMAND", "EXEC")
	change("wrong-phase", "QUALIFICATION", "ADMITTED")
	change("zero-job", "job\t1", "job\t0")
	change("unknown-job", "job\t1", "job\t13")
	change("plus-job", "job\t1", "job\t+1")
	change("zero-prefixed-job", "job\t1", "job\t01")
	change("zero-ordinal", "ordinal\t1", "ordinal\t0")
	change("wide-ordinal", "ordinal\t1", "ordinal\t33")
	change("init-parent", "parent\t456", "parent\t1")
	change("wide-parent", "parent\t456", "parent\t2147483648")
	change("command-target", "target\t-", "target\t123")
	change("zero-target", "target\t-", "target\t0")
	change("missing-uid", "child-euid\t0", "child-euid\t-")
	change("wrong-uid", "child-euid\t0", "child-euid\t77")
	change("wide-uid", "child-euid\t0", "child-euid\t4294967296")
	change("negative-uid", "child-euid\t0", "child-euid\t-1")
	change("absent-deadline", "exec-end-ns\t900000000", "exec-end-ns\t-")
	change("zero-deadline", "exec-end-ns\t900000000", "exec-end-ns\t0")
	change("wide-deadline", "exec-end-ns\t900000000", "exec-end-ns\t18446744073709551616")
	change("short-stage", "stage-end-ns\t8000000000", "stage-end-ns\t1")
	for _, key := range []string{"image", "source", "vector", "inputs", "namespace", "abi", "vm"} {
		for _, bad := range []string{"-", strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
			lines := strings.Split(string(seed), "\n")
			for i, line := range lines {
				if strings.HasPrefix(line, key+"\t") {
					lines[i] = key + "\t" + bad
				}
			}
			cases[key+"-"+bad] = []byte(strings.Join(lines, "\n"))
		}
	}
	cases["missing-final-newline"] = bytes.Clone(seed[:len(seed)-1])
	cases["extra-final-newline"] = append(bytes.Clone(seed), '\n')
	cases["extra-field"] = append(bytes.Clone(seed), []byte("extra\t1\n")...)
	cases["oversize"] = bytes.Repeat([]byte{'a'}, 4097)
	return cases
}

// Own actual host compiler/helpers, using synthetic authority. These are codec
// and record agreement checks, never native entry/credential/clock qualification.
func bootstrapContractHost(t *testing.T, binary string, input []byte, args ...string) traceHelperReceipt {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	r := runTraceHelper(cmd, filepath.Join(t.TempDir(), "stderr"), time.Second)
	if r.Error != "" || !r.Reaped || !r.GroupAbsent || !metadataProducerAbsent(r.PID) || len(r.Stderr) != 0 {
		t.Fatalf("host codec fixture cleanup: %+v", r)
	}
	return r
}
func TestBootstrapCapsuleCGoAgreement(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "bootstrap-contract-test.c")
	for job := 1; job <= 12; job++ {
		t.Run(fmt.Sprint("job-", job), func(t *testing.T) {
			c := capsuleTestCommand(job)
			data, e := c.marshal()
			if e != nil {
				t.Fatal(e)
			}
			got, e := parseBootstrapCapsule(data)
			if e != nil || !reflect.DeepEqual(got, c) {
				t.Fatalf("roundtrip: %+v %v", got, e)
			}
			r := bootstrapContractHost(t, binary, data)
			want := fmt.Sprintf("CAPSULE\t3\t%d\t1\t456\t0\t%d\t1\t%d\t%d\t%d\t%x\t%x\t%x\t%x\t%x\t%x\t%x\n", job, map[string]int{"QUALIFICATION": 1, "REPLAY": 2, "ADMITTED": 3}[c.Phase], *c.ChildEUID, c.ExecEnd, c.StageEnd, c.Image, c.Source, c.Vector, c.Inputs, c.Namespace, c.ABI, c.VM)
			if r.Exit != 0 || string(r.Stdout) != want {
				t.Fatalf("C/Go field drift: exit=%d %s", r.Exit, r.Stdout)
			}
			v, _ := cOwnerVector(job)
			vector := bootstrapContractHost(t, binary, nil, "vector", strconv.Itoa(job))
			if vector.Exit != 0 || string(vector.Stdout) != strings.Join(v, "\n")+"\n" {
				t.Fatal("fixed C/Go argv drift")
			}
		})
	}
	for _, role := range []string{"ABI", "INITIAL", "PROFILE"} {
		t.Run(role, func(t *testing.T) {
			c := capsuleTestCommand(1)
			c.Role = role
			c.Job = 0
			c.ChildEUID = nil
			c.Vector = [32]byte{}
			if role == "INITIAL" {
				c.Role = "ABI"
				c.ABI = [32]byte{}
				c.ExecEnd = 0
				c.StageEnd = 0
			}
			if role == "PROFILE" {
				c.Target = 123
			}
			data, e := c.marshal()
			if e != nil {
				t.Fatal(e)
			}
			got, e := parseBootstrapCapsule(data)
			if e != nil || !reflect.DeepEqual(c, got) {
				t.Fatal("inert capsule drift", e)
			}
			if r := bootstrapContractHost(t, binary, data); r.Exit != 0 {
				t.Fatal("C rejected inert Go capsule")
			}
		})
	}
	for name, data := range capsuleTestCases(t) {
		t.Run(name, func(t *testing.T) {
			if _, e := parseBootstrapCapsule(data); e == nil {
				t.Fatal("Go accepted invalid capsule")
			}
			if r := bootstrapContractHost(t, binary, data); r.Exit == 0 || len(r.Stdout) != 0 {
				t.Fatal("C accepted invalid capsule")
			}
		})
	}
}
func TestBootstrapCapsuleRoleBoundaries(t *testing.T) {
	for _, mutate := range []func(*bootstrapCapsule){
		func(c *bootstrapCapsule) { c.Job = 8 }, func(c *bootstrapCapsule) { c.Job = 4 }, func(c *bootstrapCapsule) { c.Job = 12 },
		func(c *bootstrapCapsule) { c.Role = "ABI" }, func(c *bootstrapCapsule) { c.Role = "PROFILE" },
		func(c *bootstrapCapsule) {
			c.Role = "ABI"
			c.Job = 0
			c.ChildEUID = nil
			c.Vector = [32]byte{}
			c.ABI = [32]byte{}
		},
		func(c *bootstrapCapsule) { c.Parent = 1 }, func(c *bootstrapCapsule) { c.Target = -1 },
	} {
		c := capsuleTestCommand(1)
		mutate(&c)
		if _, e := c.marshal(); e == nil {
			t.Fatal("invalid role/binding marshalled")
		}
	}
}
func TestBootstrapManifestIdentity(t *testing.T) {
	a := bootstrapManifestRow{Name: "a/header.h", Bytes: 7, SHA256: sha256.Sum256([]byte("header"))}
	b := bootstrapManifestRow{Name: "b.c", Bytes: 11, SHA256: sha256.Sum256([]byte("source"))}
	before := []bootstrapManifestRow{b, a}
	original := append([]bootstrapManifestRow(nil), before...)
	h, e := bootstrapManifestIdentity(before)
	if e != nil {
		t.Fatal(e)
	}
	want := sha256.Sum256([]byte(fmt.Sprintf("%s\t%d\t%x\n%s\t%d\t%x\n", a.Name, a.Bytes, a.SHA256, b.Name, b.Bytes, b.SHA256)))
	if h != want || !reflect.DeepEqual(before, original) {
		t.Fatal("noncanonical/mutable manifest")
	}
	for _, name := range []string{"", "/a", "a/", "a//b", "a/../b", ".", "../b", "a\\b", "a b", "a\tb", "a\nb", "a\x00b", "é"} {
		x := a
		x.Name = name
		if _, e := bootstrapManifestIdentity([]bootstrapManifestRow{x}); e == nil {
			t.Fatalf("invalid path %q", name)
		}
	}
	for _, rows := range [][]bootstrapManifestRow{nil, {a, a}, make([]bootstrapManifestRow, 20001), {{Name: "a"}}} {
		if _, e := bootstrapManifestIdentity(rows); e == nil {
			t.Fatal("invalid closure")
		}
	}
	changed := b
	changed.Bytes++
	other, _ := bootstrapManifestIdentity([]bootstrapManifestRow{a, changed})
	if other == h {
		t.Fatal("unbound size")
	}
}
func TestBootstrapClockRecordsAndProjection(t *testing.T) {
	good := []byte("NV_BOOT_CLOCK\t1\t123\t3\t0\t0\t2\t5\t2000000005\n")
	c, e := parseBootstrapClock(good, 123, 3)
	if e != nil {
		t.Fatal(e)
	}
	before := time.Unix(100, 0)
	after := before.Add(200 * time.Millisecond)
	deadline := before.Add(time.Second)
	end, e := bootstrapClockProjection(c, before, after, deadline)
	if e != nil || end != 2800000005 {
		t.Fatal("sample latency was not subtracted", end, e)
	}
	for _, text := range []string{
		"NV_BOOT_CLOCK\t1\t123\t3\t-1\t22\t-\t-\t-\n",
	} {
		failed, e := parseBootstrapClock([]byte(text), 123, 3)
		if e != nil || failed.Result != -1 || failed.Errno != 22 {
			t.Fatal("original failure lost", e)
		}
		if _, e = bootstrapClockProjection(failed, before, after, deadline); e == nil {
			t.Fatal("failed clock authorized projection")
		}
	}
	for name, data := range map[string][]byte{
		"pid": bytes.Replace(good, []byte("123"), []byte("124"), 1), "clock": bytes.Replace(good, []byte("\t3\t"), []byte("\t4\t"), 1),
		"success-errno":    bytes.Replace(good, []byte("\t0\t0\t"), []byte("\t0\t22\t"), 1),
		"ns-mismatch":      bytes.Replace(good, []byte("2000000005"), []byte("2000000006"), 1),
		"denormal":         []byte("NV_BOOT_CLOCK\t1\t123\t3\t0\t0\t2\t1000000000\t3000000000\n"),
		"overflow":         []byte("NV_BOOT_CLOCK\t1\t123\t3\t0\t0\t18446744074\t0\t0\n"),
		"negative-seconds": []byte("NV_BOOT_CLOCK\t1\t123\t3\t0\t0\t-1\t0\t0\n"),
		"failure-times":    []byte("NV_BOOT_CLOCK\t1\t123\t3\t-1\t22\t0\t0\t0\n"),
		"failure-errno":    []byte("NV_BOOT_CLOCK\t1\t123\t3\t-1\t0\t-\t-\t-\n"),
		"bad-ret":          []byte("NV_BOOT_CLOCK\t1\t123\t3\t1\t22\t-\t-\t-\n"),
		"no-lf":            good[:len(good)-1], "extra-lf": append(bytes.Clone(good), '\n'),
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := parseBootstrapClock(data, 123, 3); e == nil {
				t.Fatal("bad clock accepted")
			}
		})
	}
	for _, bracket := range [][3]time.Time{{{}, after, deadline}, {before, {}, deadline}, {before, after, {}}, {after, before, deadline}, {before, deadline, deadline}, {before, after, after.Add(41 * time.Second)}} {
		if _, e := bootstrapClockProjection(c, bracket[0], bracket[1], bracket[2]); e == nil {
			t.Fatal("bad bracket accepted")
		}
	}
	overflow := c
	overflow.Seconds = math.MaxUint64 / 1000000000
	overflow.Nanoseconds = math.MaxUint64 % 1000000000
	overflow.NS = math.MaxUint64
	if _, e := bootstrapClockProjection(overflow, before, after, deadline); e == nil {
		t.Fatal("projection overflow")
	}
}
func TestBootstrapClockCOriginals(t *testing.T) {
	binary := commandTerminalFixtureSource(t, "bootstrap-contract-test.c")
	for _, mode := range []string{"clock", "clock-failure", "clock-negative", "clock-denormal"} {
		t.Run(mode, func(t *testing.T) {
			r := bootstrapContractHost(t, binary, nil, mode)
			if mode == "clock-negative" || mode == "clock-denormal" {
				if r.Exit != 1 || len(r.Stdout) != 0 {
					t.Fatal("invalid native time serialized")
				}
				return
			}
			fields := strings.Split(string(r.Stdout), "\t")
			if r.Exit != 0 || len(fields) != 9 {
				t.Fatal("C clock shape")
			}
			clock, e := strconv.Atoi(fields[3])
			if e != nil {
				t.Fatal(e)
			}
			c, e := parseBootstrapClock(r.Stdout, r.PID, clock)
			if e != nil {
				t.Fatal("C record mismatch", e)
			}
			if mode == "clock" && (c.Result != 0 || c.NS == 0) || mode == "clock-failure" && (c.Result != -1 || c.Errno == 0) {
				t.Fatal("raw C result lost")
			}
		})
	}
}
func FuzzBootstrapCapsule(f *testing.F) {
	c := capsuleTestCommand(1)
	seed, _ := c.marshal()
	f.Add(seed)
	f.Add([]byte("NV_BOOT_CAPSULE\t1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, e := parseBootstrapCapsule(data)
		if e != nil {
			return
		}
		out, e := c.marshal()
		if e != nil || !bytes.Equal(out, data) {
			t.Fatal("noncanonical capsule accepted")
		}
	})
}
func FuzzBootstrapClock(f *testing.F) {
	f.Add([]byte("NV_BOOT_CLOCK\t1\t123\t3\t0\t0\t2\t5\t2000000005\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, e := parseBootstrapClock(data, 123, 3)
		if e != nil {
			return
		}
		if c.Result == 0 && (c.Nanoseconds >= 1000000000 || c.NS != c.Seconds*1000000000+c.Nanoseconds) {
			t.Fatal("clock arithmetic")
		}
	})
}

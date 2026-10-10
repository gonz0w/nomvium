// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type fixture struct {
	sources, want map[string][]byte
	bodies        map[string]string
}

func example() fixture {
	f := fixture{map[string][]byte{}, map[string][]byte{}, map[string]string{}}
	for _, name := range Targets() {
		f.sources[name] = []byte("head\nold\ntail\n")
		f.want[name] = []byte("head\nnew\ntail\n")
		f.bodies[name] = "@@ -1,3 +1,3 @@\n head\n-old\n+new\n tail\n"
	}
	return f
}

func (f fixture) material() ([]byte, Plan) {
	var patch strings.Builder
	plan := Plan{Files: map[string]Identity{}}
	for _, name := range Targets() {
		fmt.Fprintf(&patch, "--- a/%s\n+++ b/%s\n%s", name, name, f.bodies[name])
		plan.Files[name] = Identity{sha256.Sum256(f.sources[name]), sha256.Sum256(f.want[name])}
	}
	data := []byte(patch.String())
	plan.PatchSHA256 = sha256.Sum256(data)
	return data, plan
}

func accept(t *testing.T, f fixture) {
	t.Helper()
	patch, plan := f.material()
	got, err := Check(patch, f.sources, plan)
	if err != nil || !reflect.DeepEqual(got, f.want) {
		t.Fatalf("Check: %v, unexpected complete candidate", err)
	}
}

func reject(t *testing.T, patch []byte, sources map[string][]byte, plan Plan) {
	t.Helper()
	got, err := Check(patch, sources, plan)
	if err == nil || got != nil {
		t.Fatalf("rejection must return error and nil candidate: %v", err)
	}
}

func TestExactApplication(t *testing.T) {
	accept(t, example())
	name := Targets()[0]
	for _, tc := range []struct{ title, before, after, body string }{
		{"empty insertion", "", "new\n", "@@ -0,0 +1 @@\n+new\n"},
		{"complete deletion", "old\n", "", "@@ -1 +0,0 @@\n-old\n"},
		{"before first", "old\n", "new\nold\n", "@@ -0,0 +1 @@\n+new\n"},
		{"after last", "old\n", "old\nnew\n", "@@ -1,0 +2 @@\n+new\n"},
		{"delete middle", "head\nold\ntail\n", "head\ntail\n", "@@ -2 +1,0 @@\n-old\n"},
		{"multiple shifted hunks", "a\nb\nc\nd\n", "a\nx\ny\nc\nz\n", "@@ -2 +2,2 @@\n-b\n+x\n+y\n@@ -4 +5 @@\n-d\n+z\n"},
		{"header-like source", "-- a/util/netevent.c\n", "++ b/util/netevent.c\n", "@@ -1 +1 @@\n--- a/util/netevent.c\n+++ b/util/netevent.c\n"},
		{"blank lines", "\nold\n", "\nnew\n", "@@ -1,2 +1,2 @@\n \n-old\n+new\n"},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := example()
			f.sources[name], f.want[name], f.bodies[name] = []byte(tc.before), []byte(tc.after), tc.body
			accept(t, f)
		})
	}
}

func TestRejectMalformedOrOffsetHunks(t *testing.T) {
	for title, body := range map[string]string{
		"offset matching text":    "@@ -1 +1 @@\n-old\n+new\n",
		"fuzzy context":           "@@ -1,3 +1,3 @@\n wrong\n-old\n+new\n tail\n",
		"wrong output position":   "@@ -2 +3 @@\n-old\n+new\n",
		"overlap":                 "@@ -2 +2 @@\n-old\n+new\n@@ -2 +2 @@\n-old\n+new\n",
		"out of source":           "@@ -4 +4 @@\n-old\n+new\n",
		"wrong count":             "@@ -2,2 +2 @@\n-old\n+new\n",
		"extra body":              "@@ -2 +2 @@\n-old\n+new\n+extra\n",
		"no hunks":                "",
		"empty range":             "@@ -0,0 +0,0 @@\n",
		"zero nonempty start":     "@@ -0 +1 @@\n-old\n+new\n",
		"negative coordinate":     "@@ --1 +1 @@\n-old\n+new\n",
		"noncanonical coordinate": "@@ -02 +2 @@\n-old\n+new\n",
		"overflow":                "@@ -4294967296 +2 @@\n-old\n+new\n",
		"over coordinate cap":     "@@ -32769 +2 @@\n-old\n+new\n",
		"section name":            "@@ -2 +2 @@ function\n-old\n+new\n",
		"unsupported prefix":      "@@ -2 +2 @@\n!old\n+new\n",
		"newline annotation":      "@@ -2 +2 @@\n-old\n+new\n\\ No newline at end of file\n",
		"bare blank":              "@@ -2 +2 @@\n\n",
	} {
		t.Run(title, func(t *testing.T) {
			f := example()
			f.bodies[Targets()[0]] = body
			patch, plan := f.material()
			reject(t, patch, f.sources, plan)
		})
	}
}

func TestTargetAndIdentityRejection(t *testing.T) {
	for _, title := range []string{"extra source", "missing source", "unknown source", "extra plan", "missing plan", "unknown plan", "missing before", "missing after", "unchanged", "before disagreement", "last after disagreement", "patch disagreement", "missing patch hash", "duplicate", "omitted", "reordered headers", "timestamp", "git metadata", "absolute path", "traversal", "rename", "unterminated patch", "binary patch", "CR patch", "invalid UTF8 patch", "empty patch", "unterminated source", "binary source", "CR source", "invalid UTF8 source"} {
		t.Run(title, func(t *testing.T) {
			f := example()
			patch, plan := f.material()
			name, last := Targets()[0], Targets()[5]
			id := plan.Files[name]
			switch title {
			case "extra source":
				f.sources["extra.c"] = nil
			case "missing source":
				delete(f.sources, name)
			case "unknown source":
				f.sources["extra.c"] = f.sources[name]
				delete(f.sources, name)
			case "extra plan":
				plan.Files["extra.c"] = id
			case "missing plan":
				delete(plan.Files, name)
			case "unknown plan":
				plan.Files["extra.c"] = id
				delete(plan.Files, name)
			case "missing before":
				id.Before = [32]byte{}
				plan.Files[name] = id
			case "missing after":
				id.After = [32]byte{}
				plan.Files[name] = id
			case "unchanged":
				id.After = id.Before
				plan.Files[name] = id
			case "before disagreement":
				f.sources[last][0] = 'X'
			case "last after disagreement":
				id = plan.Files[last]
				id.After[0] ^= 1
				plan.Files[last] = id
			case "patch disagreement":
				patch[0] ^= 1
			case "missing patch hash":
				plan.PatchSHA256 = [32]byte{}
			case "duplicate":
				patch = append(patch, patch...)
			case "omitted":
				patch = patch[:bytes.Index(patch, []byte("--- a/"+last))]
			case "reordered headers":
				patch = bytes.Replace(patch, []byte("+++ b/"+name), []byte("+++ b/"+last), 1)
			case "timestamp":
				patch = bytes.Replace(patch, []byte("--- a/"+name+"\n"), []byte("--- a/"+name+"\t2026-10-10\n"), 1)
			case "git metadata":
				patch = append([]byte("diff --git a/x b/x\n"), patch...)
			case "absolute path":
				patch = bytes.Replace(patch, []byte("--- a/"+name), []byte("--- /"+name), 1)
			case "traversal":
				patch = bytes.Replace(patch, []byte("--- a/"+name), []byte("--- a/../"+name), 1)
			case "rename":
				patch = bytes.Replace(patch, []byte("+++ b/"+name), []byte("+++ b/renamed.c"), 1)
			case "unterminated patch":
				patch = patch[:len(patch)-1]
			case "binary patch":
				patch[0] = 0
			case "CR patch":
				patch[0] = '\r'
			case "invalid UTF8 patch":
				patch[0] = 0xff
			case "empty patch":
				patch = nil
			case "unterminated source":
				f.sources[name] = []byte("old")
			case "binary source":
				f.sources[name] = []byte{0, '\n'}
			case "CR source":
				f.sources[name] = []byte("old\r\n")
			case "invalid UTF8 source":
				f.sources[name] = []byte{0xff, '\n'}
			}
			// Malformed grammar remains rejected even when its digest is pinned.
			if title != "patch disagreement" && title != "missing patch hash" {
				plan.PatchSHA256 = sha256.Sum256(patch)
			}
			if title == "unterminated source" || title == "binary source" || title == "CR source" || title == "invalid UTF8 source" {
				id = plan.Files[name]
				id.Before = sha256.Sum256(f.sources[name])
				plan.Files[name] = id
			}
			reject(t, patch, f.sources, plan)
		})
	}
}

func TestReorderedFilesAndImmutableConcurrentUse(t *testing.T) {
	f := example()
	patch, plan := f.material()
	blocks := bytes.Split(patch, []byte("--- a/"))[1:]
	var reverse []byte
	for i := len(blocks) - 1; i >= 0; i-- {
		reverse = append(reverse, []byte("--- a/")...)
		reverse = append(reverse, blocks[i]...)
	}
	plan.PatchSHA256 = sha256.Sum256(reverse)
	before := fmt.Sprintf("%q%v%v", reverse, f.sources, plan)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Check(reverse, f.sources, plan)
			if err != nil || !reflect.DeepEqual(got, f.want) {
				t.Errorf("concurrent candidate: %v", err)
				return
			}
			got[Targets()[0]][0] = 'X'
			delete(got, Targets()[1])
		}()
	}
	wg.Wait()
	if before != fmt.Sprintf("%q%v%v", reverse, f.sources, plan) {
		t.Fatal("mutated trusted inputs")
	}
	allowed := Targets()
	allowed[0] = "outside.c"
	if Targets()[0] != "services/outside_network.c" {
		t.Fatal("mutated fixed boundary")
	}
}

func TestLimits(t *testing.T) {
	name := Targets()[0]
	for _, tc := range []struct {
		title         string
		before, after []byte
		body          string
		pass          bool
	}{
		{"file at cap", bytes.Repeat([]byte(strings.Repeat("x", 1023)+"\n"), 1024), append([]byte("y"), bytes.Repeat([]byte(strings.Repeat("x", 1023)+"\n"), 1024)[1:]...), "@@ -1 +1 @@\n-" + strings.Repeat("x", 1023) + "\n+y" + strings.Repeat("x", 1022) + "\n", true},
		{"file over cap", bytes.Repeat([]byte("x\n"), MaxFileBytes/2+1), []byte("y\n"), "@@ -1 +1 @@\n-x\n+y\n", false},
		{"lines at cap", bytes.Repeat([]byte("a\n"), MaxLines), append([]byte("b\n"), bytes.Repeat([]byte("a\n"), MaxLines-1)...), "@@ -1 +1 @@\n-a\n+b\n", true},
		{"source lines over cap", bytes.Repeat([]byte("a\n"), MaxLines+1), []byte("b\n"), "@@ -1 +1 @@\n-a\n+b\n", false},
		{"output lines over cap", bytes.Repeat([]byte("a\n"), MaxLines), append([]byte("b\n"), bytes.Repeat([]byte("a\n"), MaxLines)...), "@@ -0,0 +1 @@\n+b\n", false},
		{"output file over cap", bytes.Repeat([]byte(strings.Repeat("x", 1023)+"\n"), 1024), nil, "@@ -0,0 +1 @@\n+y\n", false},
		{"source line over cap", []byte(strings.Repeat("a", MaxLineBytes+1) + "\n"), []byte("b\n"), "@@ -1 +1 @@\n-a\n+b\n", false},
		{"patch line over cap", []byte("a\n"), []byte(strings.Repeat("b", MaxLineBytes) + "\n"), "@@ -1 +1 @@\n-a\n+" + strings.Repeat("b", MaxLineBytes) + "\n", false},
		{"patch line at cap", []byte("a\n"), []byte(strings.Repeat("b", MaxLineBytes-1) + "\n"), "@@ -1 +1 @@\n-a\n+" + strings.Repeat("b", MaxLineBytes-1) + "\n", true},
		{"untouched source line at cap", []byte("a\n" + strings.Repeat("b", MaxLineBytes) + "\n"), []byte("c\n" + strings.Repeat("b", MaxLineBytes) + "\n"), "@@ -1 +1 @@\n-a\n+c\n", true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := example()
			f.sources[name], f.want[name], f.bodies[name] = tc.before, tc.after, tc.body
			patch, plan := f.material()
			if tc.pass {
				accept(t, f)
			} else {
				reject(t, patch, f.sources, plan)
				_, err := Check(patch, f.sources, plan)
				if !strings.Contains(err.Error(), "cap exceeded") && !strings.Contains(err.Error(), "oversized") {
					t.Fatalf("fixture did not reach its resource gate: %v", err)
				}
			}
		})
	}
	for _, count := range []int{MaxHunks - 5, MaxHunks - 4} {
		f := example()
		f.sources[name] = bytes.Repeat([]byte("a\n"), count)
		f.want[name] = bytes.Repeat([]byte("b\n"), count)
		var body strings.Builder
		for i := 1; i <= count; i++ {
			fmt.Fprintf(&body, "@@ -%d +%d @@\n-a\n+b\n", i, i)
		}
		f.bodies[name] = body.String()
		patch, plan := f.material()
		if count+5 == MaxHunks {
			accept(t, f)
		} else {
			reject(t, patch, f.sources, plan)
		}
	}
	for _, delta := range []int{0, 1} {
		f := example()
		// Keep 64 added lines fixed so adjusting the byte budget cannot change
		// the header width. Each body line remains within its independent cap.
		f.sources[name] = nil
		f.bodies[name] = "@@ -0,0 +1,64 @@\n" + strings.Repeat("+"+strings.Repeat("b", 4000)+"\n", 64)
		patch, _ := f.material()
		padding := MaxPatchBytes + delta - len(patch)
		// Spread padding over all lines to preserve the line cap.
		f.bodies[name] = "@@ -0,0 +1,64 @@\n"
		for i := 0; i < 64; i++ {
			n := 4000 + padding/64
			if i < padding%64 {
				n++
			}
			f.bodies[name] += "+" + strings.Repeat("b", n) + "\n"
		}
		var output []byte
		for _, line := range strings.Split(f.bodies[name], "\n")[1:65] {
			output = append(output, []byte(line[1:]+"\n")...)
		}
		f.want[name] = output
		patch, plan := f.material()
		if len(patch) != MaxPatchBytes+delta {
			t.Fatal("incorrect patch budget fixture")
		}
		if delta == 0 {
			accept(t, f)
		} else {
			reject(t, patch, f.sources, plan)
		}
	}
}

func TestAggregateLimits(t *testing.T) {
	for _, title := range []string{"exact source and output", "source overflow", "output overflow"} {
		t.Run(title, func(t *testing.T) {
			f := example()
			for i, name := range Targets() {
				if i < 4 {
					f.sources[name] = bytes.Repeat([]byte(strings.Repeat("x", 1023)+"\n"), 1024)
					f.want[name] = append([]byte("y"), f.sources[name][1:]...)
					f.bodies[name] = "@@ -1 +1 @@\n-" + strings.Repeat("x", 1023) + "\n+y" + strings.Repeat("x", 1022) + "\n"
				} else {
					f.sources[name], f.want[name], f.bodies[name] = nil, []byte("y\n"), "@@ -0,0 +1 @@\n+y\n"
				}
			}
			// Four bytes moved from the first source to the last two keep both
			// aggregate budgets exact; the hunks use absolute insertion anchors.
			name := Targets()[0]
			f.sources[name] = f.sources[name][:MaxFileBytes-4]
			f.sources[name] = append(f.sources[name][:len(f.sources[name])-1], '\n')
			f.want[name] = append([]byte("y"), f.sources[name][1:]...)
			if title != "output overflow" {
				for _, name := range Targets()[4:] {
					f.sources[name] = []byte("x\n")
					f.bodies[name] = "@@ -1 +1 @@\n-x\n+y\n"
				}
			}
			if title == "source overflow" {
				f.sources[Targets()[4]] = []byte("x\nx\n")
			}
			if title == "output overflow" {
				f.want[Targets()[4]] = []byte("y\ny\ny\n")
				f.bodies[Targets()[4]] = "@@ -0,0 +1,3 @@\n+y\n+y\n+y\n"
			}
			patch, plan := f.material()
			if title == "exact source and output" {
				accept(t, f)
			} else {
				reject(t, patch, f.sources, plan)
				_, err := Check(patch, f.sources, plan)
				if !strings.Contains(err.Error(), "byte cap exceeded") {
					t.Fatalf("fixture did not reach aggregate gate: %v", err)
				}
			}
		})
	}
}

func FuzzPatch(f *testing.F) {
	base := example()
	patch, _ := base.material()
	f.Add(patch, base.sources[Targets()[0]])
	f.Add([]byte("@@ -4294967296 +1 @@\n"), []byte("\x00\n"))
	f.Add([]byte("--- a/../../etc/master.passwd\n"), []byte{})
	f.Fuzz(func(t *testing.T, patch, source []byte) {
		if len(patch) > MaxPatchBytes+1 || len(source) > MaxFileBytes+1 {
			t.Skip()
		}
		f := example()
		f.sources[Targets()[0]] = bytes.Clone(source)
		_, plan := f.material()
		plan.PatchSHA256 = sha256.Sum256(patch)
		patchCopy, sourceCopy := bytes.Clone(patch), bytes.Clone(source)
		got, err := Check(patch, f.sources, plan)
		if err != nil && got != nil {
			t.Fatal("partial rejection")
		}
		if err == nil && !reflect.DeepEqual(got, f.want) {
			t.Fatal("unplanned candidate")
		}
		again, second := Check(patch, f.sources, plan)
		if fmt.Sprint(err) != fmt.Sprint(second) || !reflect.DeepEqual(got, again) {
			t.Fatal("nondeterministic result")
		}
		if !bytes.Equal(patch, patchCopy) || !bytes.Equal(f.sources[Targets()[0]], sourceCopy) {
			t.Fatal("mutated input")
		}
	})
}

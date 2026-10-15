// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func dependencyTestInputs() []bootstrapCompilerInput {
	var inputs []bootstrapCompilerInput
	for _, name := range []string{"supervisor.c", "fixture.c", "probe.c", "bootstrap.h", "/usr/include/stdint.h", "/usr/include/sys/types.h"} {
		inputs = append(inputs, bootstrapCompilerInput{Path: name, Bytes: 12, SHA256: sha256.Sum256([]byte("synthetic " + name))})
	}
	return inputs
}

func TestBootstrapDependenciesFixedRecipes(t *testing.T) {
	for _, s := range bootstrapStages() {
		r, ok := bootstrapRecipe(s)
		if ok != s.compile() {
			t.Fatal("unexpected compiler recipe", s)
		}
		if !ok {
			continue
		}
		want := []string{"/usr/bin/cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-MD", "-MF", r.dependencies, r.source, "-o", r.output}
		if !reflect.DeepEqual(r.argv(), want) {
			t.Fatal("fixed compiler flags changed", r.argv())
		}
		if s == bootstrapReplaySupervisor || s == bootstrapBuildProbe {
			job := 4
			if s == bootstrapBuildProbe {
				job = 12
			}
			v, _ := cOwnerVector(job)
			h, e := cOwnerVectorDigest(job)
			if e != nil || !reflect.DeepEqual(v, want) || h != bootstrapVectorIdentity(want) {
				t.Fatal("C caller and admission recipes disagree")
			}
		}
	}
	a, _ := bootstrapRecipe(bootstrapBuildSupervisor)
	b, _ := bootstrapRecipe(bootstrapReplaySupervisor)
	if a != b {
		t.Fatal("quarantine/replay recipe differs")
	}
}

func TestBootstrapDependenciesClosureIdentity(t *testing.T) {
	inputs := dependencyTestInputs()
	c, e := newBootstrapDependencyClosure(inputs)
	if e != nil {
		t.Fatal(e)
	}
	for i, j := 0, len(inputs)-1; i < j; i, j = i+1, j-1 {
		inputs[i], inputs[j] = inputs[j], inputs[i]
	}
	other, e := newBootstrapDependencyClosure(inputs)
	if e != nil || c.identity != other.identity {
		t.Fatal("input ordering changed closure identity")
	}
	inputs[0].SHA256[0] ^= 1
	changed, _ := newBootstrapDependencyClosure(inputs)
	if changed.identity == c.identity {
		t.Fatal("input digest not bound")
	}
	inputs[0].Bytes++
	changedAgain, _ := newBootstrapDependencyClosure(inputs)
	if changedAgain.identity == changed.identity {
		t.Fatal("input length not bound")
	}
	for _, name := range []string{"", "/", "../escape.h", "./bootstrap.h", "a/../b.h", "a//b.h", "/usr/include/../secret", "a\\b", "a b", "a\n", "a\x00b", "x:rule", "$(shell)", "-flags", "é.h", strings.Repeat("a", 1025)} {
		t.Run(fmt.Sprintf("invalid/%q", name), func(t *testing.T) {
			if _, e := newBootstrapDependencyClosure([]bootstrapCompilerInput{{Path: name, SHA256: sha256.Sum256([]byte("data"))}}); e == nil {
				t.Fatal("unsafe input name accepted")
			}
		})
	}
	for _, bad := range [][]bootstrapCompilerInput{nil, {{Path: "supervisor.c"}}, {inputs[0], inputs[0]}, make([]bootstrapCompilerInput, bootstrapDependencyFilesMax+1)} {
		if _, e := newBootstrapDependencyClosure(bad); e == nil {
			t.Fatal("missing/duplicate/oversized closure accepted")
		}
	}
	// Caller mutation cannot teach an already-created closure a new route.
	inputs[0].Path = "/unadmitted.h"
	if c.check([]byte("supervisor-replay: supervisor.c /unadmitted.h\n"), bootstrapBuildSupervisor) == nil {
		t.Fatal("mutable input slice extended closure")
	}
}

func TestBootstrapDependenciesRejectForeignAndMalformedOutput(t *testing.T) {
	c, e := newBootstrapDependencyClosure(dependencyTestInputs())
	if e != nil {
		t.Fatal(e)
	}
	valid := "supervisor-replay: supervisor.c bootstrap.h /usr/include/stdint.h\n"
	if e := c.check([]byte("supervisor-replay: bootstrap.h supervisor.c\n"), bootstrapBuildSupervisor); e != nil {
		t.Fatal("source after another admitted dependency rejected", e)
	}
	for _, text := range []string{valid, "supervisor-replay:\tsupervisor.c \\\n  bootstrap.h \\\n  /usr/include/stdint.h\n", "supervisor-replay: supervisor.c\n"} {
		if e := c.check([]byte(text), bootstrapBuildSupervisor); e != nil {
			t.Fatal("fixed compiler dependency rule rejected", e)
		}
	}
	cases := map[string]string{
		"empty": "", "unterminated": strings.TrimSuffix(valid, "\n"), "truncated": "supervisor-replay: supervisor.c \\\n",
		"foreign-target":   strings.Replace(valid, "supervisor-replay:", "probe:", 1),
		"multiple-targets": strings.Replace(valid, "supervisor-replay:", "supervisor-replay other:", 1),
		"foreign-source":   strings.Replace(valid, "supervisor.c", "fixture.c", 1),
		"missing-source":   "supervisor-replay:\n", "headers-only": "supervisor-replay: bootstrap.h\n",
		"missing-input":   strings.Replace(valid, "bootstrap.h", "/usr/include/not-admitted.h", 1),
		"duplicate-input": strings.Replace(valid, "bootstrap.h", "bootstrap.h bootstrap.h", 1),
		"relative-escape": strings.Replace(valid, "bootstrap.h", "../bootstrap.h", 1),
		"absolute-escape": strings.Replace(valid, "/usr/include/stdint.h", "/usr/include/../stdint.h", 1),
		"path-alias":      strings.Replace(valid, "/usr/include/stdint.h", "/usr//include/stdint.h", 1),
		"second-rule":     valid + "probe: probe.c\n", "phony-rule": valid + "bootstrap.h:\n", "blank-line": valid + "\n",
		"recipe": valid + "\t/bin/true\n", "inline-recipe": strings.TrimSuffix(valid, "\n") + "; /bin/true\n",
		"variable":   strings.Replace(valid, "bootstrap.h", "$(shell id)", 1),
		"assignment": "X := value\n" + valid, "comment": strings.TrimSuffix(valid, "\n") + " # ignored\n",
		"escaped-space": strings.Replace(valid, "bootstrap.h", "bootstrap\\ file.h", 1),
		"escaped-path":  strings.Replace(valid, "bootstrap.h", "boot\\\nstrap.h", 1),
		"crlf":          strings.ReplaceAll(valid, "\n", "\r\n"), "nul": strings.Replace(valid, "bootstrap.h", "boot\x00strap.h", 1),
		"oversized": strings.Repeat(" ", bootstrapDependencyMax) + valid,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if e := c.check([]byte(text), bootstrapBuildSupervisor); e == nil {
				t.Fatal("invalid compiler output accepted")
			}
		})
	}
	if c.check([]byte(valid), bootstrapAuthenticate) == nil || (bootstrapDependencyClosure{}).check([]byte(valid), bootstrapBuildSupervisor) == nil {
		t.Fatal("noncompile/missing closure accepted")
	}
}

func TestBootstrapAdmissionRequiresDependenciesBeforeArtifact(t *testing.T) {
	for _, stage := range bootstrapStages() {
		if !stage.compile() {
			continue
		}
		for _, mode := range []string{"missing", "foreign", "wrong-source", "oversized"} {
			t.Run(fmt.Sprintf("%d/%s", stage, mode), func(t *testing.T) {
				m := newAdmissionModel(t)
				m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
					if q.Stage == stage {
						switch mode {
						case "missing":
							r.Dependencies = nil
						case "foreign":
							r.Dependencies = bytes.Replace(r.Dependencies, []byte("\n"), []byte(" /unadmitted.h\n"), 1)
						case "wrong-source":
							r.Dependencies = []byte("other: fixture.c\n")
						case "oversized":
							r.Dependencies = make([]byte, bootstrapDependencyMax+100)
							r.Bytes = int64(len(r.Dependencies)) + 1024
						}
					}
					return nil
				}
				hold := m.ops.Hold
				m.ops.Hold = func(ctx context.Context, q bootstrapStageRequest) (*os.File, error) {
					if q.Stage == stage {
						t.Fatal("unvalidated dependencies reached artifact admission")
					}
					return hold(ctx, q)
				}
				r, e := m.run(context.Background())
				admissionStoppedAt(t, m, r, e, stage, true)
				if mode == "oversized" && (!r.Items[stage-1].Result.Truncated || len(r.Items[stage-1].Result.Dependencies) != bootstrapDependencyMax+1) {
					t.Fatal("failed dependency prefix/truncation not retained")
				}
			})
		}
	}
}

func TestBootstrapAdmissionDependencyBindingAndReplay(t *testing.T) {
	for _, mode := range []string{"missing-closure", "changed-length", "changed-hash", "missing-source", "wrong-vector", "replay-spacing", "unexpected-dependencies", "late-input"} {
		t.Run(mode, func(t *testing.T) {
			m := newAdmissionModel(t)
			switch mode {
			case "missing-closure":
				m.ops.CompilerInputs = nil
			case "changed-length":
				m.ops.CompilerInputs[0].Bytes++
			case "changed-hash":
				m.ops.CompilerInputs[0].SHA256[0] ^= 1
			case "missing-source":
				m.ops.CompilerInputs = m.ops.CompilerInputs[:2]
				c, _ := newBootstrapDependencyClosure(m.ops.CompilerInputs)
				m.b.CompilerInputs = c.identity
			case "wrong-vector":
				m.b.SupervisorVector[0] ^= 1
			}
			m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
				if q.Stage == bootstrapReplaySupervisor && mode == "replay-spacing" {
					r.Dependencies = bytes.Replace(r.Dependencies, []byte(": "), []byte(":  "), 1)
				}
				if q.Stage == bootstrapQualifyGo && mode == "unexpected-dependencies" {
					r.Dependencies = []byte("supervisor-replay: supervisor.c\n")
				}
				if q.Stage == bootstrapAuthenticate && mode == "late-input" {
					m.ops.CompilerInputs[0].Path = "/late.h"
				}
				if q.Stage == bootstrapBuildSupervisor && mode == "late-input" {
					r.Dependencies = []byte("supervisor-replay: supervisor.c /late.h\n")
				}
				return nil
			}
			r, e := m.run(context.Background())
			if mode == "replay-spacing" {
				admissionStoppedAt(t, m, r, e, bootstrapReplaySupervisor, true)
			} else if mode == "unexpected-dependencies" {
				admissionStoppedAt(t, m, r, e, bootstrapQualifyGo, true)
			} else if mode == "late-input" {
				admissionStoppedAt(t, m, r, e, bootstrapBuildSupervisor, true)
			} else if e == nil || r.PolicyAccepted || len(m.called) != 0 {
				t.Fatal("bad precompile closure/vector reached a stage")
			}
		})
	}
	m := newAdmissionModel(t)
	r, e := m.run(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range r.Items {
		if item.Stage.compile() && item.Dependencies != sha256.Sum256(item.Result.Dependencies) || !item.Stage.compile() && item.Dependencies != ([32]byte{}) {
			t.Fatal("dependency evidence digest mismatch")
		}
	}
}

func TestBootstrapAdmissionDependencyEvidenceIsolation(t *testing.T) {
	m := newAdmissionModel(t)
	var original []byte
	m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
		if q.Stage == bootstrapBuildSupervisor {
			original = r.Dependencies
		}
		return nil
	}
	validate := m.ops.Validate
	m.ops.Validate = func(ctx context.Context, q bootstrapStageRequest, r bootstrapStageResult) error {
		if q.Stage == bootstrapBuildSupervisor {
			// Neither the Run producer nor a later Validate callback owns the
			// coordinator's retained original or its separate working copy.
			clear(original)
			clear(r.Dependencies)
		}
		return validate(ctx, q, r)
	}
	r, e := m.run(context.Background())
	if e != nil || !r.PolicyAccepted || string(r.Items[2].Result.Dependencies) != "supervisor-replay: supervisor.c\n" {
		t.Fatal("callback mutation rewrote dependency evidence", e)
	}
}

func TestBootstrapAdmissionDependencyAccounting(t *testing.T) {
	t.Run("reserve-before-compiler", func(t *testing.T) {
		m := newAdmissionModel(t)
		m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
			if q.Stage == bootstrapQualifyGo {
				r.Bytes = (128 << 20) - 1024 - cOwnerHistoryMax - 4*(64<<10) - bootstrapDependencyMax + 1
			}
			return nil
		}
		r, e := m.run(context.Background())
		admissionStoppedAt(t, m, r, e, bootstrapBuildSupervisor, false)
		if r.Compiles != 0 || len(m.called) != 2 {
			t.Fatal("compiler started without complete dependency allowance")
		}
	})
	t.Run("underreported-original", func(t *testing.T) {
		m := newAdmissionModel(t)
		m.change = func(q bootstrapStageRequest, r *bootstrapStageResult) error {
			if q.Stage == bootstrapBuildSupervisor {
				r.Bytes = int64(len(r.Evidence)) // Omits dependency evidence.
			}
			return nil
		}
		r, e := m.run(context.Background())
		admissionStoppedAt(t, m, r, e, bootstrapBuildSupervisor, true)
		if r.InventoryComplete || len(r.Items[2].Result.Dependencies) == 0 {
			t.Fatal("underreported dependency bytes accepted or original discarded")
		}
	})
}

func TestBootstrapDependenciesBounds(t *testing.T) {
	inputs := []bootstrapCompilerInput{{Path: "supervisor.c", Bytes: 1, SHA256: sha256.Sum256([]byte("synthetic source"))}}
	var rule strings.Builder
	rule.WriteString("supervisor-replay: supervisor.c")
	for i := 1; i < bootstrapDependencyFilesMax; i++ {
		name := fmt.Sprintf("include/header-%d.h", i)
		inputs = append(inputs, bootstrapCompilerInput{Path: name, SHA256: sha256.Sum256([]byte(name))})
		rule.WriteString(" " + name)
	}
	rule.WriteByte('\n')
	c, e := newBootstrapDependencyClosure(inputs)
	if e != nil || c.check([]byte(rule.String()), bootstrapBuildSupervisor) != nil {
		t.Fatal("complete maximum-count closure rejected", e)
	}
	data := []byte("supervisor-replay: supervisor.c" + strings.Repeat(" ", bootstrapDependencyMax-len("supervisor-replay: supervisor.c")-1) + "\n")
	if e := c.check(data, bootstrapBuildSupervisor); e != nil {
		t.Fatal("exact byte bound rejected", e)
	}
	if c.check(append([]byte(" "), data...), bootstrapBuildSupervisor) == nil {
		t.Fatal("dependency byte cap exceeded")
	}
}

// Actual owned host compiler output over pre-enumerated private source/header
// inputs. This is parser/recipe compatibility evidence, never native admission.
func TestBootstrapDependenciesHostCompiler(t *testing.T) {
	cc, e := exec.LookPath("cc")
	if e != nil {
		t.Fatal("host C compiler required", e)
	}
	root := t.TempDir()
	files := map[string]string{
		"supervisor.c":   "#include \"bootstrap.h\"\nint main(void) { return VALUE; }\n",
		"bootstrap.h":    "#include \"nested/value.h\"\n",
		"nested/value.h": "#define VALUE 0\n",
	}
	var inputs []bootstrapCompilerInput
	for name, body := range files {
		p := filepath.Join(root, name)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		inputs = append(inputs, bootstrapCompilerInput{Path: name, Bytes: uint64(len(body)), SHA256: sha256.Sum256([]byte(body))})
	}
	if runtime.GOOS == "darwin" {
		// Apple's compiler also lists SDKSettings.json, even without system
		// includes. Identify and hash it BEFORE compilation, never from -MD output.
		xcrun, e := exec.LookPath("xcrun")
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(xcrun, "--show-sdk-path")
		cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
		h := runTraceHelper(cmd, filepath.Join(root, "sdk.log"), 10*time.Second)
		if h.Error != "" || h.Exit != 0 || !h.Reaped || !h.GroupAbsent || len(h.Stderr) != 0 || !metadataProducerAbsent(h.PID) {
			t.Fatalf("owned host SDK selection/cleanup: %+v", h)
		}
		sdk := strings.TrimSuffix(string(h.Stdout), "\n")
		if !strings.HasPrefix(sdk, "/") || !bootstrapDependencyPath(sdk) {
			t.Fatal("unexpected host SDK route")
		}
		name := sdk + "/SDKSettings.json"
		body, e := os.ReadFile(name)
		if e != nil || len(body) > 1<<20 {
			t.Fatal("host SDK metadata read/bound", e)
		}
		inputs = append(inputs, bootstrapCompilerInput{Path: name, Bytes: uint64(len(body)), SHA256: sha256.Sum256(body)})
	}
	c, e := newBootstrapDependencyClosure(inputs)
	if e != nil {
		t.Fatal(e)
	}
	recipe, _ := bootstrapRecipe(bootstrapBuildSupervisor)
	argv := recipe.argv()
	cmd := exec.Command(cc, argv[1:]...)
	cmd.Dir = root
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	h := runTraceHelper(cmd, filepath.Join(root, "compile.log"), 10*time.Second)
	if h.Error != "" || h.Exit != 0 || !h.Reaped || !h.GroupAbsent || len(h.Stdout) != 0 || len(h.Stderr) != 0 || !metadataProducerAbsent(h.PID) {
		t.Fatalf("owned host compiler/cleanup: %+v", h)
	}
	data, e := os.ReadFile(filepath.Join(root, recipe.dependencies))
	if e != nil {
		t.Fatal(e)
	}
	if e := c.check(data, bootstrapBuildSupervisor); e != nil {
		t.Fatalf("actual host dependency output %q: %v", data, e)
	}
	var reduced []bootstrapCompilerInput
	for _, input := range inputs {
		if input.Path != "nested/value.h" {
			reduced = append(reduced, input)
		}
	}
	missing, _ := newBootstrapDependencyClosure(reduced)
	if missing.check(data, bootstrapBuildSupervisor) == nil {
		t.Fatal("actual compiler dependency outside prior closure accepted")
	}
}

func FuzzBootstrapDependencies(f *testing.F) {
	c, e := newBootstrapDependencyClosure(dependencyTestInputs())
	if e != nil {
		f.Fatal(e)
	}
	for _, seed := range []string{"supervisor-replay: supervisor.c bootstrap.h\n", "supervisor-replay: supervisor.c \\\n /usr/include/stdint.h\n", "probe: probe.c\n", "supervisor-replay: supervisor.c $(shell id)\n", ""} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > bootstrapDependencyMax+1 {
			return
		}
		original := bytes.Clone(data)
		e := c.check(data, bootstrapBuildSupervisor)
		if !bytes.Equal(data, original) {
			t.Fatal("original dependency evidence mutated")
		}
		if len(data) > bootstrapDependencyMax && e == nil {
			t.Fatal("oversized dependency output accepted")
		}
	})
}

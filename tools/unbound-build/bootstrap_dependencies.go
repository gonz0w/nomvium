// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
)

const bootstrapDependencyMax = 4 << 20
const bootstrapDependencyFilesMax = 20000

// These are fixed research recipes, not caller-supplied compiler arguments.
// Quarantine and replay deliberately use identical source/dependency/output names.
type bootstrapCompilerRecipe struct {
	source, dependencies, output string
}

func bootstrapRecipe(stage bootstrapStage) (bootstrapCompilerRecipe, bool) {
	switch stage {
	case bootstrapBuildSupervisor, bootstrapReplaySupervisor:
		return bootstrapCompilerRecipe{"supervisor.c", "supervisor.d", "supervisor-replay"}, true
	case bootstrapBuildFixture:
		return bootstrapCompilerRecipe{"fixture.c", "fixture.d", "fixture"}, true
	case bootstrapBuildProbe:
		return bootstrapCompilerRecipe{"probe.c", "probe.d", "probe"}, true
	}
	return bootstrapCompilerRecipe{}, false
}

func (r bootstrapCompilerRecipe) argv() []string {
	return []string{"/usr/bin/cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-MD", "-MF", r.dependencies, r.source, "-o", r.output}
}

func bootstrapVectorIdentity(argv []string) [32]byte {
	return sha256.Sum256([]byte(strings.Join(append(append([]string(nil), argv...), "PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"), "\x00") + "\x00"))
}

// The trusted native producer must authenticate every input before ANY compiler
// starts and revalidate its held route/bytes throughout the run. Names and hashes
// from a dependency file cannot add authority to this closure. No CLI accepts it.
type bootstrapCompilerInput struct {
	Path   string
	Bytes  uint64
	SHA256 [32]byte
}

type bootstrapDependencyClosure struct {
	files    map[string]bootstrapCompilerInput
	identity [32]byte
	manifest []byte
}

// Only unescaped canonical paths are accepted in this fixed private namespace.
// Unsupported make quoting/variables/rules fail closed instead of being evaluated
// or normalized. Installed absolute paths and project-relative names stay distinct.
func bootstrapDependencyPath(name string) bool {
	if name == "" || len(name) > 1024 {
		return false
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/_-.+", rune(c))) {
			return false
		}
	}
	for _, part := range strings.Split(strings.TrimPrefix(name, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return name[0] != '-'
}

func newBootstrapDependencyClosure(inputs []bootstrapCompilerInput) (bootstrapDependencyClosure, error) {
	var empty bootstrapDependencyClosure
	if len(inputs) == 0 || len(inputs) > bootstrapDependencyFilesMax {
		return empty, errors.New("bootstrap compiler input count")
	}
	c := bootstrapDependencyClosure{files: make(map[string]bootstrapCompilerInput, len(inputs))}
	rows := make([]bootstrapManifestRow, 0, len(inputs))
	for _, input := range inputs {
		if !bootstrapDependencyPath(input.Path) || input.SHA256 == ([32]byte{}) {
			return empty, errors.New("bootstrap compiler input identity/path")
		}
		if _, duplicate := c.files[input.Path]; duplicate {
			return empty, errors.New("duplicate bootstrap compiler input")
		}
		c.files[input.Path] = input
		name := "project/" + input.Path
		if strings.HasPrefix(input.Path, "/") {
			name = "installed" + input.Path
		}
		rows = append(rows, bootstrapManifestRow{Name: name, Bytes: input.Bytes, SHA256: input.SHA256})
	}
	var err error
	c.manifest, err = bootstrapManifestData(rows)
	if err != nil {
		return empty, err
	}
	c.identity = sha256.Sum256(c.manifest)
	return c, nil
}

// Parse exactly the one rule emitted by a fixed -MD/-MF invocation. This function
// opens no paths and executes no make syntax. The original bytes remain evidence;
// only token-separating backslash-LF continuations are recognized.
func (c bootstrapDependencyClosure) check(data []byte, stage bootstrapStage) error {
	r, ok := bootstrapRecipe(stage)
	if !ok || c.identity == ([32]byte{}) || len(data) == 0 || len(data) > bootstrapDependencyMax || data[len(data)-1] != '\n' {
		return errors.New("bootstrap dependency size/recipe/closure")
	}
	flat := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		b := data[i]
		if b == '\\' {
			if i == 0 || i+2 >= len(data) || data[i+1] != '\n' || (data[i-1] != ' ' && data[i-1] != '\t') || (data[i+2] != ' ' && data[i+2] != '\t') {
				return errors.New("unsupported bootstrap dependency escape")
			}
			flat = append(flat, ' ')
			i++
			continue
		}
		if b == '\n' && i != len(data)-1 || b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return errors.New("bootstrap dependency framing")
		}
		flat = append(flat, b)
	}
	seen := make(map[string]struct{})
	count := 0
	for field := range bytes.FieldsSeq(flat) {
		name := string(field)
		count++
		if count == 1 {
			if name != r.output+":" {
				return errors.New("bootstrap dependency target")
			}
			continue
		}
		if count > bootstrapDependencyFilesMax+1 {
			return errors.New("bootstrap dependency count")
		}
		if !bootstrapDependencyPath(name) {
			return errors.New("bootstrap dependency path")
		}
		if _, admitted := c.files[name]; !admitted {
			return errors.New("bootstrap dependency outside authenticated input closure")
		}
		if _, duplicate := seen[name]; duplicate {
			return errors.New("duplicate bootstrap dependency")
		}
		seen[name] = struct{}{}
	}
	if _, present := seen[r.source]; !present {
		return errors.New("missing bootstrap dependency source")
	}
	return nil
}

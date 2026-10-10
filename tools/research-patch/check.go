// SPDX-License-Identifier: BSD-3-Clause
// Package researchpatch provides exact in-memory Unbound diagnostic patch checks
// and owned research source copying. It authenticates no signatures and executes
// no commands; native provenance and qualification remain independent gates.
package researchpatch

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxPatchBytes = 256 * 1024
	MaxFileBytes  = 1024 * 1024
	MaxTotalBytes = 4 * 1024 * 1024
	MaxLines      = 32768
	MaxLineBytes  = 4096
	MaxHunks      = 1024
)

var targets = [...]string{
	"services/outside_network.c", "services/outside_network.h",
	"util/netevent.c", "util/netevent.h", "daemon/worker.c", "daemon/unbound.c",
}

// Targets returns a copy; callers cannot modify the allowed research boundary.
func Targets() []string { return append([]string(nil), targets[:]...) }

type Identity struct {
	Before, After [sha256.Size]byte
}

// Plan must come from the reviewed signed repository, independently of supplied
// patch/source bytes. Matching hashes do not authenticate a self-supplied plan,
// official OpenBSD signatures, source-tree ancestry, compiler inputs or a guest.
// This is a typed private research value, not an on-disk or product wire format.
type Plan struct {
	PatchSHA256 [sha256.Size]byte
	Files       map[string]Identity
}

var hunkHeader = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@$`)

func known(name string) bool {
	for _, target := range targets {
		if name == target {
			return true
		}
	}
	return false
}

func lines(data []byte, limit int) ([][]byte, error) {
	if len(data) > limit || !utf8.Valid(data) || bytes.ContainsAny(data, "\x00\r") || (len(data) > 0 && data[len(data)-1] != '\n') {
		return nil, fmt.Errorf("oversized, binary or unterminated text")
	}
	n := bytes.Count(data, []byte{'\n'})
	if n > MaxLines {
		return nil, fmt.Errorf("line cap exceeded")
	}
	if n == 0 {
		return nil, nil
	}
	result := bytes.Split(data[:len(data)-1], []byte{'\n'})
	for _, line := range result {
		if len(line) > MaxLineBytes {
			return nil, fmt.Errorf("line byte cap exceeded")
		}
	}
	return result, nil
}

// Check produces independent complete candidate bytes only after every exact
// target, hunk coordinate/context and expected pre/post/patch hash agrees. Any
// error returns nil, including rejection after five fully checked files. It
// never edits input maps/slices, invokes patch or writes a partially applied tree.
func Check(patch []byte, sources map[string][]byte, plan Plan) (map[string][]byte, error) {
	if len(patch) == 0 || len(patch) > MaxPatchBytes || plan.PatchSHA256 == ([sha256.Size]byte{}) {
		return nil, fmt.Errorf("empty, oversized or unpinned patch")
	}
	if len(sources) != len(targets) || len(plan.Files) != len(targets) {
		return nil, fmt.Errorf("incomplete or extra target set")
	}
	for name := range sources {
		if !known(name) {
			return nil, fmt.Errorf("unexpected source target")
		}
	}
	for name := range plan.Files {
		if !known(name) {
			return nil, fmt.Errorf("unexpected manifest target")
		}
	}
	// Check all preimages before parsing or constructing any output.
	total := 0
	inputs := make(map[string][][]byte, len(targets))
	for _, name := range targets {
		data, id := sources[name], plan.Files[name]
		if id.Before == ([sha256.Size]byte{}) || id.After == ([sha256.Size]byte{}) || id.Before == id.After {
			return nil, fmt.Errorf("%s: missing or unchanged identity", name)
		}
		if len(data) > MaxFileBytes || len(data) > MaxTotalBytes-total {
			return nil, fmt.Errorf("source byte cap exceeded")
		}
		total += len(data)
		if sha256.Sum256(data) != id.Before {
			return nil, fmt.Errorf("%s: preimage disagreement", name)
		}
		parts, err := lines(data, MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		inputs[name] = parts
	}
	if sha256.Sum256(patch) != plan.PatchSHA256 {
		return nil, fmt.Errorf("patch digest disagreement")
	}
	parts, err := lines(patch, MaxPatchBytes)
	if err != nil {
		return nil, err
	}
	result := make(map[string][]byte, len(targets))
	index, hunks, outputBytes := 0, 0, 0
	for index < len(parts) {
		name := strings.TrimPrefix(string(parts[index]), "--- a/")
		if !bytes.HasPrefix(parts[index], []byte("--- a/")) || !known(name) || index+1 >= len(parts) || string(parts[index+1]) != "+++ b/"+name {
			return nil, fmt.Errorf("invalid or outside-boundary file header")
		}
		if _, exists := result[name]; exists {
			return nil, fmt.Errorf("duplicate file target")
		}
		index += 2
		input := inputs[name]
		out := candidate{data: make([]byte, 0, len(sources[name]))}
		cursor, fileHunks := 0, 0
		for index < len(parts) && bytes.HasPrefix(parts[index], []byte("@@")) {
			hunks++
			fileHunks++
			if hunks > MaxHunks {
				return nil, fmt.Errorf("hunk cap exceeded")
			}
			oldIndex, oldCount, newIndex, newCount, err := coordinates(string(parts[index]))
			if err != nil {
				return nil, err
			}
			if oldIndex < cursor || oldIndex > len(input) || oldCount > len(input)-oldIndex {
				return nil, fmt.Errorf("overlapping or outside-source hunk")
			}
			for _, line := range input[cursor:oldIndex] {
				if err := out.add(line); err != nil {
					return nil, err
				}
			}
			cursor = oldIndex
			if newIndex != out.lines {
				return nil, fmt.Errorf("output hunk coordinate disagreement")
			}
			index++
			oldUsed, newUsed := 0, 0
			for oldUsed < oldCount || newUsed < newCount {
				if index == len(parts) || len(parts[index]) == 0 {
					return nil, fmt.Errorf("truncated hunk")
				}
				line := parts[index]
				index++
				switch line[0] {
				case ' ', '-':
					if oldUsed == oldCount || cursor == len(input) || !bytes.Equal(input[cursor], line[1:]) {
						return nil, fmt.Errorf("hunk context/deletion disagreement")
					}
					oldUsed++
					cursor++
					if line[0] == '-' {
						continue
					}
				case '+':
				default:
					return nil, fmt.Errorf("unsupported hunk line")
				}
				if newUsed == newCount {
					return nil, fmt.Errorf("hunk output count disagreement")
				}
				newUsed++
				if err := out.add(line[1:]); err != nil {
					return nil, err
				}
			}
		}
		if fileHunks == 0 {
			return nil, fmt.Errorf("file has no hunks")
		}
		for _, line := range input[cursor:] {
			if err := out.add(line); err != nil {
				return nil, err
			}
		}
		if sha256.Sum256(out.data) != plan.Files[name].After {
			return nil, fmt.Errorf("%s: postimage disagreement", name)
		}
		if len(out.data) > MaxTotalBytes-outputBytes {
			return nil, fmt.Errorf("candidate byte cap exceeded")
		}
		outputBytes += len(out.data)
		result[name] = out.data
	}
	if len(result) != len(targets) {
		return nil, fmt.Errorf("patch omitted a target")
	}
	return result, nil
}

type candidate struct {
	data  []byte
	lines int
}

func (out *candidate) add(line []byte) error {
	if out.lines == MaxLines || len(line) > MaxLineBytes || len(line)+1 > MaxFileBytes-len(out.data) {
		return fmt.Errorf("candidate line/byte cap exceeded")
	}
	out.data = append(out.data, line...)
	out.data = append(out.data, '\n')
	out.lines++
	return nil
}

func coordinates(header string) (oldIndex, oldCount, newIndex, newCount int, err error) {
	m := hunkHeader.FindStringSubmatch(header)
	if m == nil {
		err = fmt.Errorf("unsupported hunk header")
		return
	}
	values := [4]int{}
	for i, raw := range m[1:] {
		if raw == "" { // The standard omitted count means one line.
			raw = "1"
		}
		n, e := strconv.ParseUint(raw, 10, 32)
		if e != nil || n > MaxLines || strconv.FormatUint(n, 10) != raw {
			err = fmt.Errorf("overflowed or noncanonical hunk coordinate")
			return
		}
		values[i] = int(n)
	}
	oldIndex, oldCount, newIndex, newCount = values[0], values[1], values[2], values[3]
	if oldCount > 0 {
		oldIndex--
	}
	if newCount > 0 {
		newIndex--
	}
	if oldIndex < 0 || newIndex < 0 || oldCount+newCount == 0 {
		err = fmt.Errorf("empty or invalid hunk range")
	}
	return
}

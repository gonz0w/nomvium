// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// This is an inert interpreter for the frozen signed errata, never a patch(1)
// wrapper. It writes no files and accepts no command, strip level or target root.
const sourceFileMax = 4 << 20
const sourceTotalMax = 128 << 20
const sourceHunkMax = 10000

type sourceHunk struct {
	oldStart, newStart int
	old, replacement   []byte
}
type sourceDelta struct {
	name  string
	hunks []sourceHunk
}
type sourcePatch struct {
	asset  string
	deltas []sourceDelta
}

var sourceHunkHeader = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: .*)?\n$`)

func sourceName(name string) bool {
	n, e := archiveName(name)
	return e == nil && n == name && n != "" && len(n) <= 512 && strings.Contains(n, "/")
}

func parseSourcePatch(body []byte, check func() error) ([]sourceDelta, error) {
	if check == nil || len(body) == 0 || len(body) > bootstrapSignedMax || body[len(body)-1] != '\n' || bytes.ContainsRune(body, 0) || bytes.Count(body, []byte{'\n'}) > 200000 {
		return nil, errors.New("source patch framing/bound")
	}
	lines := bytes.SplitAfter(body, []byte{'\n'})
	lines = lines[:len(lines)-1]
	var deltas []sourceDelta
	seen := map[string]bool{}
	i, total := 0, 0
	for i < len(lines) && !bytes.HasPrefix(lines[i], []byte("Index: ")) {
		if bytes.HasPrefix(lines[i], []byte("--- ")) || bytes.HasPrefix(lines[i], []byte("@@ ")) {
			return nil, errors.New("source patch orphan payload")
		}
		i++ // Authenticated human instructions are data, never executed.
	}
	for i < len(lines) {
		if e := check(); e != nil {
			return nil, e
		}
		if !bytes.HasPrefix(lines[i], []byte("Index: ")) || len(deltas) >= 1024 {
			return nil, errors.New("source patch index/bound")
		}
		name := strings.TrimSuffix(string(lines[i][7:]), "\n")
		if !sourceName(name) || seen[name] {
			return nil, errors.New("source patch route/duplicate")
		}
		seen[name] = true
		d := sourceDelta{name: name}
		i++
		metadata := 0
		for i < len(lines) && !bytes.HasPrefix(lines[i], []byte("--- ")) {
			metadata++
			if metadata > 8 || bytes.HasPrefix(lines[i], []byte("Index: ")) || bytes.HasPrefix(lines[i], []byte("@@ ")) || bytes.HasPrefix(lines[i], []byte("+++ ")) {
				return nil, errors.New("source patch header framing")
			}
			i++
		}
		for _, prefix := range []string{"--- ", "+++ "} {
			if i >= len(lines) || !bytes.HasPrefix(lines[i], []byte(prefix+name+"\t")) {
				return nil, errors.New("source patch header route disagreement")
			}
			i++
		}
		oldEnd, newEnd := 0, 0
		for i < len(lines) && bytes.HasPrefix(lines[i], []byte("@@ ")) {
			if e := check(); e != nil {
				return nil, e
			}
			total++
			m := sourceHunkHeader.FindSubmatch(lines[i])
			if m == nil || total > sourceHunkMax {
				return nil, errors.New("source patch hunk header/bound")
			}
			numbers := [4]int{}
			for j := range numbers {
				value := string(m[j+1])
				if value == "" {
					value = "1"
				}
				n, e := strconv.Atoi(value)
				if e != nil || n > sourceFileMax || (len(value) > 1 && value[0] == '0') {
					return nil, errors.New("source patch range bound")
				}
				numbers[j] = n
			}
			// The fixed errata change existing newline-terminated files. Empty
			// anchors, creation/deletion and no-newline extensions fail closed.
			os, oc, ns, nc := numbers[0], numbers[1], numbers[2], numbers[3]
			if os < 1 || ns < 1 || oc < 1 || nc < 1 || os <= oldEnd || ns <= newEnd {
				return nil, errors.New("source patch empty/overlapping ranges")
			}
			h := sourceHunk{oldStart: os, newStart: ns}
			i++
			a, b := 0, 0
			for a < oc || b < nc {
				if (a+b)%128 == 0 {
					if e := check(); e != nil {
						return nil, e
					}
				}
				if i >= len(lines) || len(lines[i]) < 2 {
					return nil, errors.New("source patch truncated hunk")
				}
				line := lines[i]
				switch line[0] {
				case ' ':
					h.old = append(h.old, line[1:]...)
					h.replacement = append(h.replacement, line[1:]...)
					a++
					b++
				case '-':
					h.old = append(h.old, line[1:]...)
					a++
				case '+':
					h.replacement = append(h.replacement, line[1:]...)
					b++
				default:
					return nil, errors.New("source patch unsupported hunk row")
				}
				if a > oc || b > nc || len(h.old) > sourceFileMax || len(h.replacement) > sourceFileMax {
					return nil, errors.New("source patch hunk count/size")
				}
				i++
			}
			oldEnd, newEnd = os+oc-1, ns+nc-1
			d.hunks = append(d.hunks, h)
		}
		if len(d.hunks) == 0 {
			return nil, errors.New("source patch missing hunks")
		}
		deltas = append(deltas, d)
	}
	if len(deltas) == 0 {
		return nil, errors.New("source patch missing index")
	}
	return deltas, check()
}

func applySourceDelta(original []byte, delta sourceDelta, check func() error) ([]byte, error) {
	if check == nil || len(original) == 0 || len(original) > sourceFileMax || original[len(original)-1] != '\n' || bytes.ContainsRune(original, 0) {
		return nil, errors.New("source original framing/bound")
	}
	size := int64(len(original))
	for _, h := range delta.hunks {
		if e := check(); e != nil {
			return nil, e
		}
		size += int64(len(h.replacement)) - int64(len(h.old))
	}
	if size < 0 || size > sourceFileMax {
		return nil, errors.New("patched source size bound")
	}
	output := make([]byte, 0, int(size))
	end := 0
	oldLine, newLine := 1, 1
	for _, h := range delta.hunks {
		if e := check(); e != nil {
			return nil, e
		}
		// Require the exact signed line coordinates and every context/removal
		// byte. No searching, offset, fuzz, reverse or already-applied fallback.
		start := end
		for oldLine < h.oldStart && start < len(original) {
			if oldLine%128 == 0 {
				if e := check(); e != nil {
					return nil, e
				}
			}
			n := bytes.IndexByte(original[start:], '\n')
			if n < 0 {
				return nil, errors.New("source line framing")
			}
			start += n + 1
			oldLine++
			newLine++
		}
		if oldLine != h.oldStart || newLine != h.newStart || !bytes.HasPrefix(original[start:], h.old) {
			return nil, fmt.Errorf("%s: source hunk context/coordinate mismatch at %d", delta.name, h.oldStart)
		}
		output = append(output, original[end:start]...)
		output = append(output, h.replacement...)
		end = start + len(h.old)
		oldLine += bytes.Count(h.old, []byte{'\n'})
		newLine += bytes.Count(h.replacement, []byte{'\n'})
		if len(output) > sourceFileMax {
			return nil, errors.New("patched source size bound")
		}
	}
	output = append(output, original[end:]...)
	if len(output) > sourceFileMax {
		return nil, errors.New("patched source size bound")
	}
	return output, check()
}

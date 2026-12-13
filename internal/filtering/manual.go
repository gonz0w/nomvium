// SPDX-License-Identifier: BSD-3-Clause
package filtering

import "io"

// ManualEdit is one exact-name operation. Authorization and current-generation
// comparison belong to the serialized owner, not these request data.
type ManualEdit struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// EditManual streams an edit against the actual current manual bytes. Output is
// unpublished staging until the entire input hash/grammar has been checked.
// No whole-list map, alias-chain exception or caller-selected file is involved.
func EditManual(current io.Reader, expectedSHA256 string, edit ManualEdit, output io.Writer) (Artifact, error) {
	name, e := Name(edit.Name)
	if e != nil || name != edit.Name || current == nil || output == nil || !canonicalDigest(expectedSHA256) || edit.Action != "block" && edit.Action != "except" && edit.Action != "remove" {
		return Artifact{}, ErrInput
	}
	r := &manualReader{lines: newLines(current, MaxArtifactBytes, fileBlockBytes)}
	w := newArtifact(output)
	inserted, rows := false, uint64(0)
	put := func(n, action string) error {
		rows++
		if rows > MaxRecords {
			return ErrLimit
		}
		return w.put(n + "\t" + action + "\n")
	}
	for {
		ok, err := r.next()
		if err != nil {
			return Artifact{}, err
		}
		if !ok {
			break
		}
		if !inserted && name <= r.name {
			if edit.Action != "remove" {
				if err := put(name, edit.Action); err != nil {
					return Artifact{}, err
				}
			}
			inserted = true
		}
		if r.name != name {
			if err := put(r.name, r.action); err != nil {
				return Artifact{}, err
			}
		}
	}
	if r.lines.digest() != expectedSHA256 {
		return Artifact{}, ErrInput
	}
	if !inserted && edit.Action != "remove" {
		if err := put(name, edit.Action); err != nil {
			return Artifact{}, err
		}
	}
	return w.finish()
}

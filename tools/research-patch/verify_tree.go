// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	"errors"
	"os"
)

// VerifyTree observes an exclusively owned admitted source/candidate without
// creating output. It repeats bounded descriptor/namespace reads and rejects
// observed metadata drift even when bytes agree. The caller retains exclusive
// ownership afterward; success neither authenticates signatures nor locks files.
func VerifyTree(root *os.Root, source string, expected TreeIdentity) error {
	if root == nil || !safeRelative(source) || expected.Files < len(targets) || expected.Files > MaxTreeEntries || expected.Bytes < 0 || expected.Bytes > MaxTreeBytes || expected.SHA256 == ([32]byte{}) || expected.ModeSHA256 == ([32]byte{}) {
		return errors.New("invalid tree verification boundary/receipt")
	}
	boundary, err := root.Stat(".")
	if err != nil {
		return err
	}
	if err = owned(boundary, true, 0700); err != nil {
		return err
	}
	namespace, err := sourcePath(root, source)
	if err != nil {
		return err
	}
	src, err := root.OpenRoot(source)
	if err != nil {
		return err
	}
	defer src.Close()
	opened, err := src.Stat(".")
	if err != nil || !os.SameFile(namespace, opened) {
		return errors.New("tree root identity disagreement")
	}
	before, err := readTree(src)
	if err != nil {
		return err
	}
	if identity(before) != expected {
		return errors.New("tree receipt disagreement")
	}
	after, readErr := readTree(src)
	now, namespaceErr := sourcePath(root, source)
	last, boundaryErr := root.Stat(".")
	if boundaryErr == nil {
		boundaryErr = owned(last, true, 0700)
	}
	if err = errors.Join(readErr, namespaceErr, boundaryErr); err != nil {
		return err
	}
	if !os.SameFile(boundary, last) || !os.SameFile(namespace, now) || !sameObjects(before, after) || identity(after) != expected {
		return errors.New("tree verification postcondition unproven")
	}
	return nil
}

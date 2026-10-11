// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	researchpatch "github.com/gonz0w/nomvium/tools/research-patch"
)

func pinnedDigest(value string) [32]byte {
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != 32 {
		panic("invalid compiled diagnostic digest")
	}
	return [32]byte(b)
}

var diagnosticOriginal = researchpatch.TreeIdentity{Files: 413, Bytes: 9589459,
	SHA256:     pinnedDigest("5c578ca91b18994d2793b2acb5c310d01ff28cdd5b3a7b36c0b0500d7f7b0d47"),
	ModeSHA256: pinnedDigest("86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7")}
var diagnosticCandidate = researchpatch.TreeIdentity{Files: 413, Bytes: 9624821,
	SHA256:     pinnedDigest("21b9da8163bfb88e9c45d553727b9863b83adea05bf24f8e5276073cc51041b2"),
	ModeSHA256: diagnosticOriginal.ModeSHA256}

// Caller authenticates source and compiles the unchanged control first. This
// admission independently pins the whole cumulative candidate, not only targets.
func prepareDiagnostic(lab string) (func() error, error) {
	r, err := os.OpenRoot(lab)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	patch, plan := researchpatch.ServiceCallbackFoundation()
	result, copyErr := researchpatch.Prepare(r, "patched/usr.sbin/unbound", "diagnostic", patch, plan, diagnosticOriginal)
	receipt, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	fmt.Printf("DIAGNOSTICCOPY\t%s\n", receipt)
	if copyErr != nil {
		return nil, copyErr
	}
	if !result.Complete || !result.OriginalUnchanged || result.Tree != diagnosticCandidate {
		return nil, errors.New("diagnostic candidate receipt disagreement")
	}
	boundary, err := os.Lstat(lab)
	if err != nil {
		return nil, err
	}
	check := func() error {
		now, err := os.Lstat(lab)
		if err != nil || !os.SameFile(boundary, now) || !now.IsDir() || now.Mode().Perm() != 0700 {
			return errors.New("diagnostic capability namespace changed")
		}
		r, err := os.OpenRoot(lab)
		if err != nil {
			return err
		}
		defer r.Close()
		if err := researchpatch.VerifyTree(r, "patched/usr.sbin/unbound", diagnosticOriginal); err != nil {
			return err
		}
		return researchpatch.VerifyTree(r, "diagnostic", diagnosticCandidate)
	}
	return check, check()
}

type buildLayout struct{ source, objects, temp, prefix string }

func layout(lab string, diagnostic bool) buildLayout {
	if diagnostic {
		return buildLayout{filepath.Join(lab, "diagnostic"), filepath.Join(lab, "diagnostic-objects"), filepath.Join(lab, "diagnostic-tmp"), "diagnostic-"}
	}
	return buildLayout{filepath.Join(lab, "patched/usr.sbin/unbound"), filepath.Join(lab, "objects"), filepath.Join(lab, "tmp"), ""}
}

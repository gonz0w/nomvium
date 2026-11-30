// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

type captureManifest struct {
	digest string
	byRole map[string]string
}

// Role labels are compared as data. They are never opened as paths.
func loadCaptureManifest(path, digest string, specs []intervalSpec) (*captureManifest, error) {
	body, err := readPinnedFile(path, digest, 1024)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) != len(specs) {
		return nil, errors.New("expected one capture digest per interval")
	}
	byRole := make(map[string]string, len(specs))
	for _, line := range lines {
		hash, role, ok := strings.Cut(line, "  ")
		if !ok || len(hash) != 2*sha256.Size || strings.ToLower(hash) != hash {
			return nil, errors.New("expected lowercase SHA-256, two spaces and interval role")
		}
		if _, err := hex.DecodeString(hash); err != nil {
			return nil, errors.New("invalid capture SHA-256")
		}
		if _, found := byRole[role]; found {
			return nil, fmt.Errorf("duplicate capture role %q", role)
		}
		byRole[role] = hash
	}
	for _, s := range specs {
		if _, ok := byRole[s.name]; !ok {
			return nil, fmt.Errorf("missing capture role %q", s.name)
		}
	}
	return &captureManifest{digest, byRole}, nil
}

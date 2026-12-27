// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

// offlineSeedPlan is untrusted local installer DATA. Policy names intended root
// policy bytes; neither the digest nor Compiler supplies an enrolled authority.
// A future root seed placer must independently check its actual protected policy and
// recompile all retained data. There is no current-state or generation input.
type offlineSeedPlan struct {
	Version  uint8  `json:"v"`
	Policy   string `json:"policy"`
	Compiler struct {
		Policy
		RPZSlot string
	} `json:"compiler"`
}

type offlineSeedDeclaration struct {
	Version uint8     `json:"v"`
	Policy  string    `json:"policy"`
	Catalog Artifact  `json:"catalog"`
	Manual  string    `json:"manual_sha256"`
	Sources []Receipt `json:"sources"`
}

func parseOfflineSeedPlan(raw []byte) (offlineSeedPlan, error) {
	var p offlineSeedPlan
	if len(raw) < 1 || len(raw) > workerFrameLimit {
		return p, ErrInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return offlineSeedPlan{}, ErrInput
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canonical) || p.Version != 1 ||
		!receiptDigest(p.Policy) || p.Compiler.RPZSlot != "a" || !p.Compiler.valid() {
		return offlineSeedPlan{}, ErrInput
	}
	return p, nil
}

func offlineDeclaration(p offlineSeedPlan, m Manifest, c Candidate, manual Artifact) ([]byte, error) {
	if p.Version != 1 || !receiptDigest(p.Policy) || c.Generation != 1 || p.Compiler.RPZSlot != "a" ||
		p.Compiler.ValidateManifest(m) != nil || !receiptDigest(c.Catalog.SHA256) || !receiptDigest(manual.SHA256) ||
		c.Catalog.Bytes < int64(len(CatalogHeader)) || c.Catalog.Bytes > MaxArtifactBytes ||
		manual.Bytes < 0 || manual.Bytes > MaxArtifactBytes {
		return nil, ErrInput
	}

	raw, err := json.Marshal(offlineSeedDeclaration{1, p.Policy, c.Catalog, manual.SHA256, m.Sources})
	if err != nil || len(raw) > workerFrameLimit {
		return nil, ErrLimit
	}
	return raw, nil
}

func offlineDigest(r io.Reader) (Artifact, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	return Artifact{n, hex.EncodeToString(h.Sum(nil))}, err
}

// The installer cannot choose a generation or an arbitrary RPZ origin.
// Keep the installed compiler's Policy and Candidate encodings unchanged.
func compileSeed(p offlineSeedPlan, m Manifest, runs []io.Reader, manual io.Reader, catalog, rpz io.Writer) (Candidate, error) {
	if p.Compiler.RPZSlot != "a" {
		return Candidate{}, ErrInput
	}
	return compileRuns(p.Compiler.Policy, m, runs, manual, catalog, rpz, 1, "nomvium-rpz-a.")
}

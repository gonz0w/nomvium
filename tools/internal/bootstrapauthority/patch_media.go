// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

//go:embed image-stage.sh
var imageStage []byte

//go:embed patch-applicability.json
var patchApplicability []byte

type patchScope struct {
	Patch      string   `json:"patch"`
	Applicable bool     `json:"applicable"`
	Existing   []string `json:"existing_examples"`
	Files      int      `json:"files"`
	SHA256     string   `json:"sha256"`
}

func patchMediaNames() []string {
	pins, e := PinnedInputs()
	if e != nil {
		return nil
	}
	names := []string{"SHA256.sig", "expected.lst", "image-stage.sh"}
	for name := range pins.Assets {
		if strings.HasPrefix(name, "syspatch79-") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
func expectedPatchList(pins Pins) ([]byte, error) {
	var scope struct {
		Profile string            `json:"profile"`
		Inputs  map[string]string `json:"inputs"`
		Patches []patchScope      `json:"patches"`
	}
	d := json.NewDecoder(bytes.NewReader(patchApplicability))
	d.DisallowUnknownFields()
	if e := d.Decode(&scope); e != nil {
		return nil, e
	}
	if scope.Profile != "base79 comp79 GENERIC.MP" || len(scope.Inputs) != 3 {
		return nil, errors.New("patch scope profile")
	}
	for _, name := range []string{"base79.tgz", "comp79.tgz", "bsd.mp"} {
		if scope.Inputs[name] != pins.Assets[name].SHA256 {
			return nil, errors.New("patch applicability installed-set drift")
		}
	}
	rows := scope.Patches
	if len(rows) != 34 {
		return nil, errors.New("patch applicability inventory")
	}
	seen := map[string]bool{}
	var names []string
	for _, row := range rows {
		if _, ok := pins.Assets[row.Patch]; !ok || !strings.HasPrefix(row.Patch, "syspatch79-") || seen[row.Patch] || row.SHA256 != pins.Assets[row.Patch].SHA256 || row.Files < 1 || row.Applicable != (len(row.Existing) > 0) {
			return nil, errors.New("patch applicability/source mismatch")
		}
		seen[row.Patch] = true
		if row.Applicable {
			names = append(names, strings.TrimSuffix(strings.TrimPrefix(row.Patch, "syspatch79-"), ".tgz"))
		}
	}
	if len(names) != 31 {
		return nil, errors.New("base/comp patch applicability count")
	}
	slices.Sort(names)
	return []byte(strings.Join(names, "\n") + "\n"), nil
}

// WritePatchMedia serves all 34 authenticated patch payloads, their signed
// manifest, a fixed reviewed research script and the independent applicability
// expectation. It supplies no native profile/entry or compiler authority.
func (b *Bundle) WritePatchMedia(output string, check func() error) (string, error) {
	if e := b.CheckRoutes(check); e != nil {
		return "", e
	}
	files, e := b.patchMediaFiles()
	if e != nil {
		return "", e
	}
	return b.writeMedia(output, files, true, check)
}
func (b *Bundle) patchMediaFiles() ([]mediaFile, error) {
	pins, e := PinnedInputs()
	if e != nil {
		return nil, e
	}
	expected, e := expectedPatchList(pins)
	if e != nil {
		return nil, e
	}
	var files []mediaFile
	for _, name := range patchMediaNames() {
		var data []byte
		switch name {
		case "image-stage.sh":
			data = imageStage
		case "expected.lst":
			data = expected
		}
		if data != nil {
			files = append(files, mediaFile{name, bytes.NewReader(data), int64(len(data)), sha256.Sum256(data)})
			continue
		}
		source := name
		if name == "SHA256.sig" {
			source = "syspatch-manifest.sig"
		}
		a, ok := b.assets[source]
		if !ok {
			return nil, errors.New("missing patch media asset")
		}
		files = append(files, mediaFile{name, a.file, a.pin.Bytes, a.digest})
	}
	return files, nil
}

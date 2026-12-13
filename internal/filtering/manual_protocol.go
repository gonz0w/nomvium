// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"encoding/hex"
	"io"
)

const manualMagic = "NVMANU1\n"

// ManualBinding is data carried only on the original admitted M channel.
// It cannot authenticate M, establish parent lineage or authorize publication.
type ManualBinding struct {
	Binding Binding  `json:"binding"`
	Base    uint32   `json:"base"`
	Manual  string   `json:"manual_sha256"`
	Catalog Artifact `json:"catalog"`
}
type ManualHello struct {
	Version   uint8         `json:"v"`
	Binding   ManualBinding `json:"current"`
	Reference string        `json:"reference"`
	Principal string        `json:"principal"`
}
type ManualResponse struct {
	Version uint8         `json:"v"`
	Binding ManualBinding `json:"current"`
	Kind    string        `json:"kind"`
	Edit    *ManualEdit   `json:"edit,omitempty"`
}

func canonicalDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func manualLabel(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
func (b ManualBinding) Valid() bool {
	return b.Binding.valid() && b.Base > 0 && b.Base < b.Binding.Generation && canonicalDigest(b.Manual) && b.Catalog.Bytes >= int64(len(CatalogHeader)) && b.Catalog.Bytes <= MaxArtifactBytes && canonicalDigest(b.Catalog.SHA256)
}
func (h ManualHello) Valid() bool {
	return h.Version == 1 && h.Binding.Valid() && manualLabel(h.Reference) && manualLabel(h.Principal)
}
func (r ManualResponse) valid() bool {
	if r.Version != 1 || !r.Binding.Valid() {
		return false
	}
	if r.Kind == "Rejected" {
		return r.Edit == nil
	}
	if r.Kind != "Edit" || r.Edit == nil {
		return false
	}
	n, e := Name(r.Edit.Name)
	return e == nil && n == r.Edit.Name && (r.Edit.Action == "block" || r.Edit.Action == "except" || r.Edit.Action == "remove")
}
func WriteManualHello(w io.Writer, h ManualHello) error {
	if w == nil || !h.Valid() {
		return ErrInput
	}
	return frameWrite(w, manualMagic, h)
}
func ReadManualHello(r io.Reader) (ManualHello, error) {
	var h ManualHello
	if r == nil || frameRead(r, manualMagic, &h) != nil || !h.Valid() {
		return ManualHello{}, ErrInput
	}
	return h, nil
}
func WriteManualResponse(w io.Writer, r ManualResponse) error {
	if w == nil || !r.valid() {
		return ErrInput
	}
	return frameWrite(w, manualMagic, r)
}
func ReadManualResponse(r io.Reader, b ManualBinding) (ManualResponse, error) {
	var v ManualResponse
	if r == nil || !b.Valid() || frameRead(r, manualMagic, &v) != nil || !v.valid() || v.Binding != b {
		return ManualResponse{}, ErrInput
	}
	var tail [1]byte
	if n, e := r.Read(tail[:]); n != 0 || e != io.EOF {
		return ManualResponse{}, ErrInput
	}
	return v, nil
}

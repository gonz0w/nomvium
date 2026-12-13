// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
)

const workerFrameLimit = 32768
const workerMagic = "NVFEED1\n"

// Binding is private-channel DATA, not caller or retirement authority. Only
// P's actual original-child/lifetime owner can associate it with a live F.
type Binding struct {
	Policy      string `json:"policy"`
	Incarnation string `json:"incarnation"`
	Generation  uint32 `json:"generation"`
}

func (b Binding) valid() bool {
	h, e := hex.DecodeString(b.Policy)
	if e != nil || len(h) != 32 || hex.EncodeToString(h) != b.Policy || b.Policy == strings.Repeat("0", 64) || b.Generation == 0 || len(b.Incarnation) < 1 || len(b.Incarnation) > 64 {
		return false
	}
	for _, c := range b.Incarnation {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

type WorkerRequest struct {
	Version uint8            `json:"v"`
	Binding Binding          `json:"binding"`
	Sources []EnrolledSource `json:"sources"`
}
type WorkerResponse struct {
	Version  uint8     `json:"v"`
	Binding  Binding   `json:"binding"`
	Kind     string    `json:"kind"`
	Manifest *Manifest `json:"manifest,omitempty"`
}

func (r WorkerRequest) valid() bool {
	if r.Version != 1 || !r.Binding.valid() || len(r.Sources) < 1 || len(r.Sources) > MaxSources {
		return false
	}
	for i, s := range r.Sources {
		if _, e := EnrollmentHost(s); e != nil {
			return false
		}
		for _, t := range r.Sources[:i] {
			if t.Source.ID == s.Source.ID {
				return false
			}
		}
	}
	return true
}
func workerWrite(w io.Writer, v any) error {
	return frameWrite(w, workerMagic, v)
}
func frameWrite(w io.Writer, magic string, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) < 1 || len(b) > workerFrameLimit {
		return ErrInput
	}
	frame := make([]byte, len(magic)+4+len(b))
	copy(frame, magic)
	binary.BigEndian.PutUint32(frame[len(magic):], uint32(len(b)))
	copy(frame[len(magic)+4:], b)
	n, e := w.Write(frame)
	if e != nil {
		return e
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}
func workerRead(r io.Reader, v any) error {
	return frameRead(r, workerMagic, v)
}

// io.ReadFull discards a read error when the same call fills the buffer.
// Require forward progress on these blocking channels, including the raw
// inherited descriptor which can return (0, nil) when the peer shuts down.
// Only the last payload byte can coincide with a clean EOF.
func readFramePart(r io.Reader, dst []byte, final bool) error {
	for len(dst) > 0 {
		n, err := r.Read(dst)
		if n <= 0 || n > len(dst) {
			return ErrInput
		}
		dst = dst[n:]
		if err != nil && !(final && len(dst) == 0 && err == io.EOF) {
			return ErrInput
		}
	}
	return nil
}

func frameRead(r io.Reader, magic string, v any) error {
	var header [12]byte
	if e := readFramePart(r, header[:], false); e != nil {
		return e
	}
	n := binary.BigEndian.Uint32(header[8:])
	if string(header[:8]) != magic || n == 0 || n > workerFrameLimit {
		return ErrInput
	}
	b := make([]byte, int(n))
	if e := readFramePart(r, b, true); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrInput
	}
	canonical, e := json.Marshal(v)
	if e != nil || !bytes.Equal(canonical, b) {
		return ErrInput
	}
	return nil
}
func WriteWorkerRequest(w io.Writer, r WorkerRequest) error {
	if w == nil || !r.valid() {
		return ErrInput
	}
	return workerWrite(w, r)
}
func ReadWorkerRequest(r io.Reader) (WorkerRequest, error) {
	var v WorkerRequest
	if r == nil || workerRead(r, &v) != nil || !v.valid() {
		return WorkerRequest{}, ErrInput
	}
	return v, nil
}
func WriteWorkerResponse(w io.Writer, r WorkerResponse) error {
	if w == nil || r.Version != 1 || !r.Binding.valid() || !(r.Kind == "Compiled" && r.Manifest != nil || r.Kind == "Rejected" && r.Manifest == nil) {
		return ErrInput
	}
	return workerWrite(w, r)
}
func ReadWorkerResponse(r io.Reader, b Binding) (WorkerResponse, error) {
	var v WorkerResponse
	if r == nil || !b.valid() || workerRead(r, &v) != nil || v.Version != 1 || v.Binding != b || !(v.Kind == "Compiled" && v.Manifest != nil || v.Kind == "Rejected" && v.Manifest == nil) {
		return WorkerResponse{}, ErrInput
	}
	// F owns one response then closes its end. Reject another frame or any
	// suffix, using P's existing physical channel deadline. EOF is a framing
	// check only; P must still wait/release the actual child before any run read.
	var tail [1]byte
	if n, e := r.Read(tail[:]); n != 0 || e != io.EOF {
		return WorkerResponse{}, ErrInput
	}
	return v, nil
}

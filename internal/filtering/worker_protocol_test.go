// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestWorkerPrivateBindingAndBounds(t *testing.T) {
	b := Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 7}
	r := WorkerRequest{Version: 1, Binding: b, Sources: []EnrolledSource{{Source: Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}}}
	var out bytes.Buffer
	if WriteWorkerRequest(&out, r) != nil {
		t.Fatal("write")
	}
	frame := bytes.Clone(out.Bytes())
	got, e := ReadWorkerRequest(&out)
	if e != nil || got.Binding != b || len(got.Sources) != 1 || got.Sources[0] != r.Sources[0] {
		t.Fatal("round trip")
	}
	for _, kind := range []string{"magic", "length", "truncated", "unknown", "duplicate", "noncanonical", "nul"} {
		t.Run(kind, func(t *testing.T) {
			v := bytes.Clone(frame)
			switch kind {
			case "magic":
				v[0] = '?'
			case "length":
				binary.BigEndian.PutUint32(v[8:12], workerFrameLimit+1)
			case "truncated":
				v = v[:len(v)-1]
			default:
				body := string(v[12:])
				switch kind {
				case "unknown":
					body = strings.Replace(body, `"v":1`, `"x":1,"v":1`, 1)
				case "duplicate":
					body = strings.Replace(body, `"v":1`, `"v":1,"v":1`, 1)
				case "noncanonical":
					body = " " + body
				case "nul":
					body = strings.Replace(body, "cold-one", `cold\u0000one`, 1)
				}
				v = append(v[:12], []byte(body)...)
				binary.BigEndian.PutUint32(v[8:12], uint32(len(body)))
			}
			if _, e := ReadWorkerRequest(bytes.NewReader(v)); e == nil {
				t.Fatal("invalid frame accepted")
			}
		})
	}
	for _, kind := range []string{"binding", "payload", "kind"} {
		v := WorkerResponse{Version: 1, Binding: b, Kind: "Rejected"}
		switch kind {
		case "binding":
			v.Binding.Generation++
		case "payload":
			v.Kind = "Compiled"
		case "kind":
			v.Kind = "Allowed"
		}
		out.Reset()
		e = WriteWorkerResponse(&out, v)
		if e == nil {
			_, e = ReadWorkerResponse(&out, b)
		}
		if e == nil {
			t.Fatal("invalid response accepted", kind)
		}
	}
	if e := WriteWorkerRequest(workerShortWriter{}, r); e != io.ErrShortWrite {
		t.Fatal("short write", e)
	}
	out.Reset()
	if WriteWorkerResponse(&out, WorkerResponse{Version: 1, Binding: b, Kind: "Rejected"}) != nil {
		t.Fatal("response")
	}
	out.WriteString("replayed-suffix")
	if _, e := ReadWorkerResponse(&out, b); e == nil {
		t.Fatal("response suffix accepted")
	}
}

type workerShortWriter struct{}

func (workerShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

// Return the specified status together with the bytes ending at offset.
// A subsequent read would succeed or return ordinary EOF.
type frameBoundaryReader struct {
	*bytes.Reader
	offset int
	status error
}

func (r frameBoundaryReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && int(r.Size())-r.Len() == r.offset {
		return n, r.status
	}
	return n, err
}

func TestFilterFrameReadBoundaries(t *testing.T) {
	b := Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 8}
	mb := ManualBinding{Binding: b, Base: 7, Manual: testArtifact("").SHA256, Catalog: testArtifact(CatalogHeader)}
	request := WorkerRequest{Version: 1, Binding: b, Sources: []EnrolledSource{{Source{"one", "domains"}, "https://feeds.example/list"}}}
	hello := ManualHello{Version: 1, Binding: mb, Reference: "one", Principal: "admin"}
	for _, tc := range []struct {
		name  string
		write func(io.Writer) error
		read  func(io.Reader) error
	}{
		{"request", func(w io.Writer) error { return WriteWorkerRequest(w, request) },
			func(r io.Reader) error { _, err := ReadWorkerRequest(r); return err }},
		{"hello", func(w io.Writer) error { return WriteManualHello(w, hello) },
			func(r io.Reader) error { _, err := ReadManualHello(r); return err }},
		{"worker-reply", func(w io.Writer) error {
			return WriteWorkerResponse(w, WorkerResponse{Version: 1, Binding: b, Kind: "Rejected"})
		},
			func(r io.Reader) error { _, err := ReadWorkerResponse(r, b); return err }},
		{"manual-reply", func(w io.Writer) error {
			return WriteManualResponse(w, ManualResponse{Version: 1, Binding: mb, Kind: "Rejected"})
		},
			func(r io.Reader) error { _, err := ReadManualResponse(r, mb); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tc.write(&buf); err != nil {
				t.Fatal(err)
			}
			frame := buf.Bytes()
			for _, end := range []int{12, len(frame)} {
				for _, status := range []error{io.EOF, io.ErrUnexpectedEOF, errors.Join(io.EOF, io.ErrUnexpectedEOF)} {
					for _, split := range []bool{false, true} {
						var r io.Reader = frameBoundaryReader{bytes.NewReader(frame), end, status}
						if split {
							r = iotest.OneByteReader(r)
						}
						want := ErrInput
						if status == io.EOF && end == len(frame) {
							want = nil
						}
						if err := tc.read(r); err != want {
							t.Fatalf("end=%d status=%v split=%t got %v, want %v", end, status, split, err, want)
						}
					}
				}
			}
			if err := tc.read(iotest.OneByteReader(bytes.NewReader(frame))); err != nil {
				t.Fatalf("fragmented message refused: %v", err)
			}
		})
	}
}

func FuzzWorkerMessage(f *testing.F) {
	b := Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 8}
	var request, response bytes.Buffer
	if err := WriteWorkerRequest(&request, WorkerRequest{Version: 1, Binding: b, Sources: []EnrolledSource{
		{Source{"one", "domains"}, "https://feeds.example/list"},
	}}); err != nil {
		f.Fatal(err)
	}
	if err := WriteWorkerResponse(&response, WorkerResponse{Version: 1, Binding: b, Kind: "Rejected"}); err != nil {
		f.Fatal(err)
	}
	f.Add(request.Bytes())
	f.Add(response.Bytes())
	f.Add([]byte(workerMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > workerFrameLimit+13 {
			return
		}
		if req, err := ReadWorkerRequest(bytes.NewReader(data)); err == nil {
			var out bytes.Buffer
			if WriteWorkerRequest(&out, req) != nil || !bytes.HasPrefix(data, out.Bytes()) {
				t.Fatal("request did not round trip")
			}
		}
		if resp, err := ReadWorkerResponse(bytes.NewReader(data), b); err == nil {
			var out bytes.Buffer
			if WriteWorkerResponse(&out, resp) != nil || !bytes.Equal(data, out.Bytes()) {
				t.Fatal("response did not round trip exactly")
			}
		}
	})
}

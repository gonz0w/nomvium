// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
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

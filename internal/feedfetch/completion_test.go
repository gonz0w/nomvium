// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Parse real chunk framing in memory. Unannounced trailers can first appear
// when Body.Read returns EOF, even if Response.Trailer was initially nil.
type countedBody struct {
	io.ReadCloser
	reads, closes int
}

func (b *countedBody) Read(p []byte) (int, error) {
	b.reads++
	return b.ReadCloser.Read(p)
}

func (b *countedBody) Close() error {
	b.closes++
	return b.ReadCloser.Close()
}

func TestFeedResponseTrailers(t *testing.T) {
	for _, tc := range []struct {
		name, declaration, trailer string
		valid, early               bool
	}{
		{"ordinary", "", "", true, false},
		{"unrelated", "Server-Timing", "Server-Timing: db;dur=1\r\n", true, false},
		{"declared range", "Content-Range", "", false, true},
		{"declared coding", "Server-Timing, Content-Encoding", "", false, true},
		{"late range", "", "content-range: bytes 0-11/24\r\n", false, false},
		{"late coding", "", "Content-Encoding: gzip\r\n", false, false},
		{"late length", "", "Content-Length: 24\r\n", false, false},
		{"late framing", "", "Transfer-Encoding: chunked\r\n", false, false},
		{"late declaration", "", "Trailer: Content-Range\r\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
			if tc.declaration != "" {
				wire += "Trailer: " + tc.declaration + "\r\n"
			}
			wire += "\r\nc\r\nads.example\n\r\n0\r\n" + tc.trailer + "\r\n"
			var body *countedBody
			factory := func(string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(wire)), req)
					if err != nil {
						t.Fatal(err)
					}
					body = &countedBody{ReadCloser: resp.Body}
					resp.Body = body
					return resp, nil
				})}
			}
			source := filtering.EnrolledSource{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}
			var out bytes.Buffer
			endpoints := [filtering.MaxSources]io.Writer{&out}
			m, err := prepareHTTPS(context.Background(), []filtering.EnrolledSource{source}, endpoints, factory)
			if body == nil || body.closes != 1 || (body.reads == 0) != tc.early {
				t.Fatalf("wrong read or cleanup boundary: %+v", body)
			}
			if tc.valid {
				if err != nil || len(m.Sources) != 1 || m.Sources[0].Bytes != 12 || out.String() != "ads.example.\t0\n" {
					t.Fatalf("valid chunked feed refused: %v", err)
				}
			} else if !errors.Is(err, filtering.ErrInput) || len(m.Sources)+len(m.Runs)+out.Len() != 0 {
				t.Fatalf("unexpected result for rejected trailer: %v", err)
			}
		})
	}
}

func TestWorkerRejectsIncompleteFeedBeforeNextRequest(t *testing.T) {
	for _, fault := range []string{"late-range", "read-failure", "close-failure"} {
		t.Run(fault, func(t *testing.T) {
			c := &workerChannel{}
			binding := filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5}
			request := filtering.WorkerRequest{Version: 1, Binding: binding, Sources: []filtering.EnrolledSource{
				{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"},
				{Source: filtering.Source{ID: "two", Format: "domains"}, URL: "https://other.example/list"},
			}}
			if err := filtering.WriteWorkerRequest(&c.request, request); err != nil {
				t.Fatal(err)
			}
			var requests, closes int
			factory := func(string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					requests++
					resp := &http.Response{StatusCode: 200, ContentLength: -1}
					resp.Body = &terminalBody{resp: resp, fault: fault, onClose: func() { closes++ }}
					return resp, nil
				})}
			}
			prepare := func(ctx context.Context, s []filtering.EnrolledSource, out [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
				return prepareHTTPS(ctx, s, out, factory)
			}
			var out bytes.Buffer
			if err := worker(context.Background(), c, [filtering.MaxSources]io.Writer{&out}, prepare); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(c.response.Bytes(), []byte("provider detail")) {
				t.Fatal("provider error escaped")
			}
			got, err := filtering.ReadWorkerResponse(&c.response, binding)
			if err != nil || got.Kind != "Rejected" || got.Manifest != nil || out.Len() != 0 || requests != 1 || closes != 1 {
				t.Fatalf("kind=%s err=%v output=%d requests=%d closes=%d", got.Kind, err, out.Len(), requests, closes)
			}
		})
	}
}

// Supply the final bytes and the terminal status in the same read.
type terminalBody struct {
	resp    *http.Response
	fault   string
	onClose func()
}

func (b *terminalBody) Read(p []byte) (int, error) {
	n := copy(p, "ads.example\n")
	switch b.fault {
	case "late-range":
		b.resp.Trailer = http.Header{"Content-Range": {"bytes 0-11/24"}}
	case "read-failure":
		return n, errors.Join(io.EOF, errors.New("provider detail"))
	}
	return n, io.EOF
}

func (b *terminalBody) Close() error {
	b.onClose()
	if b.fault == "close-failure" {
		return io.EOF
	}
	return nil
}

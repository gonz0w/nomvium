// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// Stream one name followed by comment lines without allocating a full feed.
type paddedFeed struct {
	left          int64
	line, comment string
}

func (f *paddedFeed) Read(p []byte) (int, error) {
	if f.left == 0 {
		return 0, io.EOF
	}
	if f.line == "" {
		f.line = f.comment
	}
	n := copy(p[:min(int64(len(p)), f.left)], f.line)
	f.left -= int64(n)
	f.line = f.line[n:]
	return n, nil
}

func TestFeedReadBudgets(t *testing.T) {
	const full = filtering.MaxSourceBytes
	for _, tc := range []struct {
		name, format string
		sizes        []int64
		wantRequests int
		wantRead     int64
		valid, mixed bool
	}{
		{"unknown source overflow", "domains", []int64{full + 4096}, 1, full + 1, false, false},
		{"aggregate full", "domains", []int64{full, full, full, full, 99}, 4, full, false, false},
		{"hosts cannot fit", "hosts", []int64{full, full, full, full - 5, 99}, 4, full - 5, false, false},
		{"partial budget", "domains", []int64{full, full, full, full - 12, 4096}, 5, 13, false, false},
		{"declared over budget", "domains", []int64{full, full, full, full - 12, 13}, 5, 0, false, true},
		{"exact budget", "domains", []int64{full, full, full, full - 3, 3}, 5, 3, true, false},
		{"exact declared budget", "domains", []int64{full, full, full, full - 3, 3}, 5, 3, true, true},
		{"exact hosts budget", "hosts", []int64{full, full, full, full - 6, 6}, 5, 6, true, false},
		{"exact declared hosts budget", "hosts", []int64{full, full, full, full - 6, 6}, 5, 6, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sources []filtering.EnrolledSource
			for i := range tc.sizes {
				id := string(rune('a' + i))
				s := filtering.Source{ID: id, Format: "domains"}
				if i == len(tc.sizes)-1 {
					s.Format = tc.format
				}
				sources = append(sources, filtering.EnrolledSource{Source: s, URL: "https://feeds.example/" + id})
			}
			var requests int
			var last *paddedFeed
			var bodies []*countedBody
			factory := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					line := "a.b\n"
					if sources[requests].Source.Format == "hosts" {
						line = ":: a.b\n"
					}
					size := tc.sizes[requests]
					requests++
					last = &paddedFeed{left: size, line: line, comment: "#" + strings.Repeat("x", filtering.MaxLine-2) + "\n"}
					body := &countedBody{ReadCloser: io.NopCloser(last)}
					bodies = append(bodies, body)
					length := int64(-1)
					if tc.mixed && requests%2 == 1 {
						length = size // Declare sources one, three and five.
					}
					return &http.Response{StatusCode: 200, ContentLength: length, Body: body}, nil
				})}
			}
			var out bytes.Buffer
			m, err := prepareHTTPS(context.Background(), sources, [filtering.MaxSources]io.Writer{&out}, factory)
			for _, b := range bodies {
				if b.closes != 1 {
					t.Errorf("body closed %d times", b.closes)
				}
			}
			if requests != tc.wantRequests {
				t.Fatalf("made %d requests, want %d", requests, tc.wantRequests)
			}
			if read := tc.sizes[requests-1] - last.left; read != tc.wantRead {
				t.Errorf("last body read %d bytes, want %d", read, tc.wantRead)
			}
			if tc.wantRead == 0 && bodies[requests-1].reads != 0 {
				t.Error("read a body with an over-budget declaration")
			}
			if tc.valid {
				if err != nil || len(m.Sources) != requests || len(m.Runs) != 1 {
					t.Fatalf("exact budget refused: %+v %v", m, err)
				}
				raw := "a.b"
				if tc.format == "hosts" {
					raw = ":: a.b"
				}
				sum := sha256.Sum256([]byte(raw))
				want := filtering.Receipt{Source: sources[requests-1].Source, Bytes: tc.wantRead, Names: 1, SHA256: hex.EncodeToString(sum[:])}
				if got := m.Sources[requests-1]; got != want {
					t.Errorf("incorrect final receipt: %+v", got)
				}
			} else if !errors.Is(err, filtering.ErrLimit) || len(m.Sources)+len(m.Runs)+out.Len() != 0 {
				t.Fatalf("wrong rejection: %+v %v", m, err)
			}
		})
	}
}

func TestFeedDeclaredReadBounds(t *testing.T) {
	for _, tc := range []struct {
		name, format string
		length       int64
		wantBytes    int
		split        bool
	}{
		{"empty", "domains", 0, 0, false},
		{"short domain", "domains", 2, 0, false},
		{"short hosts", "hosts", 5, 0, false},
		{"excess in first read", "domains", 3, 4, false},
		{"excess after exact read", "domains", 3, 4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const data = "a.b\nextra.example\n"
			r := strings.NewReader(data)
			var reader io.Reader = r
			if tc.split {
				reader = io.MultiReader(io.LimitReader(r, tc.length), r)
			}
			body := &countedBody{ReadCloser: io.NopCloser(reader)}
			factory := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, ContentLength: tc.length, Body: body}, nil
				})}
			}
			source := filtering.EnrolledSource{Source: filtering.Source{ID: "one", Format: tc.format}, URL: "https://feeds.example/list"}
			var out bytes.Buffer
			m, err := prepareHTTPS(context.Background(), []filtering.EnrolledSource{source}, [filtering.MaxSources]io.Writer{&out}, factory)
			if !errors.Is(err, filtering.ErrInput) || len(m.Sources)+len(m.Runs)+out.Len() != 0 {
				t.Fatalf("wrong rejection: %+v %v", m, err)
			}
			if got := len(data) - r.Len(); got != tc.wantBytes || body.closes != 1 || tc.wantBytes == 0 && body.reads != 0 {
				t.Fatalf("read %d bytes, want %d (reads=%d closes=%d)", got, tc.wantBytes, body.reads, body.closes)
			}
		})
	}
}

func TestFeedSortCapacity(t *testing.T) {
	// Eight chunks of 250000 names each, below the HTTPS byte ceiling.
	// Each chunk sorts down to a single row, but its raw slots stay spent.
	line := ":: " + strings.Repeat("a.b ", 250) + "\n"
	first := filtering.EnrolledSource{Source: filtering.Source{ID: "first", Format: "hosts"}, URL: "https://feeds.example/one"}
	second := filtering.EnrolledSource{Source: filtering.Source{ID: "second", Format: "domains"}, URL: "https://feeds.example/two"}
	for _, tc := range []struct {
		name    string
		sources []filtering.EnrolledSource
	}{
		{"exact", []filtering.EnrolledSource{first}},
		{"exhausted", []filtering.EnrolledSource{first, second}},
		{"overflow", []filtering.EnrolledSource{first}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw io.Reader = &paddedFeed{left: int64(len(line) * 8000), comment: line}
			if tc.name == "overflow" {
				// The first excess name must stop parsing before the next read.
				raw = io.MultiReader(raw, strings.NewReader(":: a.b\n"), errorReader{})
			}
			body := &countedBody{ReadCloser: io.NopCloser(raw)}
			requests := 0
			client := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					requests++
					if requests != 1 {
						return nil, filtering.ErrInput
					}
					return &http.Response{StatusCode: 200, ContentLength: -1, Body: body}, nil
				})}
			}
			var endpoints [filtering.MaxSources]io.Writer
			var runs [filtering.MaxSources]bytes.Buffer
			for i := range endpoints {
				endpoints[i] = &runs[i]
			}
			m, err := prepareHTTPS(t.Context(), tc.sources, endpoints, client)
			if requests != 1 || body.closes != 1 {
				t.Fatalf("requests=%d closes=%d", requests, body.closes)
			}
			if tc.name != "exact" {
				if err != filtering.ErrLimit || len(m.Sources)+len(m.Runs) != 0 {
					t.Fatalf("sort capacity failure returned a manifest: %+v %v", m, err)
				}
				return
			}
			if err != nil || len(m.Runs) != 8 || len(m.Sources) != 1 || m.Sources[0].Names != 2000000 {
				t.Fatalf("exact capacity refused: %+v %v", m, err)
			}
			var readers []io.Reader
			for i := range runs {
				readers = append(readers, &runs[i])
			}
			p := filtering.Policy{Sources: []filtering.Source{first.Source}}
			c, err := filtering.Compile(p, m, readers, strings.NewReader(""), io.Discard, io.Discard, 1)
			if err != nil || c.Records != 1 {
				t.Fatalf("publisher rejected valid compacted chunks: %+v %v", c, err)
			}
		})
	}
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
			factory := func(context.Context, string) *http.Client {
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
	for _, fault := range []string{"late-range", "read-failure", "close-failure", "element-rule", "short-declaration"} {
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
			factory := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					requests++
					resp := &http.Response{StatusCode: 200, ContentLength: -1}
					if fault == "short-declaration" {
						resp.ContentLength = 2
					}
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
	case "element-rule":
		return copy(p, "ads.example\nsite.example##.provider detail\n"), io.EOF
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

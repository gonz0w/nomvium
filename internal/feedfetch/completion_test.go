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
		{"aggregate full", "domains", []int64{full, full, full, full, 99}, 4, full - 2, false, false},
		{"hosts cannot fit", "hosts", []int64{full, full, full, full - 5, 99}, 4, full - 5, false, false},
		{"partial budget", "domains", []int64{full, full, full, full - 12, 4096}, 5, 13, false, false},
		{"declared over budget", "domains", []int64{full, full, full, full - 12, 13}, 5, 0, false, true},
		{"exact budget", "domains", []int64{full, full, full, full - 3, 3}, 5, 3, true, false},
		{"exact declared budget", "domains", []int64{full, full, full, full - 3, 3}, 5, 3, true, true},
		{"exact hosts budget", "hosts", []int64{full, full, full, full - 6, 6}, 5, 6, true, false},
		{"exact declared hosts budget", "hosts", []int64{full, full, full, full - 6, 6}, 5, 6, true, true},
		// With 24 bytes left, feeds six through eight need 3 + 3 + 6.
		{"declared crowds out later feeds", "hosts", []int64{full, full, full, full - 24, 13, 3, 3, 6}, 5, 0, false, true},
		{"unknown crowds out later feeds", "hosts", []int64{full, full, full, full - 24, 90, 3, 3, 6}, 5, 13, false, false},
		{"exact mixed tail", "hosts", []int64{full, full, full, full - 24, 12, 3, 3, 6}, 8, 6, true, true},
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

func TestFeedSortReservations(t *testing.T) {
	// Fill seven chunks with short duplicate names. The final chunk
	// must have room for two more sources even after the first ends.
	short := "::" + strings.Repeat(" a.b", 250) + "\n"
	aliasLines := func(count int) io.Reader {
		return &paddedFeed{left: int64(len(short) * count), comment: short}
	}
	// A 236-byte name fits the RPZ origin and takes 240 bytes in the run.
	// After 34952 copies, a 114-byte row leaves two seven-byte rows.
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 44)
	line := ":: " + long + "\n"
	for _, tc := range []struct {
		name           string
		byBytes, exact bool
	}{
		{"rows-exact", false, true}, {"rows-short", false, false},
		{"bytes-exact", true, true}, {"bytes-short", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := 0
			if !tc.exact {
				extra = 1
			}
			raw := io.MultiReader(aliasLines(7999),
				strings.NewReader("::"+strings.Repeat(" a.b", 248+extra)+"\n"))
			if tc.byBytes {
				raw = io.MultiReader(aliasLines(7000),
					&paddedFeed{left: int64(len(line) * 34952), comment: line},
					strings.NewReader(":: "+long[:110+extra]+"\n"))
			}
			if !tc.exact {
				// The last line proves the job cannot fit, even before EOF.
				raw = io.MultiReader(raw, errorReader{})
			}
			var sources []filtering.EnrolledSource
			var policy filtering.Policy
			for i, format := range []string{"hosts", "domains", "hosts"} {
				id := string(rune('a' + i))
				sources = append(sources, filtering.EnrolledSource{Source: filtering.Source{ID: id, Format: format}, URL: "https://feeds.example/" + id})
				policy.Sources = append(policy.Sources, sources[i].Source)
			}
			bodies := []io.Reader{raw, strings.NewReader("b.c"), strings.NewReader(":: c.d")}
			var opened []*countedBody
			client := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					body := &countedBody{ReadCloser: io.NopCloser(bodies[len(opened)])}
					opened = append(opened, body)
					return &http.Response{StatusCode: 200, ContentLength: -1, Body: body}, nil
				})}
			}
			var endpoints [filtering.MaxSources]io.Writer
			var runs [filtering.MaxSources]bytes.Buffer
			var readers []io.Reader
			for i := range endpoints {
				endpoints[i] = &runs[i]
				readers = append(readers, &runs[i])
			}
			last := &runs[7]
			m, err := prepareHTTPS(t.Context(), sources, endpoints, client)
			for _, b := range opened {
				if b.closes != 1 {
					t.Fatalf("closed body %d times", b.closes)
				}
			}
			if !tc.exact {
				if err != filtering.ErrLimit || len(opened) != 1 || len(m.Sources)+len(m.Runs)+last.Len() != 0 {
					t.Fatalf("requests=%d manifest=%+v final run=%d err=%v", len(opened), m, last.Len(), err)
				}
				return
			}
			if err != nil || len(opened) != 3 || len(m.Sources) != 3 || len(m.Runs) != 8 ||
				!strings.HasSuffix(last.String(), "b.c.\t1\nc.d.\t2\n") {
				t.Fatalf("exact tail refused: requests=%d manifest=%+v err=%v", len(opened), m, err)
			}
			want := uint64(3)
			wantCatalog := filtering.CatalogHeader + "a.b.\t01\tfeed\n"
			if tc.byBytes {
				want = 5 // Two additional long names from the final chunk.
				wantCatalog += long[:110] + ".\t01\tfeed\n" + long + ".\t01\tfeed\n"
			}
			var catalog bytes.Buffer
			c, err := filtering.Compile(policy, m, readers, strings.NewReader(""), &catalog, io.Discard, 1)
			if err != nil || c.Records != want || catalog.String() != wantCatalog+"b.c.\t02\tfeed\nc.d.\t04\tfeed\n" {
				t.Fatalf("unexpected publisher result: records=%d catalog=%q err=%v", c.Records, catalog.String(), err)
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

func TestWorkerRejectsAfterFirstRun(t *testing.T) {
	// One row beyond a full sort chunk forces a write before source two.
	first := strings.Repeat("a.b\n", 250001)
	for _, fault := range []string{"late-range", "read-failure", "close-failure", "element-rule", "complete"} {
		t.Run(fault, func(t *testing.T) {
			c := &workerChannel{}
			binding := filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5}
			request := filtering.WorkerRequest{Version: 1, Binding: binding, Sources: []filtering.EnrolledSource{
				{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/one"},
				{Source: filtering.Source{ID: "two", Format: "domains"}, URL: "https://feeds.example/two"},
				{Source: filtering.Source{ID: "three", Format: "domains"}, URL: "https://feeds.example/three"},
			}}
			if err := filtering.WriteWorkerRequest(&c.request, request); err != nil {
				t.Fatal(err)
			}
			var runs [filtering.MaxSources]bytes.Buffer
			var out [filtering.MaxSources]io.Writer
			for i := range runs {
				out[i] = &runs[i]
			}
			var requests, closes int
			factory := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if requests >= len(request.Sources) || req.URL.String() != request.Sources[requests].URL || closes != requests {
						t.Fatal("out-of-order request or unclosed body")
					}
					requests++
					resp := &http.Response{StatusCode: 200, ContentLength: -1}
					closed := func() { closes++ }
					switch requests {
					case 1:
						resp.Body = &observedBody{Reader: strings.NewReader(first), afterClose: closed}
					case 2:
						if runs[0].String() != "a.b.\t0\n" {
							t.Fatal("second request did not follow a completed run")
						}
						resp.Body = &terminalBody{resp: resp, fault: fault, onClose: closed}
					case 3:
						resp.Body = &observedBody{Reader: strings.NewReader("last.example\n"), afterClose: closed}
					}
					return resp, nil
				})}
			}
			prepare := func(ctx context.Context, s []filtering.EnrolledSource, w [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
				return prepareHTTPS(ctx, s, w, factory)
			}
			if err := worker(t.Context(), c, out, prepare); err != nil {
				t.Fatal(err)
			}
			got, err := filtering.ReadWorkerResponse(&c.response, binding)
			if err != nil || c.response.Len() != 0 || requests != closes || runs[0].String() != "a.b.\t0\n" {
				t.Fatalf("response error=%v requests=%d closes=%d", err, requests, closes)
			}
			if fault == "complete" {
				if requests != 3 || got.Kind != "Compiled" || got.Manifest == nil || len(got.Manifest.Sources) != 3 ||
					got.Manifest.Sources[0].Names != 250001 || len(got.Manifest.Runs) != 2 ||
					runs[1].String() != "a.b.\t0\nads.example.\t1\nlast.example.\t2\n" {
					t.Fatal("complete worker did not return both runs and all receipts")
				}
				return
			}
			if requests != 2 || got.Kind != "Rejected" || got.Manifest != nil {
				t.Fatal("late rejection exposed a partial manifest or fetched another source")
			}
			for i := 1; i < len(runs); i++ {
				if runs[i].Len() != 0 {
					t.Fatal("unexpected output after rejection", i)
				}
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

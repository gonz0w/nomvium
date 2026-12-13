// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type observedBody struct {
	io.Reader
	closed                int
	reads                 int
	fail                  bool
	afterRead, afterClose func()
}

func (b *observedBody) Read(p []byte) (int, error) {
	b.reads++
	n, err := b.Reader.Read(p)
	if b.afterRead != nil {
		b.afterRead()
	}
	return n, err
}

func (b *observedBody) Close() error {
	b.closed++
	if b.afterClose != nil {
		b.afterClose()
	}
	if b.fail {
		return io.ErrClosedPipe
	}
	return nil
}

type cancelFeedOutput struct {
	writes int
	bytes  int
	cancel context.CancelFunc
}

func (w *cancelFeedOutput) Write(p []byte) (int, error) {
	w.writes++
	w.bytes += len(p)
	w.cancel()
	return len(p), nil
}

func TestFeedHTTPSCancellation(t *testing.T) {
	for _, point := range []string{"before-request", "response", "body-read", "body-close", "before-second-source", "run-write", "run-write-last"} {
		t.Run(point, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body := &observedBody{Reader: strings.NewReader("ads.example\nother.example\n")}
			if point == "run-write" {
				var raw strings.Builder
				for i := range 4000 {
					fmt.Fprintf(&raw, "n%06d.example\n", i)
				}
				body.Reader = strings.NewReader(raw.String())
			}
			if point == "run-write-last" {
				body.Reader = strings.NewReader("ads.example\n")
			}
			if point == "before-request" {
				cancel()
			}
			if point == "body-read" {
				body.afterRead = cancel
			}
			if point == "body-close" || point == "before-second-source" {
				body.afterClose = cancel
			}
			requests := 0
			factory := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					requests++
					if point == "response" {
						cancel()
					}
					return &http.Response{StatusCode: 200, Body: body, ContentLength: -1}, nil
				})}
			}
			output := &cancelFeedOutput{cancel: cancel}
			var endpoints [filtering.MaxSources]io.Writer
			endpoints[0] = output
			source := filtering.EnrolledSource{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}
			sources := []filtering.EnrolledSource{source}
			if point == "before-second-source" {
				second := source
				second.Source.ID = "two"
				sources = append(sources, second)
			}
			manifest, err := prepareHTTPS(ctx, sources, endpoints, factory)
			if !errors.Is(err, context.Canceled) || len(manifest.Sources) != 0 || len(manifest.Runs) != 0 {
				t.Errorf("canceled preparation returned a manifest: %v %+v", err, manifest)
			}
			wantRequests, wantWrites := 1, 0
			if point == "before-request" {
				wantRequests = 0
			}
			if strings.HasPrefix(point, "run-write") {
				wantWrites = 1
			}
			if requests != wantRequests || body.closed != wantRequests || output.writes != wantWrites {
				t.Errorf("continued canceled I/O: requests=%d closes=%d writes=%d", requests, body.closed, output.writes)
			}
			if point == "run-write" && output.bytes != 32<<10 {
				t.Errorf("canceled after %d bytes, want one full block", output.bytes)
			}
			if (point == "before-request" || point == "response") && body.reads != 0 || point == "body-read" && body.reads != 1 {
				t.Errorf("body read continued after cancellation: %d", body.reads)
			}
		})
	}
}
func TestFeedHTTPSIntercepted(t *testing.T) {
	for _, mode := range []string{"ok", "status", "encoding", "oversize", "truncated", "close", "transport"} {
		t.Run(mode, func(t *testing.T) {
			b := &observedBody{Reader: strings.NewReader("ads.example\n"), fail: mode == "close"}
			if mode == "truncated" {
				b.Reader = errorReader{}
			}
			factory := func(_ context.Context, host string) *http.Client {
				if host != "feeds.example" {
					t.Fatal("wrong hostname")
				}
				return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Method != "GET" || r.Header.Get("Accept-Encoding") != "identity" || r.URL.String() != "https://feeds.example/list.txt" {
						t.Fatal("wrong fixed request")
					}
					if mode == "transport" {
						return nil, errors.New("synthetic")
					}
					resp := &http.Response{StatusCode: 200, Body: b, Header: make(http.Header), ContentLength: -1}
					if mode == "status" {
						resp.StatusCode = 302
					}
					if mode == "encoding" {
						resp.Header.Set("Content-Encoding", "gzip")
					}
					if mode == "oversize" {
						resp.ContentLength = filtering.MaxSourceBytes + 1
					}
					return resp, nil
				})}
			}
			var output bytes.Buffer
			var endpoints [filtering.MaxSources]io.Writer
			endpoints[0] = &output
			m, e := prepareHTTPS(context.Background(), []filtering.EnrolledSource{{Source: filtering.Source{ID: "test", Format: "domains"}, URL: "https://feeds.example/list.txt"}}, endpoints, factory)
			if mode == "ok" {
				if e != nil || len(m.Sources) != 1 || b.closed != 1 {
					t.Fatal("valid intercepted feed failed")
				}
			} else if e == nil || len(m.Sources) != 0 {
				t.Fatal("failed HTTPS source accepted")
			}
			if mode != "transport" && b.closed != 1 {
				t.Fatal("body not closed exactly once")
			}
		})
	}
}
func TestFeedHTTPSChecksCompleteIdentityResponse(t *testing.T) {
	const feed = "ads.example\n"
	for _, tc := range []struct {
		name         string
		length       int64
		encodings    []string
		contentRange string
		valid        bool
		refuseHeader bool
	}{
		{name: "unknown", length: -1, valid: true},
		{name: "declared identity", length: int64(len(feed)), encodings: []string{"identity"}, valid: true},
		{name: "invalid negative length", length: -2, refuseHeader: true},
		{name: "short response", length: int64(len(feed) + 1)},
		{name: "long response", length: int64(len(feed) - 1)},
		{name: "range metadata", length: int64(len(feed)), contentRange: "bytes 0-11/24", refuseHeader: true},
		{name: "multiple encoding fields", length: int64(len(feed)), encodings: []string{"identity", "gzip"}, refuseHeader: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &observedBody{Reader: iotest.OneByteReader(strings.NewReader(feed))}
			factory := func(context.Context, string) *http.Client {
				return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					header := make(http.Header)
					for _, coding := range tc.encodings {
						header.Add("Content-Encoding", coding)
					}
					if tc.contentRange != "" {
						header.Set("Content-Range", tc.contentRange)
					}
					return &http.Response{StatusCode: 200, Body: body, Header: header, ContentLength: tc.length}, nil
				})}
			}
			var output bytes.Buffer
			var endpoints [filtering.MaxSources]io.Writer
			endpoints[0] = &output
			source := filtering.EnrolledSource{
				Source: filtering.Source{ID: "test", Format: "domains"},
				URL:    "https://feeds.example/list.txt",
			}
			manifest, err := prepareHTTPS(context.Background(), []filtering.EnrolledSource{source}, endpoints, factory)
			if tc.valid {
				if err != nil || len(manifest.Sources) != 1 || manifest.Sources[0].Bytes != int64(len(feed)) || output.String() != "ads.example.\t0\n" {
					t.Fatal("complete response was not counted and compiled")
				}
			} else {
				if err == nil || len(manifest.Sources) != 0 || len(manifest.Runs) != 0 || output.Len() != 0 {
					t.Error("inconsistent response produced a candidate")
				}
				if tc.refuseHeader && body.reads != 0 {
					t.Error("invalid response metadata permitted body reads")
				}
			}
			if body.closed != 1 {
				t.Error("response body was not closed exactly once")
			}
		})
	}
}

func TestFeedEnrollmentAndPublicAddress(t *testing.T) {
	for _, url := range []string{"http://feeds.example/list", "https://user:pass@feeds.example/list", "https://feeds.example:443/list", "https://127.0.0.1/list", "https://feeds.example/list?secret=synthetic", "https://feeds.example/list#fragment", "https://FEEDS.example/list", "https://feeds.example/a%2fb"} {
		if _, e := filtering.EnrollmentHost(filtering.EnrolledSource{Source: filtering.Source{ID: "test", Format: "domains"}, URL: url}); e == nil {
			t.Fatal("unsupported enrollment accepted")
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "0.0.0.1", "224.0.0.1", "::1", "fc00::1", "fe80::1", "::ffff:8.8.8.8", "2001:db8::1", "64:ff9b::a00:1"} {
		if publicAddress(netip.MustParseAddr(s)) {
			t.Fatal("nonpublic destination accepted")
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicAddress(netip.MustParseAddr(s)) {
			t.Fatal("public address refused")
		}
	}
}

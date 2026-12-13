// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type workerChannel struct{ request, response bytes.Buffer }

func (c *workerChannel) Read(p []byte) (int, error)  { return c.request.Read(p) }
func (c *workerChannel) Write(p []byte) (int, error) { return c.response.Write(p) }
func TestWorkerActualPreparationAndNegativeResult(t *testing.T) {
	for _, bad := range []bool{false, true} {
		c := &workerChannel{}
		b := filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5}
		r := filtering.WorkerRequest{Version: 1, Binding: b, Sources: []filtering.EnrolledSource{{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}}}
		if filtering.WriteWorkerRequest(&c.request, r) != nil {
			t.Fatal("request")
		}
		var runs [filtering.MaxSources]bytes.Buffer
		var endpoints [filtering.MaxSources]io.Writer
		for i := range endpoints {
			endpoints[i] = &runs[i]
		}
		calls := 0
		prepare := func(ctx context.Context, s []filtering.EnrolledSource, out [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
			calls++
			if len(s) != 1 || s[0] != r.Sources[0] {
				t.Fatal("source substitution")
			}
			text := "ads.example\n"
			if bad {
				text = "||ads.example^\n"
			}
			return filtering.Prepare([]filtering.Input{{Source: s[0].Source, Reader: strings.NewReader(text)}}, out)
		}
		if worker(context.Background(), c, endpoints, prepare) != nil || calls != 1 {
			t.Fatal("worker")
		}
		response, e := filtering.ReadWorkerResponse(&c.response, b)
		if e != nil || bad && response.Kind != "Rejected" || !bad && (response.Kind != "Compiled" || response.Manifest == nil || runs[0].Len() == 0) {
			t.Fatal("result")
		}
		if bytes.Contains(c.response.Bytes(), []byte("unsupported")) {
			t.Fatal("error text escaped")
		}
	}
}

type failedWorkerRequest struct{ *workerChannel }

func (c failedWorkerRequest) Read(p []byte) (int, error) {
	n, err := c.request.Read(p)
	if n > 0 && c.request.Len() == 0 {
		return n, errors.Join(io.EOF, io.ErrUnexpectedEOF)
	}
	return n, err
}

func TestWorkerRequestReadError(t *testing.T) {
	c := failedWorkerRequest{&workerChannel{}}
	request := filtering.WorkerRequest{Version: 1,
		Binding: filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5},
		Sources: []filtering.EnrolledSource{{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}},
	}
	if err := filtering.WriteWorkerRequest(&c.request, request); err != nil {
		t.Fatal(err)
	}
	called := false
	prepare := func(context.Context, []filtering.EnrolledSource, [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
		called = true
		return filtering.Manifest{}, filtering.ErrInput
	}
	if err := worker(t.Context(), c, [filtering.MaxSources]io.Writer{}, prepare); err != filtering.ErrInput || called || c.response.Len() != 0 {
		t.Fatalf("err=%v prepared=%t response=%d", err, called, c.response.Len())
	}
}

type cancelWorkerRequest struct {
	*workerChannel
	cancel context.CancelFunc
}

func (c cancelWorkerRequest) Read(p []byte) (int, error) {
	n, err := c.workerChannel.Read(p)
	if c.request.Len() == 0 {
		c.cancel()
	}
	return n, err
}

func TestWorkerCancellationBoundaries(t *testing.T) {
	for _, point := range []string{"request", "preparation"} {
		t.Run(point, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := &workerChannel{}
			binding := filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5}
			request := filtering.WorkerRequest{Version: 1, Binding: binding, Sources: []filtering.EnrolledSource{{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}}}
			if err := filtering.WriteWorkerRequest(&c.request, request); err != nil {
				t.Fatal(err)
			}
			var channel io.ReadWriter = c
			if point == "request" {
				channel = cancelWorkerRequest{c, cancel}
			}
			calls := 0
			prepare := func(context.Context, []filtering.EnrolledSource, [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
				calls++
				cancel()
				return filtering.Manifest{}, nil
			}
			err := worker(ctx, channel, [filtering.MaxSources]io.Writer{}, prepare)
			wantCalls := 1
			if point == "request" {
				wantCalls = 0
			}
			if !errors.Is(err, context.Canceled) || calls != wantCalls || c.response.Len() != 0 {
				t.Fatalf("canceled worker continued: err=%v prepares=%d response-bytes=%d", err, calls, c.response.Len())
			}
		})
	}
}

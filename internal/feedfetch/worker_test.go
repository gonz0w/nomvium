// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bytes"
	"context"
	"github.com/gonz0w/nomvium/internal/filtering"
	"io"
	"strings"
	"testing"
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

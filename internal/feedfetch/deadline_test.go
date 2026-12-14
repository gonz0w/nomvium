// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Hold timer delivery back while synctest advances to the job deadline.
// Source-only expiry is exercised separately with a live job.
type delayedJobDeadline struct {
	context.Context
	until time.Time
}

func (d delayedJobDeadline) Deadline() (time.Time, bool) { return d.until, true }

type deadlineWorkerChannel struct {
	workerChannel
	point string
	reads int
}

func (c *deadlineWorkerChannel) Read(p []byte) (int, error) {
	n, err := c.request.Read(p)
	c.reads++
	if c.point == "header" && c.reads == 1 || c.point == "payload" && c.request.Len() == 0 {
		time.Sleep(time.Second)
	}
	return n, err
}

func (c *deadlineWorkerChannel) Write(p []byte) (int, error) {
	n, err := c.response.Write(p)
	if c.point == "reply" {
		time.Sleep(time.Second)
	}
	return n, err
}

func TestWorkerJobDeadline(t *testing.T) {
	for _, point := range []string{"entry", "header", "payload", "rejection", "first-block", "last-block", "reply"} {
		t.Run(point, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				job := delayedJobDeadline{context.Background(), time.Now().Add(time.Second)}
				ch := &deadlineWorkerChannel{point: point}
				request := filtering.WorkerRequest{Version: 1,
					Binding: filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5},
					Sources: []filtering.EnrolledSource{{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}},
				}
				if err := filtering.WriteWorkerRequest(&ch.request, request); err != nil {
					t.Fatal(err)
				}
				if point == "entry" {
					time.Sleep(time.Second)
				}
				var prepares int
				out := &cancelFeedOutput{cancel: func() { time.Sleep(time.Second) }}
				prepare := func(ctx context.Context, sources []filtering.EnrolledSource, outputs [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
					prepares++
					if point == "rejection" {
						time.Sleep(time.Second)
						return filtering.Manifest{}, filtering.ErrInput
					}
					if point == "reply" {
						return filtering.Manifest{}, filtering.ErrInput
					}
					var raw strings.Builder
					raw.WriteString("ads.example\n")
					if point == "first-block" {
						for i := range 4000 {
							fmt.Fprintf(&raw, "n%04d.example\n", i)
						}
					}
					body := &observedBody{Reader: strings.NewReader(raw.String())}
					factory := func(context.Context, string) *http.Client {
						return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
							return &http.Response{StatusCode: 200, ContentLength: -1, Body: body}, nil
						})}
					}
					m, err := prepareHTTPS(ctx, sources, outputs, factory)
					if err != context.DeadlineExceeded || len(m.Runs)+len(m.Sources) != 0 || body.closed != 1 || out.writes != 1 {
						t.Errorf("late run result: err=%v writes=%d closes=%d runs=%d", err, out.writes, body.closed, len(m.Runs))
					}
					return m, err
				}
				err := worker(job, ch, [filtering.MaxSources]io.Writer{out}, prepare)
				if !errors.Is(err, context.DeadlineExceeded) || job.Err() != nil || (ch.response.Len() > 0) != (point == "reply") {
					t.Errorf("late job: err=%v response=%d", err, ch.response.Len())
				}
				if point == "entry" && ch.reads != 0 || point == "header" && ch.reads != 1 ||
					(point == "entry" || point == "header" || point == "payload") && prepares != 0 {
					t.Errorf("continued past deadline: reads=%d prepares=%d", ch.reads, prepares)
				}
			})
		})
	}
}

func TestWorkerSourceDeadline(t *testing.T) {
	for _, point := range []string{"headers", "final-read", "close", "combined", "sequential", "earlier-job"} {
		t.Run(point, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				jobLimit := 3 * time.Minute
				if point == "earlier-job" {
					jobLimit = 20 * time.Second
				}
				job, cancel := context.WithTimeout(t.Context(), jobLimit)
				defer cancel()
				ch := &workerChannel{}
				binding := filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "cold-one", Generation: 5}
				request := filtering.WorkerRequest{Version: 1, Binding: binding, Sources: []filtering.EnrolledSource{
					{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"},
					{Source: filtering.Source{ID: "two", Format: "domains"}, URL: "https://other.example/list"},
				}}
				if err := filtering.WriteWorkerRequest(&ch.request, request); err != nil {
					t.Fatal(err)
				}
				var requests, reads, closes int
				factory := func(sourceCtx context.Context, host string) *http.Client {
					c := feedClient(sourceCtx, host)
					// Keep the real Client.Timeout. Return a complete body even
					// after expiry, as a buffered read or Close might do.
					c.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
						requests++
						resp := &http.Response{StatusCode: 200, ContentLength: -1}
						body := &observedBody{Reader: &terminalBody{resp: resp}}
						resp.Body = body
						if point == "headers" {
							time.Sleep(61 * time.Second)
						}
						body.afterRead = func() {
							reads++
							switch point {
							case "final-read":
								time.Sleep(61 * time.Second)
							case "sequential", "earlier-job", "combined":
								time.Sleep(45 * time.Second)
							}
						}
						body.afterClose = func() {
							closes++
							switch point {
							case "close":
								time.Sleep(61 * time.Second)
							case "combined":
								time.Sleep(16 * time.Second)
							}
						}
						return resp, nil
					})
					return c
				}
				prepare := func(ctx context.Context, sources []filtering.EnrolledSource, out [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
					return prepareHTTPS(ctx, sources, out, factory)
				}
				var out bytes.Buffer
				err := worker(job, ch, [filtering.MaxSources]io.Writer{&out}, prepare)
				if point == "earlier-job" {
					if !errors.Is(err, context.DeadlineExceeded) || ch.response.Len()+out.Len() != 0 || requests != 1 || closes != 1 {
						t.Fatalf("job deadline lost: err=%v requests=%d closes=%d", err, requests, closes)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				got, err := filtering.ReadWorkerResponse(&ch.response, binding)
				if point == "sequential" {
					if err != nil || got.Kind != "Compiled" || got.Manifest == nil || len(got.Manifest.Sources) != 2 ||
						requests != 2 || closes != 2 || out.String() != "ads.example.\t0\nads.example.\t1\n" {
						t.Fatalf("second source lost its budget: err=%v kind=%s requests=%d closes=%d", err, got.Kind, requests, closes)
					}
					return
				}
				if err != nil || got.Kind != "Rejected" || got.Manifest != nil || requests != 1 || closes != 1 ||
					out.Len() != 0 || point == "headers" && reads != 0 {
					t.Fatalf("err=%v kind=%s requests=%d reads=%d closes=%d output=%d", err, got.Kind, requests, reads, closes, out.Len())
				}
			})
		})
	}
}

// Use the actual HTTP transport, which detaches its connection context
// from the request. Intercept both network operations before any I/O.
func TestFeedTransportDeadline(t *testing.T) {
	for _, point := range []string{"lookup", "dial"} {
		t.Run(point, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				job, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
				defer cancel()
				start := time.Now()
				done := make(chan struct{})
				wait := func(ctx context.Context) {
					defer close(done)
					if until, ok := ctx.Deadline(); !ok || until.Sub(start) != time.Minute {
						t.Error("missing source deadline")
					}
					select {
					case <-ctx.Done():
					case <-time.After(2 * time.Minute):
						t.Error("connection operation outlived request")
					}
				}
				lookup := func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
					if point == "lookup" {
						wait(ctx)
					}
					return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
				}
				dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
					if point == "lookup" {
						t.Error("unexpected dial after lookup expiry")
						return nil, filtering.ErrInput
					}
					wait(ctx)
					return nil, ctx.Err()
				}
				factory := func(sourceCtx context.Context, host string) *http.Client {
					return newFeedClient(sourceCtx, host, lookup, dial)
				}
				source := filtering.EnrolledSource{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}
				m, err := prepareHTTPS(job, []filtering.EnrolledSource{source}, [filtering.MaxSources]io.Writer{io.Discard}, factory)
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("connection operation did not finish")
				}
				if err == nil || len(m.Sources)+len(m.Runs) != 0 || job.Err() != nil || time.Since(start) != time.Minute {
					t.Fatalf("source expiry: err=%v job=%v elapsed=%s", err, job.Err(), time.Since(start))
				}
			})
		})
	}
}

func TestFeedConnectionLifetime(t *testing.T) {
	for _, point := range []string{"lookup", "dial", "late-connection"} {
		for _, cause := range []string{"source", "transport"} {
			t.Run(point+"/"+cause, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					source, stopSource := context.WithCancel(t.Context())
					defer stopSource()
					transport, stopTransport := context.WithCancel(context.WithoutCancel(source))
					defer stopTransport()
					interrupt := func(ctx context.Context) {
						if cause == "source" {
							stopSource()
						} else {
							stopTransport()
						}
						select {
						case <-ctx.Done():
						case <-time.After(time.Second):
							t.Error("connection operation did not receive cancellation")
						}
					}
					lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
						if point == "lookup" {
							interrupt(ctx)
						}
						return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
					}
					var peer net.Conn
					dial := func(ctx context.Context, network, address string) (net.Conn, error) {
						if point == "lookup" {
							t.Fatal("started dial after canceled lookup")
						}
						interrupt(ctx)
						if point == "late-connection" {
							var conn net.Conn
							conn, peer = net.Pipe()
							return conn, nil
						}
						return nil, ctx.Err()
					}
					c := newFeedClient(source, "feeds.example", lookup, dial)
					conn, err := c.Transport.(*http.Transport).DialContext(transport, "tcp", "feeds.example:443")
					if conn != nil {
						defer conn.Close()
					}
					if peer != nil {
						defer peer.Close()
						peer.SetReadDeadline(time.Now().Add(time.Second))
						if _, e := peer.Read(make([]byte, 1)); e != io.EOF {
							t.Fatalf("late connection still open: %v", e)
						}
					}
					if conn != nil || !errors.Is(err, context.Canceled) {
						t.Fatalf("late result escaped: conn=%v err=%v", conn != nil, err)
					}
				})
			})
		}
	}
}

// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func TestFeedDestinationSelection(t *testing.T) {
	v4 := netip.MustParseAddr("8.8.8.8")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	answers := make([]netip.Addr, 33)
	for i := range answers {
		answers[i] = v4
	}
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
		want string
	}{
		{"IPv4 first", []netip.Addr{v4, v6}, "8.8.8.8:443"},
		{"IPv6 first", []netip.Addr{v6, v4}, "[2606:4700:4700::1111]:443"},
		{"maximum", answers[:32], "8.8.8.8:443"},
		{"oversized", answers, ""},
		{"empty", nil, ""},
		{"partial error", []netip.Addr{v4}, ""},
		{"invalid", []netip.Addr{v4, {}}, ""},
		{"mixed private", []netip.Addr{v6, netip.MustParseAddr("10.0.0.1")}, ""},
		{"mixed mapped", []netip.Addr{v4, netip.MustParseAddr("::ffff:8.8.8.8")}, ""},
		{"mixed zone", []netip.Addr{v4, v6.WithZone("lo0")}, ""},
		{"documentation first", []netip.Addr{netip.MustParseAddr("3fff::"), v6}, ""},
		{"documentation last", []netip.Addr{v4, netip.MustParseAddr("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff")}, ""},
		{"outside documentation", []netip.Addr{netip.MustParseAddr("3fff:1000::")}, "[3fff:1000::]:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups, dials := 0, 0
			lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
				lookups++
				if network != "ip" || host != "feeds.example." {
					t.Errorf("wrong lookup %q %q", network, host)
				}
				if tc.name == "partial error" {
					return tc.ips, context.DeadlineExceeded
				}
				return tc.ips, nil
			}
			stop := errors.New("intercepted dial")
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				dials++
				if network != "tcp" || address != tc.want {
					t.Errorf("unexpected dial %q %q", network, address)
				}
				return nil, stop
			}
			c := newFeedClient(t.Context(), "feeds.example", lookup, dial)
			_, err := c.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "feeds.example:443")
			if lookups != 1 || err == nil || tc.want == "" && dials != 0 || tc.want != "" && (dials != 1 || err != stop) {
				t.Fatalf("lookups=%d dials=%d err=%v", lookups, dials, err)
			}
		})
	}
}

func TestFeedDestinationRefusalBoundaries(t *testing.T) {
	for _, fault := range []string{"network", "host", "port", "job-before", "dial-before", "job-during", "dial-during"} {
		t.Run(fault, func(t *testing.T) {
			// The HTTP transport can detach the dial context from the job.
			job, stopJob := context.WithCancel(t.Context())
			defer stopJob()
			ctx, stopDial := context.WithCancel(t.Context())
			defer stopDial()
			network, address := "tcp", "feeds.example:443"
			switch fault {
			case "network":
				network = "udp"
			case "host":
				address = "other.example:443"
			case "port":
				address = "feeds.example:8443"
			case "job-before":
				stopJob()
			case "dial-before":
				stopDial()
			}
			lookups, dials := 0, 0
			lookup := func(context.Context, string, string) ([]netip.Addr, error) {
				lookups++
				if fault == "job-during" {
					stopJob()
				} else if fault == "dial-during" {
					stopDial()
				}
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			}
			dial := func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, errors.New("unexpected dial")
			}
			c := newFeedClient(job, "feeds.example", lookup, dial)
			_, err := c.Transport.(*http.Transport).DialContext(ctx, network, address)
			wantLookups := 0
			if strings.HasSuffix(fault, "-during") {
				wantLookups = 1
			}
			if err == nil || dials != 0 || lookups != wantLookups {
				t.Fatalf("lookups=%d dials=%d err=%v", lookups, dials, err)
			}
		})
	}
}

func TestFeedRedirectNeverReachesSecondDestination(t *testing.T) {
	for _, location := range []string{"/changed", "https://other.example/list", "https://127.0.0.1/list", "http://feeds.example/list"} {
		t.Run(location, func(t *testing.T) {
			source := filtering.EnrolledSource{Source: filtering.Source{ID: "one", Format: "domains"}, URL: "https://feeds.example/list"}
			body := &observedBody{Reader: strings.NewReader("ads.example\n")}
			requests := 0
			factory := func(sourceCtx context.Context, host string) *http.Client {
				c := feedClient(sourceCtx, host)
				// Keep the real redirect policy, but intercept all requests.
				c.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					requests++
					if requests != 1 || req.URL.String() != source.URL {
						t.Fatal("followed a feed redirect")
					}
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {location}}, Body: body, ContentLength: -1}, nil
				})
				return c
			}
			var out bytes.Buffer
			m, err := prepareHTTPS(t.Context(), []filtering.EnrolledSource{source}, [filtering.MaxSources]io.Writer{&out}, factory)
			if !errors.Is(err, filtering.ErrInput) || requests != 1 || body.closed != 1 || out.Len()+len(m.Runs)+len(m.Sources) != 0 {
				t.Fatalf("err=%v requests=%d closes=%d", err, requests, body.closed)
			}
		})
	}
}

func TestFeedPinnedDialPreservesTLSName(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "8.8.8.8:443" {
			return nil, errors.New("unexpected destination")
		}
		return client, nil
	}
	c := newFeedClient(ctx, "feeds.example", lookup, dial)
	defer c.CloseIdleConnections()
	transport := c.Transport.(*http.Transport)
	if transport.Proxy != nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("feed transport lost direct verified TLS")
	}
	// Observe the client hello only. No certificate, key or external endpoint.
	seen := make(chan string, 1)
	go func() {
		var name string
		conn := tls.Server(server, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = hello.ServerName
			return nil, errors.New("stop at client hello")
		}})
		_ = conn.HandshakeContext(ctx)
		seen <- name
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://feeds.example/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("incomplete TLS handshake accepted")
	}
	if name := <-seen; name != "feeds.example" {
		t.Fatalf("TLS name %q", name)
	}
}

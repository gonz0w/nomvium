// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"), // RFC 9637 documentation space
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

func publicAddress(a netip.Addr) bool {
	if !a.IsValid() || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func feedClient(job context.Context, host string) *http.Client {
	// A temporary failure for either address family must not silently turn
	// a dual-stack lookup into a partial answer for this feed.
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	d := net.Dialer{Timeout: 10 * time.Second}
	return newFeedClient(job, host, resolver.LookupNetIP, d.DialContext)
}

func newFeedClient(job context.Context, host string,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) *http.Client {
	t := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxConnsPerHost: 1,
		MaxResponseHeaderBytes: 16384, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != net.JoinHostPort(host, "443") {
			return nil, filtering.ErrInput
		}
		// Transport can detach its dial context from request cancellation.
		// Check both lifetimes before DNS and again before starting TCP.
		if err := job.Err(); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Root only the DNS lookup. The URL and TLS name stay unchanged.
		ips, e := lookup(ctx, "ip", host+".")
		if e != nil || len(ips) == 0 || len(ips) > 32 {
			return nil, filtering.ErrInput
		}
		// Validate the complete answer, then dial that pinned address directly;
		// TLS still verifies the original enrolled hostname. No proxy or relookup.
		for _, ip := range ips {
			if !publicAddress(ip) {
				return nil, filtering.ErrInput
			}
		}
		if err := job.Err(); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return dial(ctx, "tcp", net.JoinHostPort(ips[0].String(), "443"))
	}
	return &http.Client{Transport: t, Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return filtering.ErrInput }}
}

type lazyFeed struct {
	ctx            context.Context
	source         filtering.EnrolledSource
	client         *http.Client
	response       *http.Response
	remaining      int64
	opened, closed bool
	closeErr       error
}

func (f *lazyFeed) close() error {
	if f.closed {
		return f.closeErr
	}
	f.closed = true
	if f.response != nil {
		f.closeErr = f.response.Body.Close()
		f.response = nil
	}
	f.client.CloseIdleConnections()
	return f.closeErr
}

// Go exposes declared trailer keys before the first read, but can also
// populate a previously nil map at EOF. Neither may redefine the feed's
// encoding, range or message framing. Unrelated trailers are ignored.
func invalidFeedTrailers(trailer http.Header) bool {
	for key := range trailer {
		switch http.CanonicalHeaderKey(key) {
		case "Content-Encoding", "Content-Range", "Content-Length", "Transfer-Encoding", "Trailer":
			return true
		}
	}
	return false
}

func (f *lazyFeed) Read(p []byte) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	if f.closed {
		if f.closeErr != nil {
			return 0, f.closeErr
		}
		return 0, io.EOF
	}
	if !f.opened {
		f.opened = true
		req, e := http.NewRequestWithContext(f.ctx, http.MethodGet, f.source.URL, nil)
		if e != nil {
			return 0, filtering.ErrInput
		}
		req.Header.Set("Accept-Encoding", "identity")
		resp, e := f.client.Do(req)
		if e != nil {
			return 0, filtering.ErrInput
		}
		f.response = resp
		if resp.StatusCode != http.StatusOK || resp.Uncompressed || invalidFeedTrailers(resp.Trailer) ||
			resp.ContentLength < -1 || resp.ContentLength > filtering.MaxSourceBytes {
			return 0, filtering.ErrInput
		}
		codings := resp.Header.Values("Content-Encoding")
		if len(resp.Header.Values("Content-Range")) != 0 ||
			len(codings) > 1 || len(codings) == 1 && codings[0] != "" && codings[0] != "identity" {
			return 0, filtering.ErrInput
		}
		f.remaining = resp.ContentLength
	}
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	n, e := f.response.Body.Read(p)
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	if e != nil && e != io.EOF {
		return 0, e
	}
	if f.remaining >= 0 {
		if int64(n) > f.remaining {
			return 0, filtering.ErrInput
		}
		f.remaining -= int64(n)
	}
	if e == io.EOF {
		if f.remaining > 0 || invalidFeedTrailers(f.response.Trailer) {
			return 0, filtering.ErrInput
		}
		if f.close() != nil {
			// Even io.EOF from Close is a failure. Stop before the next
			// source. Deferred cleanup preserves the original close error.
			return 0, filtering.ErrInput
		}
	}
	return n, e
}

type feedOutput struct {
	ctx    context.Context
	writer io.Writer
}

func (w feedOutput) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.writer.Write(p)
}

// PrepareHTTPS is the production F ingestion path. It opens at most one feed
// connection at a time, never logs URLs or error bodies, and uses ordinary TLS
// hostname/chain verification. Caller owns P's fixed output endpoints and total
// job deadline. This is not reachable from an installed/admitted service yet.
func PrepareHTTPS(ctx context.Context, sources []filtering.EnrolledSource, endpoints [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
	return prepareHTTPS(ctx, sources, endpoints, func(host string) *http.Client {
		return feedClient(ctx, host)
	})
}
func prepareHTTPS(ctx context.Context, sources []filtering.EnrolledSource, endpoints [filtering.MaxSources]io.Writer, newClient func(string) *http.Client) (result filtering.Manifest, err error) {
	if ctx == nil || len(sources) < 1 || len(sources) > filtering.MaxSources {
		return filtering.Manifest{}, filtering.ErrInput
	}
	feeds := make([]*lazyFeed, 0, len(sources))
	inputs := make([]filtering.Input, 0, len(sources))
	defer func() {
		for _, f := range feeds {
			if e := f.close(); e != nil {
				result = filtering.Manifest{}
				err = e
			}
		}
		// Include cancellation during the final write or body cleanup. HTTP
		// request cancellation alone does not cover buffered parsing/run output.
		if err == nil && ctx.Err() != nil {
			result = filtering.Manifest{}
			err = ctx.Err()
		}
	}()
	for _, s := range sources {
		host, e := filtering.EnrollmentHost(s)
		if e != nil {
			return filtering.Manifest{}, e
		}
		f := &lazyFeed{ctx: ctx, source: s, client: newClient(strings.TrimSuffix(host, "."))}
		feeds = append(feeds, f)
		inputs = append(inputs, filtering.Input{Source: s.Source, Reader: f})
	}
	for i, endpoint := range endpoints {
		if endpoint != nil {
			endpoints[i] = feedOutput{ctx, endpoint}
		}
	}
	return filtering.Prepare(inputs, endpoints)
}

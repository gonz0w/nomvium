// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/feedfetch"
	"github.com/gonz0w/nomvium/internal/filtering"
)

type resolverOptions struct {
	binary    string
	port      int
	recursive bool
	edits     map[string]string
	feeds     []filtering.EnrolledSource
	interval  time.Duration
	origin    int
	marker    string
}

func (r *resolverOptions) flags(fs *flag.FlagSet) {
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: filter-preview serve -unbound /absolute/path/to/unbound [options]\nLocal demonstration zone by default. Only -recursive permits internet recursion.")
		fs.PrintDefaults()
	}
	fs.StringVar(&r.binary, "unbound", "", "absolute path to a trusted Unbound executable with RPZ")
	fs.IntVar(&r.port, "port", 15553, "loopback UDP and TCP port (1024-65535)")
	fs.BoolVar(&r.recursive, "recursive", false, "use public DNS recursion instead of the isolated demo root (requires a supplied list)")
	fs.DurationVar(&r.interval, "refresh", 24*time.Hour, "refresh period (minimum 24h for HTTPS, 5s for local files)")
	for _, format := range []string{"domains", "hosts"} {
		fs.Func(format+"-url", "daily HTTPS list ID=URL (requires -recursive)", func(value string) error {
			id, url, _ := strings.Cut(value, "=")
			r.feeds = append(r.feeds, filtering.EnrolledSource{Source: filtering.Source{ID: id, Format: format}, URL: url})
			return nil
		})
	}
	r.edits = make(map[string]string)
	for _, action := range []string{"block", "except"} {
		fs.Func(action, "exact domain for this run (repeatable)", func(s string) error {
			name, err := filtering.Name(s)
			if err != nil || len(r.edits) >= 1024 || r.edits[name] != "" {
				return errors.New("expected a unique domain, maximum 1024 edits")
			}
			r.edits[name] = action
			return nil
		})
	}
}

// All paths in the resolver configuration are constants relative to
// a private working directory. No supplied name or file path is a directive.
const serverConfig = `server:
    interface: 127.0.0.1
    port: %d
    access-control: 127.0.0.1/32 allow
    access-control: 0.0.0.0/0 refuse
    username: ""
    directory: "."
    chroot: ""
    pidfile: ""
    use-syslog: no
    verbosity: 0
    logfile: ""
    do-daemonize: no
    so-reuseport: no
    num-threads: 1
    do-ip6: no
    module-config: "respip validator iterator"
    # Keep one alias per network reply so RPZ sees every chased name.
    iter-scrub-cname: 0
    serve-expired: no
    log-queries: no
    log-replies: no
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    val-permissive-mode: no
`
const rpzConfig = `rpz:
    name: "nomvium-rpz."
    zonefile: "active/filter.rpz"
    rpz-log: no
`

// Static KSK-2024 trust anchor for this development command only.
// Recheck against IANA before use across a root rollover.
const recursionConfig = `    trust-anchor: ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 127.0.0.0/8
    private-address: 169.254.0.0/16
    private-address: fc00::/7
    private-address: fe80::/10
    private-address: ::1/128
`

// In-process auth-zone answers bypass network scrubbing. Keep the demo
// authority on its own loopback port and disable public fallback on both sides.
const demoForward = `    do-not-query-localhost: no
forward-zone:
    name: "."
    forward-addr: 127.0.0.1@%d
    forward-first: no
`

const isolatedConfig = `    do-not-query-address: 0.0.0.0/0
    do-not-query-address: ::/0
auth-zone:
    name: "."
    zonefile: "root.zone"
    for-downstream: no
    for-upstream: yes
    fallback-enabled: no
`

const demoRoot = `$ORIGIN .
$TTL 60
@ IN SOA ns.example. hostmaster.example. ( 1 60 60 86400 60 )
@ IN NS ns.example.
ns.example. IN A 192.0.2.53
news.example. IN A 192.0.2.10
news.example. IN AAAA 2001:db8::10
ads.example. IN A 192.0.2.11
pixel.example. IN A 192.0.2.12
beacon.example. IN A 192.0.2.13
alias.example. IN CNAME ads.example.
chain.example. IN CNAME alias.example.
safe.example. IN CNAME news.example.
ads.example. IN AAAA 2001:db8::11
`

func (r resolverOptions) stage(dir string, p *preview) error {
	if r.port < 1024 || r.port > 65535 {
		return errors.New("use a loopback port from 1024 through 65535")
	}
	f, err := os.OpenFile(filepath.Join(dir, "filter.rpz"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = p.compileTo(r.edits, f)
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	if p.candidate.Records == 0 {
		return errors.New("no active blocks, refusing unfiltered startup")
	}
	config := fmt.Sprintf(serverConfig, r.port)
	config += fmt.Sprintf(`    local-zone: "nomvium.home.arpa." static
    local-data: 'generation.nomvium.home.arpa. 0 IN TXT "%s"'
`, r.marker)
	if r.recursive {
		config += recursionConfig
	} else {
		config += fmt.Sprintf(demoForward, r.origin)
	}
	return os.WriteFile(filepath.Join(dir, "resolver.conf"), []byte(config+rpzConfig), 0600)
}

func (r *resolverOptions) demoAuthority(dir string) error {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	r.origin = l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		return err
	}
	if r.origin == r.port {
		return errors.New("demo origin port collision")
	}
	if err := os.WriteFile(filepath.Join(dir, "root.zone"), []byte(demoRoot), 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "origin.conf"), []byte(fmt.Sprintf(serverConfig, r.origin)+isolatedConfig), 0600)
}

func serve(args []string, out, stderr io.Writer) (err error) {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return errors.New("run as an ordinary unprivileged user")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var r resolverOptions
	p, names, demo, err := load(args, stderr, &r)
	if err != nil {
		return err
	}
	if len(names) != 0 || !filepath.IsAbs(r.binary) || r.port < 1024 || r.port > 65535 {
		return errors.New("serve needs -unbound /absolute/path/to/unbound, port 1024-65535 and no positional names")
	}
	if r.recursive && demo {
		return errors.New("public recursion requires a supplied list")
	}
	if len(r.feeds) > 0 {
		if err := r.download(ctx, p, feedfetch.PrepareHTTPS); err != nil {
			return err
		}
	}
	dir, err := os.MkdirTemp("", "nomvium-resolver-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	if !r.recursive {
		if err := r.demoAuthority(dir); err != nil {
			return err
		}
	}
	return r.supervise(ctx, dir, args, p, demo, out, stderr)
}

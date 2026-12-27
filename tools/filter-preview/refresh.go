// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/feedfetch"
	"github.com/gonz0w/nomvium/internal/filtering"
)

type fetchLists func(context.Context, []filtering.EnrolledSource, [filtering.MaxSources]io.Writer) (filtering.Manifest, error)

func (r resolverOptions) download(ctx context.Context, p *preview, fetch fetchLists) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	var sinks [filtering.MaxSources]io.Writer
	for i := range sinks {
		sinks[i] = &p.runs[i]
	}
	m, err := fetch(ctx, r.feeds, sinks)
	if err != nil {
		return errors.New("HTTPS list retrieval or validation failed")
	}
	p.manifest = m
	return nil
}

// A fresh directory contains both inputs. Never edit the files read by a
// running daemon. Switch one relative link only after all sources compile.
type snapshot struct {
	dir, marker, digest string
	blocks              uint64
}

func (r resolverOptions) prepareSnapshot(root string, p *preview) (snapshot, error) {
	dir, err := os.MkdirTemp(root, "policy-")
	if err != nil {
		return snapshot{}, err
	}
	r.marker = rand.Text()
	if err := r.stage(dir, p); err != nil {
		return snapshot{}, errors.Join(err, os.RemoveAll(dir))
	}
	return snapshot{dir, r.marker, p.candidate.RPZ.SHA256, p.candidate.Records}, nil
}

func (s snapshot) selectPolicy(root string) error {
	next := filepath.Join(root, "next")
	if err := os.Symlink(filepath.Base(s.dir), next); err != nil {
		return err
	}
	return os.Rename(next, filepath.Join(root, "active"))
}

// A freshly generated TXT value confirms the new configuration is answering.
// This is a reload check, not proof of every RPZ rule or native settlement.
func (r resolverOptions) waitFor(ctx context.Context, s snapshot) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(r.port))
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp4", addr)
	}}
	for {
		values, err := resolver.LookupTXT(ctx, "generation.nomvium.home.arpa.")
		if err == nil && len(values) == 1 && values[0] == s.marker {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("resolver generation unconfirmed: %w", context.Cause(ctx))
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (r resolverOptions) refresh(ctx context.Context, root string, args []string) (snapshot, error) {
	var options resolverOptions
	p, _, _, err := load(args, io.Discard, &options)
	if err != nil {
		return snapshot{}, err
	}
	if len(options.feeds) > 0 {
		if err := options.download(ctx, p, feedfetch.PrepareHTTPS); err != nil {
			return snapshot{}, err
		}
	}
	options.origin = r.origin
	return options.prepareSnapshot(root, p)
}

func (r resolverOptions) supervise(parent context.Context, root string, args []string, p *preview, demo bool, out, stderr io.Writer) (err error) {
	active, err := r.prepareSnapshot(root, p)
	if err != nil {
		return err
	}
	if err := active.selectPolicy(root); err != nil {
		return err
	}
	ctx, stop := context.WithCancelCause(parent)
	var children sync.WaitGroup
	defer func() {
		stop(nil)
		children.Wait()
		if parent.Err() != nil && errors.Is(err, context.Canceled) {
			err = nil
		}
	}()
	start := func(config string) (*os.Process, error) {
		cmd := exec.CommandContext(ctx, r.binary, "-d", "-c", config)
		cmd.Dir = root
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		cmd.Stderr = stderr
		cmd.Stdout = out
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 3 * time.Second
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		children.Go(func() {
			err := cmd.Wait()
			if err == nil {
				err = errors.New("unexpected shutdown")
			}
			stop(fmt.Errorf("%s exited: %w", config, err))
		})
		return cmd.Process, nil
	}
	mode := "public recursion with static DNSSEC trust"
	if !r.recursive {
		mode = "isolated demo root"
		if _, err := start("origin.conf"); err != nil {
			return err
		}
	}
	server, err := start("active/resolver.conf")
	if err != nil {
		return err
	}
	if err := r.waitFor(ctx, active); err != nil {
		return err
	}
	fmt.Fprintf(out, "Listening on 127.0.0.1:%d · %s · %d exact blocks · Ctrl-C to stop\n", r.port, mode, active.blocks)
	if demo {
		<-ctx.Done()
		return context.Cause(ctx)
	}
	for {
		due := time.Now().Add(r.interval)
		fmt.Fprintf(out, "Next list check %s\n", due.Format(time.RFC3339))
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(time.Until(due)):
		}
		next, err := r.refresh(ctx, root, args)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err != nil {
			fmt.Fprintln(stderr, "List refresh rejected. Keeping the last working policy.", err)
			continue
		}
		if next.digest == active.digest {
			if err := os.RemoveAll(next.dir); err != nil {
				return err
			}
			fmt.Fprintln(out, "List check passed. Rules unchanged.")
			continue
		}
		if err := next.selectPolicy(root); err != nil {
			return err
		}
		if err := server.Signal(syscall.SIGHUP); err != nil {
			return err
		}
		if err := r.waitFor(ctx, next); err != nil {
			return err
		}
		if err := os.RemoveAll(active.dir); err != nil {
			return err
		}
		active = next
		fmt.Fprintf(out, "Reloaded %d exact blocks at %s\n", active.blocks, time.Now().Format(time.RFC3339))
	}
}

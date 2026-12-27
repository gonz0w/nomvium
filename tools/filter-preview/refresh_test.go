// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func TestFeedOptions(t *testing.T) {
	const url = "ads=https://lists.example/list.txt"
	for _, args := range [][]string{
		{"-domains-url", url},
		{"-recursive", "-domains-url", url, "-refresh", "23h"},
		{"-refresh", "4s"},
		{"-recursive", "-domains-url", url, "-hosts-url", url},
		{"-recursive", "-domains-url", "id=http://lists.example/list"},
		{"-recursive", "-hosts-url", "id=https://lists.example/list?query"},
		{"-recursive", "-domains-url", url, "-domains", "test=main.go"},
	} {
		if _, _, _, err := load(args, io.Discard, new(resolverOptions)); err == nil {
			t.Fatal(args)
		}
	}
	var r resolverOptions
	p, _, demo, err := load([]string{"-recursive", "-domains-url", url, "-hosts-url", "extra=https://other.example/hosts", "-except", "pixel.example", "-protect", "gateway.example"}, io.Discard, &r)
	if err != nil || demo || r.interval != 24*time.Hour {
		t.Fatal(err)
	}
	// Intercept the network boundary, keeping the real feed parser and compiler.
	err = r.download(t.Context(), p, func(ctx context.Context, s []filtering.EnrolledSource, out [filtering.MaxSources]io.Writer) (filtering.Manifest, error) {
		if _, ok := ctx.Deadline(); !ok || len(s) != 2 || s[0].Source.ID != "ads" || s[1].Source.Format != "hosts" {
			t.Fatal(s)
		}
		return filtering.Prepare([]filtering.Input{
			{Source: s[0].Source, Reader: strings.NewReader("ads.example\npixel.example\ngateway.example\n")},
			{Source: s[1].Source, Reader: strings.NewReader("0.0.0.0 tracker.example pixel.example\n")},
		}, out)
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := r.prepareSnapshot(t.TempDir(), p)
	if err != nil || snap.blocks != 2 {
		t.Fatal(snap, err)
	}
	b, err := os.ReadFile(filepath.Join(snap.dir, "filter.rpz"))
	if err != nil || !strings.HasSuffix(string(b), "ads.example CNAME .\ntracker.example CNAME .\n") {
		t.Fatal(string(b), err)
	}
}

func TestRefreshKeepsGoodPolicy(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "domains")
	args := []string{"-domains", "local=" + file, "-except", "pixel.example", "-block", "manual.example"}
	r := resolverOptions{origin: 15554}
	update := func(body string) (snapshot, error) {
		t.Helper()
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return r.refresh(t.Context(), root, args)
	}
	previous, err := update("ads.example\npixel.example\n")
	if err != nil || previous.blocks != 2 {
		t.Fatal(previous, err)
	}
	if err := previous.selectPolicy(root); err != nil {
		t.Fatal(err)
	}
	same, err := update("ADS.example\n")
	if err != nil || same.digest != previous.digest {
		t.Fatal(same, err)
	}
	for _, body := range []string{"", "news.example\n*.invalid\n", "name.rpz-ip\n"} {
		if _, err := update(body); err == nil {
			t.Fatal("accepted", body)
		}
	}
	next, err := update("news.example\npixel.example\n")
	if err != nil || next.blocks != 2 || next.digest == previous.digest {
		t.Fatal(next, err)
	}
	check := func(want string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, "active", "filter.rpz"))
		if err != nil || !strings.Contains(string(b), want+" CNAME .\n") || !strings.Contains(string(b), "manual.example CNAME .\n") || strings.Contains(string(b), "pixel.example") {
			t.Fatal(string(b), err)
		}
	}
	check("ads.example")
	if err := next.selectPolicy(root); err != nil {
		t.Fatal(err)
	}
	check("news.example")
}

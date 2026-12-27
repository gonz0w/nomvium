// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolverPolicy(t *testing.T) {
	var r resolverOptions
	p, _, _, err := load([]string{"-block", "Alias.Example.", "-except", "pixel.example"}, io.Discard, &r)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r.origin = 15554
	if err := r.stage(dir, p); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("expected private %s: %v", name, err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rules := read("filter.rpz")
	if fmt.Sprintf("%x", sha256.Sum256([]byte(rules))) != p.candidate.RPZ.SHA256 ||
		!strings.HasSuffix(rules, "ads.example CNAME .\nalias.example CNAME .\nbeacon.example CNAME .\n") || p.candidate.Records != 3 {
		t.Fatal(rules)
	}
	config := read("resolver.conf")
	for _, want := range []string{"interface: 127.0.0.1\n", "port: 15553\n", "iter-scrub-cname: 0", "forward-addr: 127.0.0.1@15554", "forward-first: no", rpzConfig} {
		if !strings.Contains(config, want) {
			t.Error("missing", want)
		}
	}
	if strings.Contains(config, "auth-zone:") || !strings.Contains(isolatedConfig, "fallback-enabled: no") || !strings.Contains(isolatedConfig, "do-not-query-address: 0.0.0.0/0") || strings.Contains(config, "trust-anchor:") {
		t.Fatal(config)
	}
	dir = t.TempDir()
	r.recursive = true
	if err := r.stage(dir, p); err != nil {
		t.Fatal(err)
	}
	config = read("resolver.conf")
	if !strings.Contains(config, "iter-scrub-cname: 0") || strings.Contains(config, "forward-zone:") || !strings.Contains(config, "trust-anchor:") || strings.Contains(config, "auth-zone:") || !strings.Contains(config, rpzConfig) {
		t.Fatal(config)
	}
}

func TestResolverRefusals(t *testing.T) {
	for _, args := range [][]string{{"-except", "Ads.Example.", "-block", "ads.example"}, {"-block", "*.example"}} {
		if _, _, _, err := load(args, io.Discard, new(resolverOptions)); err == nil {
			t.Fatal(args)
		}
	}
	var r resolverOptions
	p, _, _, err := load([]string{"-except", "ads.example", "-except", "pixel.example", "-except", "beacon.example"}, io.Discard, &r)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{53, 65536, 15553} {
		r.port = port
		dir := t.TempDir()
		if err := r.stage(dir, p); err == nil {
			t.Fatal(port)
		}
		if _, err := os.Stat(filepath.Join(dir, "resolver.conf")); !os.IsNotExist(err) {
			t.Fatal("wrote a runnable config")
		}
	}
}

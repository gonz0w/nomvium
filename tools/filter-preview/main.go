// SPDX-License-Identifier: BSD-3-Clause
// Command filter-preview explains local lists or runs an isolated foreground resolver.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const help = `Enter a domain or try these commands
  check NAME [TARGET ...]   Inspect each name in a supplied alias path
  except NAME               Suppress an exact list rule
  block NAME                Try a manual block
  remove NAME               Restore the list decision for this name
  rules                     Show manual rules
  reset                     Clear manual rules
  lists                     Show source counts and fingerprints
  help                      Show these commands
  quit                      Discard the preview and exit`

func (p *preview) command(line string) (string, error) {
	args := strings.Fields(line)
	if len(args) == 0 {
		return "", nil
	}
	switch args[0] {
	case "check":
		return p.check(args[1:])
	case "block", "except", "remove":
		if len(args) != 2 {
			return "", errors.New("supply exactly one domain")
		}
		name, err := filtering.Name(args[1])
		if err != nil {
			return "", errors.New("invalid domain")
		}
		if err := p.edit(args[0], name); err != nil {
			return "", err
		}
		return p.check([]string{name})
	}
	if len(args) != 1 {
		return "", errors.New("use help for commands")
	}
	var b strings.Builder
	switch args[0] {
	case "help":
		return help + "\n", nil
	case "reset":
		if err := p.edit("reset", ""); err != nil {
			return "", err
		}
		return "Manual rules cleared.\n", nil
	case "rules":
		if len(p.edits) == 0 {
			return "No manual rules.\n", nil
		}
		for _, name := range slices.Sorted(maps.Keys(p.edits)) {
			fmt.Fprintf(&b, "%s  %s\n", p.edits[name], name)
		}
	case "lists":
		for _, r := range p.manifest.Sources {
			fmt.Fprintf(&b, "%s  %s  %d names  %d bytes  sha256 %s\n", r.Source.ID, r.Source.Format, r.Names, r.Bytes, r.SHA256)
		}
		fmt.Fprintf(&b, "Preview %d  %d active blocks  catalog sha256 %s\n", p.candidate.Generation, p.candidate.Records, p.candidate.Catalog.SHA256)
	default:
		return p.check(args)
	}
	return b.String(), nil
}

func load(args []string, stderr io.Writer, resolver *resolverOptions) (*preview, []string, bool, error) {
	fs := flag.NewFlagSet("filter-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: filter-preview [options] [NAME [TARGET ...]]\nWithout lists, use the built-in demo. Without names, start a session.")
		fs.PrintDefaults()
	}
	if resolver != nil {
		resolver.flags(fs)
	}
	var inputs []filtering.Input
	var policy filtering.Policy
	for _, format := range []string{"domains", "hosts"} {
		fs.Func(format, "local list ID=FILE (repeat for multiple lists)", func(value string) error {
			id, path, ok := strings.Cut(value, "=")
			if !ok || id == "" || path == "" || len(inputs) >= filtering.MaxSources {
				return errors.New("expected ID=FILE, maximum eight lists")
			}
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() || info.Size() > filtering.MaxSourceBytes {
				return errors.New("expected a readable regular file up to 16 MiB")
			}
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				return errors.New("cannot open list")
			}
			opened, err := f.Stat()
			if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
				f.Close()
				return errors.New("list changed while opening")
			}
			inputs = append(inputs, filtering.Input{Source: filtering.Source{ID: id, Format: format}, Reader: f})
			return nil
		})
	}
	defer func() {
		for _, in := range inputs {
			if f, ok := in.Reader.(*os.File); ok {
				f.Close()
			}
		}
	}()
	for option, list := range map[string]*[]string{"protect": &policy.ProtectedNames, "zone": &policy.ProtectedSuffixes} {
		fs.Func(option, "protect an exact name (-protect) or a zone and descendants (-zone)", func(raw string) error {
			name, err := filtering.Name(raw)
			if err != nil || len(*list) >= 256 {
				return errors.New("expected a domain, maximum 256 protections per kind")
			}
			*list = append(*list, name)
			return nil
		})
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, false, err
	}
	if resolver != nil && (resolver.interval < 5*time.Second || (len(resolver.feeds) > 0 && resolver.interval < 24*time.Hour)) {
		return nil, nil, false, errors.New("refresh minimum is 5s for files and 24h for HTTPS")
	}
	if resolver != nil && len(resolver.feeds) > 0 {
		if len(inputs) != 0 || !resolver.recursive || len(resolver.feeds) > filtering.MaxSources {
			return nil, nil, false, errors.New("use up to eight HTTPS feeds with -recursive and no local lists")
		}
		seen := make(map[string]bool)
		for _, feed := range resolver.feeds {
			if _, err := filtering.EnrollmentHost(feed); err != nil || seen[feed.Source.ID] {
				return nil, nil, false, errors.New("expected unique ID=public HTTPS URL without credentials, query or fragment")
			}
			seen[feed.Source.ID] = true
			policy.Sources = append(policy.Sources, feed.Source)
		}
		return &preview{policy: policy}, fs.Args(), false, nil
	}
	demo := len(inputs) == 0
	if demo {
		inputs = []filtering.Input{
			{Source: filtering.Source{ID: "ads", Format: "domains"}, Reader: strings.NewReader("ads.example\npixel.example\nprinter.home.arpa\n")},
			{Source: filtering.Source{ID: "tracking", Format: "hosts"}, Reader: strings.NewReader("0.0.0.0 pixel.example beacon.example\n")},
		}
	}
	p, err := prepare(inputs, policy)
	return p, fs.Args(), demo, err
}

func run(args []string, in io.Reader, out, stderr io.Writer, interactive bool) error {
	if len(args) > 0 && args[0] == "serve" {
		return serve(args[1:], out, stderr)
	}
	p, names, demo, err := load(args, stderr, nil)
	if err != nil {
		return err
	}
	label := "Local lists"
	if demo {
		label = "DEMO · synthetic lists"
	}
	fmt.Fprintf(out, "Nomvium filter preview   |   %s   |   %d active blocks\n", label, p.candidate.Records)
	fmt.Fprintln(out, "Offline only. PASS means no exact block. No DNS lookup, publication or saved edits.")
	if len(names) > 0 {
		text, err := p.check(names)
		if err != nil {
			return err
		}
		_, err = io.WriteString(out, text)
		return err
	}
	if interactive {
		fmt.Fprintln(out, help)
		if demo {
			fmt.Fprintln(out, "\nTry pixel.example, then except pixel.example, then remove pixel.example.")
			fmt.Fprintln(out, "Use -domains ID=FILE or -hosts ID=FILE at startup for your own lists.")
		}
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 8192), 8192)
	for {
		if interactive {
			fmt.Fprintf(out, "\n[preview %d · %d blocks] > ", p.candidate.Generation, p.candidate.Records)
		}
		if !scanner.Scan() {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "quit" {
			break
		}
		text, err := p.command(line)
		if err != nil {
			if !interactive {
				return err
			}
			fmt.Fprintln(stderr, err)
			continue
		}
		if _, err := io.WriteString(out, text); err != nil {
			return err
		}
	}
	if scanner.Err() != nil {
		return errors.New("input failed or command too long")
	}
	return nil
}

func main() {
	info, err := os.Stdin.Stat()
	interactive := err == nil && info.Mode()&os.ModeCharDevice != 0
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, interactive); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

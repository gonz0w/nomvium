// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Keep the bounded sort runs in memory. An edit builds a replacement
// catalog from the same snapshot. Never open installed publisher state.
type preview struct {
	policy    filtering.Policy
	manifest  filtering.Manifest
	runs      [filtering.MaxSources]bytes.Buffer
	edits     map[string]string
	catalog   []byte
	candidate filtering.Candidate
}

func prepare(inputs []filtering.Input, policy filtering.Policy) (*preview, error) {
	p := &preview{policy: policy}
	var sinks [filtering.MaxSources]io.Writer
	for i := range sinks {
		sinks[i] = &p.runs[i]
	}
	for _, input := range inputs {
		p.policy.Sources = append(p.policy.Sources, input.Source)
	}
	m, err := filtering.Prepare(inputs, sinks)
	if err != nil {
		return nil, fmt.Errorf("cannot read complete lists (check format, IDs and limits): %w", err)
	}
	p.manifest = m
	if err := p.compile(map[string]string{}); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *preview) compile(edits map[string]string) error {
	return p.compileTo(edits, io.Discard)
}

func (p *preview) compileTo(edits map[string]string, rpz io.Writer) error {
	if len(edits) > 1024 {
		return errors.New("preview supports up to 1024 manual rules")
	}
	var manual strings.Builder
	for _, name := range slices.Sorted(maps.Keys(edits)) {
		fmt.Fprintf(&manual, "%s\t%s\n", name, edits[name])
	}
	var runs []io.Reader
	for i := range p.manifest.Runs {
		runs = append(runs, bytes.NewReader(p.runs[i].Bytes()))
	}
	var catalog bytes.Buffer
	candidate, err := filtering.Compile(p.policy, p.manifest, runs, strings.NewReader(manual.String()), &catalog, rpz, p.candidate.Generation+1)
	if err != nil {
		return fmt.Errorf("cannot compile preview: %w", err)
	}
	p.edits, p.candidate, p.catalog = edits, candidate, catalog.Bytes()
	return nil
}

func (p *preview) edit(action, name string) error {
	next := maps.Clone(p.edits)
	switch action {
	case "reset":
		clear(next)
	case "remove":
		if _, ok := next[name]; !ok {
			return errors.New("no manual rule to remove (use except to override a list)")
		}
		delete(next, name)
	case "except", "block":
		next[name] = action
	default:
		return errors.New("unknown edit")
	}
	return p.compile(next)
}

// Match an entire canonical catalog field. A manual exception retains
// all contributing list bits even when it suppresses the trigger.
func (p *preview) explain(name string) (string, bool, error) {
	_, tail, found := bytes.Cut(p.catalog, []byte("\n"+name+"\t"))
	if !found {
		return "no exact rule", false, nil
	}
	row, _, ok := bytes.Cut(tail, []byte("\n"))
	bits, flag, fields := strings.Cut(string(row), "\t")
	mask, err := strconv.ParseUint(bits, 16, 8)
	if !ok || !fields || len(bits) != 2 || err != nil || mask>>len(p.policy.Sources) != 0 {
		return "", false, errors.New("invalid compiler catalog")
	}
	var sources []string
	for i, s := range p.policy.Sources {
		if mask&(1<<i) != 0 {
			sources = append(sources, s.ID)
		}
	}
	reason := map[string]string{"feed": "list match", "manual": "manual block", "except": "manual exception", "protected": "protected name"}[flag]
	if reason == "" {
		return "", false, errors.New("unknown compiler decision")
	}
	if len(sources) > 0 {
		reason += " [" + strings.Join(sources, ", ") + "]"
	}
	return reason, flag == "feed" || flag == "manual", nil
}

func (p *preview) check(names []string) (string, error) {
	if len(names) == 0 || len(names) > 16 {
		return "", errors.New("supply 1 to 16 names in lookup order")
	}
	var result strings.Builder
	firstBlock := ""
	for _, raw := range names {
		name, err := filtering.Name(raw)
		if err != nil {
			return "", errors.New("enter a DNS name such as ads.example, without a URL or wildcard")
		}
		reason, blocked, err := p.explain(name)
		if err != nil {
			return "", err
		}
		verdict := "PASS "
		if blocked {
			verdict = "BLOCK"
			if firstBlock == "" {
				firstBlock = name
			}
		}
		fmt.Fprintf(&result, "%s  %s  %s\n", verdict, name, reason)
	}
	if len(names) > 1 {
		if firstBlock != "" {
			fmt.Fprintf(&result, "Path blocked at %s\n", firstBlock)
		} else {
			result.WriteString("No block on supplied path.\n")
		}
	}
	return result.String(), nil
}

// SPDX-License-Identifier: BSD-3-Clause
// Offline development analyzer for the M1 collector pilot record layout.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

var campaign = []intervalSpec{
	{"pair1_without", armSlots}, {"pair1_with", armSlots},
	{"pair2_with", armSlots}, {"pair2_without", armSlots},
	{"pair3_without", armSlots}, {"pair3_with", armSlots},
	{"soak", soakSlots},
}

var baselineArms = campaign[:len(campaign)-1]

type comparison struct {
	Without         *uint32 `json:"without_p95_us"`
	With            *uint32 `json:"with_p95_us"`
	BothWithin20ms  *bool   `json:"both_within_20ms"`
	Within10Percent *bool   `json:"within_10_percent_regression"`
}

func compare(without, with groups) map[string]comparison {
	out := make(map[string]comparison)
	for _, name := range groupNames {
		a, b := without[name].Latency, with[name].Latency
		var c comparison
		if a != nil {
			c.Without = &a.P95
		}
		if b != nil {
			c.With = &b.P95
		}
		if a != nil && b != nil {
			absolute := a.P95 <= 20_000 && b.P95 <= 20_000
			c.BothWithin20ms = &absolute
			if a.P95 > 0 {
				relative := uint64(b.P95)*10 <= uint64(a.P95)*11
				c.Within10Percent = &relative
			}
		}
		out[name] = c
	}
	return out
}

func runIntervals(specs []intervalSpec, sources []chunkSource, mode string, questions *questionSchedule, manifest *captureManifest, out io.Writer) error {
	paired := mode == "baselines" || mode == "campaign"
	emit := json.NewEncoder(out).Encode
	m := newMetrics()
	var firstArm groups
	for i, s := range specs {
		result, err := analyze(m, s, sources[i], questions, manifest, emit)
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		if !paired || s.name == "soak" {
			continue
		}
		if i%2 == 0 {
			firstArm = result
			continue
		}
		without, with := firstArm, result
		if i == 3 {
			without, with = with, without
		}
		pair := map[string]any{"kind": "paired_latency", "pair": 1 + i/2, "groups": compare(without, with)}
		if mode == "baselines" {
			a, b := without["aggregate"], with["aggregate"]
			pair["both_arms_all_sent_on_time"] = a.Unsent == 0 && b.Unsent == 0 && a.Late == 0 && b.Late == 0
			pair["both_arms_all_recorded_ok"] = a.OK == a.Scheduled && b.OK == b.Scheduled
		}
		if err := emit(pair); err != nil {
			return err
		}
	}
	if paired {
		return emit(map[string]string{"kind": mode + "_complete"})
	}
	return nil
}

func run(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "tls-peer-fixtures" {
		return tlsPeerFixtures(args[1:], out)
	}
	if len(args) > 0 && args[0] == "scope-signed" {
		return scopeSigned(args[1:], os.Stdin, out)
	}
	if len(args) > 0 && args[0] == "scope-dnskey" {
		return scopeDNSKEY(args[1:], os.Stdin, out)
	}
	if len(args) > 0 && args[0] == "scope-upstream-udp" {
		return scopeUpstreamUDP(args[1:], out)
	}
	if len(args) > 0 && (args[0] == "scope-clients" || args[0] == "scope-private" || args[0] == "scope-access" || args[0] == "scope-privacy") {
		return scopeClients(args[1:], out, args[0])
	}
	var manifestArgs []string
	if len(args) > 0 && args[0] == "--capture-manifest" {
		if len(args) < 4 {
			return errors.New("expected capture manifest path, SHA-256 and analysis mode")
		}
		manifestArgs, args = args[1:3], args[3:]
	}
	var questions *questionSchedule
	if len(args) >= 2 && (args[0] == "--check-queries" || args[0] == "--check-replies" || args[0] == "--verify-positive-rrsigs" || args[0] == "--verify-reference-rrsigs") {
		var err error
		questions, err = loadQuestions(args[1])
		if err != nil {
			return err
		}
		questions.checkReplies = args[0] != "--check-queries"
		questions.verifyDenials = args[0] == "--verify-reference-rrsigs"
		if questions.verifyDenials || args[0] == "--verify-positive-rrsigs" {
			if len(args) < 7 {
				return errors.New("expected CORPUS ANCHOR ANCHOR_SHA256 START_UTC END_UTC and analysis mode")
			}
			questions.trust, err = loadReferenceTrust(args[2], args[3], args[4], args[5])
			if err != nil {
				return err
			}
			args = args[6:]
		} else {
			args = args[2:]
		}
	}
	var specs []intervalSpec
	if len(args) == len(baselineArms)+1 && args[0] == "baselines" {
		specs = baselineArms
	} else if len(args) == len(campaign)+1 && args[0] == "campaign" {
		specs = campaign
	} else if len(args) == 2 {
		switch args[0] {
		case "pilot":
			specs = []intervalSpec{{"pilot", 2048}}
		case "arm":
			specs = []intervalSpec{{"arm", armSlots}}
		case "soak":
			specs = []intervalSpec{{"soak", soakSlots}}
		}
	}
	if len(specs) == 0 {
		return errors.New("usage: m1-campaign-analysis [--capture-manifest FILE SHA256] [--check-queries CORPUS | --check-replies CORPUS | {--verify-positive-rrsigs|--verify-reference-rrsigs} CORPUS ANCHOR ANCHOR_SHA256 START_UTC END_UTC] {pilot|arm|soak DIR | baselines WITHOUT1 WITH1 WITH2 WITHOUT2 WITHOUT3 WITH3 | campaign WITHOUT1 WITH1 WITH2 WITHOUT2 WITHOUT3 WITH3 SOAK}")
	}
	if questions != nil && questions.trust != nil {
		if err := questions.trust.checkWindow(specs); err != nil {
			return err
		}
	}
	var manifest *captureManifest
	if manifestArgs != nil {
		var err error
		manifest, err = loadCaptureManifest(manifestArgs[0], manifestArgs[1], specs)
		if err != nil {
			return fmt.Errorf("capture manifest: %w", err)
		}
	}
	var dirs []os.FileInfo
	var sources []chunkSource
	for i, path := range args[1:] {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("expected a capture directory")
		}
		for _, prior := range dirs {
			if os.SameFile(prior, info) {
				return errors.New("reused campaign directory")
			}
		}
		dirs = append(dirs, info)
		sources = append(sources, directorySource(path, specs[i].maxChunks()))
	}
	return runIntervals(specs, sources, args[0], questions, manifest, out)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

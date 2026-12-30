// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Independent literals for intercepted startup checks.
func TestStockFirstloadFrozenCommandsAndReplies(t *testing.T) {
	var frozen struct {
		Commands struct {
			Initial [][]string `json:"initial"`
			Update  [][]string `json:"update_a_to_b"`
		} `json:"commands"`
		Ordinary string `json:"ordinary_reply"`
		Flush    string `json:"flush_reply"`
		SOA      string `json:"soa_reply"`
	}
	b, err := os.ReadFile("../../docs/milestones/M3/stock-firstload-expectations.json")
	if err != nil || json.Unmarshal(b, &frozen) != nil {
		t.Fatal("frozen literals unavailable", err)
	}
	for _, row := range []struct {
		commands []filterStockCommand
		want     [][]string
		initial  bool
	}{
		{initialStockCommands(), frozen.Commands.Initial, true}, {updateStockCommands("b"), frozen.Commands.Update, false},
	} {
		if len(row.commands) != len(row.want) {
			t.Fatal("command count")
		}
		for i, c := range row.commands {
			args, err := c.arguments(row.initial)
			want := append([]string{"-c", "/var/unbound/etc/unbound.conf"}, row.want[i]...)
			if err != nil || !reflect.DeepEqual(args, want) {
				t.Fatal("closed command ordering", i, err)
			}
			reply := frozen.Ordinary
			if c.name == "serial" {
				reply = frozen.SOA
				if c.slot == "b" {
					reply = "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n"
				}
			}
			if c.name == "cache" {
				reply = frozen.Flush
			}
			generation := uint32(1)
			if c.slot == "b" {
				generation = 2
			}
			if !stockControlReply(c, []byte(reply), generation) || stockControlReply(c, []byte(reply+"x"), generation) {
				t.Fatal("exact reply boundary", c)
			}
		}
	}
	if updateStockCommands("c") != nil {
		t.Fatal("unknown slot")
	}
	for _, c := range []filterStockCommand{{"guard", ""}, {"unguard", ""}, {"reload", "c"}, {"requests", "a"}, {"arbitrary", ""}} {
		if _, err := c.arguments(false); err == nil {
			t.Fatal("nonclosed vector", c)
		}
	}
	for _, reply := range []string{"ok", "ok\n\n", "ok \n", strings.Repeat("x", 513)} {
		if stockControlReply(filterStockCommand{"enable", "a"}, []byte(reply), 1) {
			t.Fatal("ordinary reply accepted", reply)
		}
	}
	for _, reply := range []string{"ok removed 00 rrsets, 0 messages and 0 key entries\n", "ok removed -1 rrsets, 0 messages and 0 key entries\n", "ok removed 18446744073709551616 rrsets, 0 messages and 0 key entries\n", frozen.Flush + "ok\n"} {
		if stockControlReply(filterStockCommand{"cache", ""}, []byte(reply), 1) {
			t.Fatal("flush boundary")
		}
	}
	for _, reply := range []string{
		"nomvium-rpz-a.\tserial 1\t since 1798397640 2026-12-27T18:54:00\nnomvium-rpz-b.\texpired\t since 1798397640 2026-12-27T18:54:00\n",
		"nomvium-rpz-a.\tserial 2\nnomvium-rpz-b.\tno serial\n",
		"nomvium-rpz-a.\tserial 01\nnomvium-rpz-b.\tno serial\n",
		"nomvium-rpz-a.\texpired\nnomvium-rpz-b.\tno serial\n",
		"nomvium-rpz-a.\tno serial\nnomvium-rpz-b.\tserial 1\n",
		"nomvium-rpz-a.\tserial 1\nnomvium-rpz-a.\tserial 1\n",
		"nomvium-rpz-a.\tserial 1\nother.\tserial 1\n",
		"nomvium-rpz-a.\tserial 1\tsince 1 2026-01-01T00:00:00\nnomvium-rpz-b.\tno serial\n",
		"nomvium-rpz-a.\tserial 1\t since 1 2026-02-30T00:00:00\nnomvium-rpz-b.\tno serial\n",
	} {
		if stockZoneSerial([]byte(reply), "a", 1) {
			t.Fatal("unproved serial accepted", reply)
		}
	}
	if !stockZoneSerial([]byte("nomvium-rpz-b.\tno serial\nnomvium-rpz-a.\tserial 1\t since 0 2026-01-01T00:00:00\n"), "a", 1) {
		t.Fatal("documented optional timestamp grammar")
	}
}

func stockSeedFixture(t *testing.T) (*filterStore, *filterFilesFixture, *filterInitial, string, string) {
	t.Helper()
	s, disk := newFilterStoreFixture(t)
	s.policy.ResolverMode = filtering.StockResolverMode
	pb, _ := json.Marshal(s.policy)
	s.policyHash = publisherDigest(pb)
	s.state.Sources[0].Bytes = 12
	catalog := "NVFILTER2\nads.example.\t01\tfeed\n"
	manual := ""
	rpz := "$ORIGIN nomvium-rpz-a.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 1 60 60 86400 60 )\n@ IN NS localhost.\nads.example CNAME .\n"
	initial := &filterInitial{Candidate: filtering.Candidate{Generation: 1, Slot: "a", Records: 1,
		Catalog: filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))},
		RPZ:     filtering.Artifact{Bytes: int64(len(rpz)), SHA256: publisherDigest([]byte(rpz))}},
		Manual: publisherDigest([]byte(manual)), Sources: append([]filtering.Receipt(nil), s.state.Sources...)}
	return s, disk, initial, catalog, manual
}

func TestStockSeedPreparedNeverAcknowledges(t *testing.T) {
	s, _, initial, catalog, manual := stockSeedFixture(t)
	if compileFilterSeed(s.policy, initial, strings.NewReader(catalog), strings.NewReader(manual)) != nil {
		t.Fatal("canonical seed rejected")
	}
	for _, fault := range []string{"catalog", "manual", "rpz", "slot", "generation", "records"} {
		i := *initial
		cat, m := catalog, manual
		switch fault {
		case "catalog":
			cat += "extra.example.\t01\tfeed\n"
		case "manual":
			m = "ads.example.\texcept\n"
		case "rpz":
			i.Candidate.RPZ.SHA256 = strings.Repeat("1", 64)
		case "slot":
			i.Candidate.Slot = "b"
		case "generation":
			i.Candidate.Generation = 2
		case "records":
			i.Candidate.Records++
		}
		if compileFilterSeed(s.policy, &i, strings.NewReader(cat), strings.NewReader(m)) == nil {
			t.Fatal("seed mismatch", fault)
		}
	}
	base := filterState{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation, Phase: "Prepared", MaxGeneration: 1, Initial: initial}
	for _, phase := range []string{"Prepared", "Loading"} {
		base.Phase = phase
		if !base.validate(s.policy, s.policyHash) {
			t.Fatal("valid desired-only state", phase)
		}
		legacy := *s.policy
		legacy.ResolverMode = ""
		if base.validate(&legacy, s.policyHash) {
			t.Fatal("legacy mode accepted desired stock state")
		}
		for _, fault := range []string{"ack", "active", "settlement", "success", "catalog", "pending", "clean"} {
			next := base
			switch fault {
			case "ack":
				next.AckGeneration = 1
			case "active":
				next.Slot = "a"
			case "settlement":
				next.Settlement = strings.Repeat("1", 64)
			case "success":
				next.LastSuccess = 1
			case "catalog":
				next.Catalog = initial.Candidate.Catalog
			case "pending":
				next.Pending = &initial.Candidate
			case "clean":
				next.Phase = "Clean"
			}
			if next.validate(s.policy, s.policyHash) {
				t.Fatal("manufactured ready state", phase, fault)
			}
		}
	}
	if i, err := prepareInstalledStockFilterPublisher(nil, nil, nil, true, time.Time{}, 0); err != ErrNativeQualification || i != nil {
		t.Fatal("unauthorized invocation")
	}
	if initialFilterRoot != nil || initialFilterSeed != nil || initialFilterNativeQualified || RunInitialFilterEnrollment() != ErrNativeQualification || RunInitialFilterPublisher(context.Background(), io.Discard) != ErrNativeQualification {
		t.Fatal("installed selection enabled")
	}
}

func TestStockInitialProducerUsesAbsentFixedState(t *testing.T) {
	for _, fault := range []string{"none", "existing", "next", "mode", "no-initial", "wrong-policy"} {
		t.Run(fault, func(t *testing.T) {
			s, disk, initial, _, _ := stockSeedFixture(t)
			if !s.disk.closeStartup() {
				t.Fatal("fixture close")
			}
			s.disk.closeLock()
			delete(disk.nodes, filterNames()[8])
			if fault == "mode" {
				s.policy.ResolverMode = ""
			}
			pb, _ := json.Marshal(s.policy)
			enroll := filterEnrollment{Version: 1, Policy: publisherDigest(pb), Incarnation: s.policy.Incarnation, Profile: s.policy.Profile, Initial: initial}
			if fault == "no-initial" {
				enroll.Initial = nil
			}
			if fault == "wrong-policy" {
				enroll.Policy = strings.Repeat("1", 64)
			}
			eb, _ := json.Marshal(enroll)
			for path, data := range map[string][]byte{filterNames()[3]: pb, filterNames()[9]: eb} {
				disk.nodes[path].data, disk.nodes[path].facts.size = data, int64(len(data))
			}
			if fault == "existing" {
				disk.nodes[filterNames()[8]] = &filterNode{}
			}
			if fault == "next" {
				disk.nodes[filterNext] = &filterNode{}
			}
			root, got, err := openInitialFilter(disk)
			if fault == "none" {
				if err != nil || got == nil || !root.disk.enrolling || root.state != nil || !root.disk.stateAbsent() || !root.disk.nextAbsent() {
					t.Fatal("not an absent-state producer", err)
				}
			} else if err == nil {
				t.Fatal("preexisting or mixed input accepted", fault)
			}
			if len(disk.trace) != 0 {
				t.Fatal("open prepared or loaded data without explicit commit")
			}
		})
	}
}

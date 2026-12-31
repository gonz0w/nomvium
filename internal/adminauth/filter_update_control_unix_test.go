// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Exercise publication through the stock controller. Reuse the guarded
// startup fixture's process interception, but give the updater its own
// command expectations and original-child history.
func TestStockRefreshControl(t *testing.T) {
	for _, tc := range []refreshFault{
		{"both-directions", 0},
		{"disable-standby", 1},
		{"reload", 2},
		{"stale-serial", 3},
		{"enable", 4},
		{"disable-active", 5},
		{"requests", 6},
		{"cache", 7},
		{"ledger-after-serial", 3},
		{"slot-after-enable", 4},
		{"config-after-flush", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := resolverCycleFixtureMode(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			for _, turn := range []refreshTurn{
				{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100},
				{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 86500},
			} {
				c.checkRefreshTurn(ctx, turn, tc)
				if tc.stop != 0 {
					break
				}
			}
		})
	}
}

type refreshFault struct {
	name string
	stop int // Number of commands permitted before refusal, zero for success.
}

type refreshTurn struct {
	from, to, serials string
	generation        uint32
	now               uint64
}

func (c *resolverCycle) checkRefreshTurn(ctx context.Context, turn refreshTurn, tc refreshFault) {
	t := c.t
	t.Helper()
	until, _ := ctx.Deadline()
	s, job := c.seedRefreshJob("")
	writer := s.disk.held[7]
	prior, proof, success := s.state.acknowledged(), s.state.Settlement, s.state.LastSuccess
	control, err := newStockFilterControl(s, c.owner.installation, c.stock, until)
	if err != nil {
		t.Fatal(err)
	}
	active, standby := "nomvium-rpz-"+turn.from+".", "nomvium-rpz-"+turn.to+"."
	want := []struct {
		args         []string
		label, reply string
	}{
		{[]string{"rpz_disable", standby}, "disable:" + turn.to, "ok\n"},
		{[]string{"auth_zone_reload", standby}, "reload:" + turn.to, "ok\n"},
		{[]string{"list_auth_zones"}, "serial:" + turn.to, turn.serials},
		{[]string{"rpz_enable", standby}, "enable:" + turn.to, "ok\n"},
		{[]string{"rpz_disable", active}, "disable:" + turn.from, "ok\n"},
		{[]string{"flush_requestlist"}, "requests:", "ok\n"},
		{[]string{"flush_zone", "."}, "cache:", "ok removed 1 rrsets, 2 messages and 3 key entries\n"},
	}
	var transcript []byte
	starts := 0
	helpers := *c.owner.calls.control
	helpers.start = func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
		if starts >= len(want) || tc.stop != 0 && starts >= tc.stop {
			t.Fatalf("unexpected command %v", argv)
		}
		args := append([]string{publisherEntryPath, "filter-control", "-c", "/var/unbound/etc/unbound.conf"}, want[starts].args...)
		if path != publisherEntryPath || !slices.Equal(argv, args) || len(attr.Files) != 3 {
			t.Fatalf("command %d got %v, want %v", starts, argv, args)
		}
		var ledger filterState
		if json.Unmarshal(c.files.nodes[filterNames()[8]].data, &ledger) != nil ||
			ledger.Phase != "Pending" || ledger.Pending == nil || ledger.Pending.Generation != turn.generation ||
			ledger.Pending.Slot != turn.to || ledger.acknowledged() != prior || !s.pendingCurrent() {
			t.Fatal("helper started without the expected Pending writer")
		}
		if starts == 0 {
			data, err := json.Marshal(ledger.Pending)
			if err != nil {
				t.Fatal(err)
			}
			transcript = data
		} else if previous := control.history[starts-1]; previous == nil || !previous.terminal || previous.charged != 0 {
			t.Fatal("helper started before prior retirement")
		}
		command := want[starts]
		transcript = append(transcript, "\n"+command.label+"\n"+command.reply...)
		reply := command.reply
		starts++
		if starts == tc.stop {
			switch tc.name {
			case "stale-serial":
				reply = "nomvium-rpz-a.\tserial 2\nnomvium-rpz-b.\tserial 1\n"
			case "ledger-after-serial":
				c.files.nodes[filterNames()[8]].facts.inode++
			case "slot-after-enable":
				if err := os.WriteFile(filepath.Join(c.paths["/var/unbound/nomvium"], "filter-b.rpz"), []byte("drift\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "config-after-flush":
				if err := os.WriteFile(filepath.Join(c.paths["/var/unbound/etc"], "unbound.conf"), []byte("drift\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			default:
				reply = "failed\n"
			}
		}
		if _, err := attr.Files[1].Write([]byte(reply)); err != nil {
			t.Fatal(err)
		}
		return &os.Process{Pid: 200 + starts}, nil
	}
	control.calls = &helpers
	files := c.owner.currentCalls().filterResolverCalls
	files.statPath = c.owner.currentCalls().lstat
	files.sync = func(*os.File) error { return nil }
	native := &filterResolverNative{root: s, settlement: control, calls: &files}
	c.files.trace = nil
	err = runFilterRefresh(ctx, s, job, native, turn.now)
	if tc.stop != 0 {
		t.Cleanup(func() { cleanupResolverFixture(t, native) })
		var durable filterState
		if err != ErrUnavailable || starts != tc.stop || control.count != starts ||
			!slices.Equal(c.files.trace, []string{"Updating", "Pending"}) || !c.files.lockHeld ||
			c.files.lockFD != writer || s.disk.held[7] != writer ||
			json.Unmarshal(c.files.nodes[filterNames()[8]].data, &durable) != nil || !sameFilterState(durable, *s.state) ||
			s.state.Phase != "Pending" || s.state.acknowledged() != prior || s.state.Settlement != proof ||
			s.state.LastSuccess != success || job.closed != 0 {
			t.Fatalf("failed control advanced publication: err=%v starts=%d trace=%v", err, starts, c.files.trace)
		}
		return
	}
	if err != nil || starts != len(want) || control.count != starts || control.known() != nil ||
		!slices.Equal(c.files.trace, []string{"Updating", "Pending", "Clean"}) || c.files.lockHeld ||
		s.state.Slot != turn.to || s.state.AckGeneration != turn.generation || s.state.Previous == nil ||
		*s.state.Previous != prior || s.state.Settlement != publisherDigest(transcript) || s.state.LastSuccess != turn.now || job.closed != 1 {
		t.Fatalf("switch to %s: err=%v starts=%d trace=%v", turn.to, err, starts, c.files.trace)
	}
	if err := c.owner.restart(ctx, c.owner.requestRestart(), c.stock, c.requests); err != nil ||
		!sameFilterState(*s.state, *c.owner.active.control.root.state) {
		t.Fatal("guarded restart lost the settled generation", err)
	}
}

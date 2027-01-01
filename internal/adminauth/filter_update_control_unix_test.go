// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Exercise publication through the stock controller. Reuse the guarded
// startup fixture's process interception, but give the updater its own
// command expectations and original-child history.
func TestStockRefreshControl(t *testing.T) {
	for _, tc := range []refreshFault{
		{name: "both-directions"},
		{name: "malformed"},
		{name: "stale-worker"},
		{name: "disable-standby", stop: 1},
		{name: "reload", stop: 2},
		{name: "stale-serial", stop: 3},
		{name: "enable", stop: 4},
		{name: "disable-active", stop: 5},
		{name: "requests", stop: 6},
		{name: "cache", stop: 7},
		{name: "ledger-after-serial", stop: 3},
		{name: "slot-after-enable", stop: 4},
		{name: "config-after-flush", stop: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := resolverCycleFixtureMode(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			for _, turn := range []refreshTurn{
				{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"ads.example\nfirst.example\nx.home.arpa\n"}},
				{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 86500, []string{"ads.example\nsecond.example\nfeeds.example\n"}},
			} {
				c.checkRefreshTurn(ctx, turn, tc)
				if tc.name != "both-directions" {
					break
				}
			}
		})
	}
}

func interruptedReturnFaults() []refreshFault {
	return []refreshFault{
		{name: "disable-standby", stop: 1}, {name: "reload", stop: 2}, {name: "stale-serial", stop: 3}, {name: "enable", stop: 4},
		{name: "disable-active", stop: 5}, {name: "requests", stop: 6}, {name: "cache", stop: 7}, {name: "clean-readback"},
	}
}

func TestStockRefreshInterruptedReturn(t *testing.T) {
	for _, fault := range interruptedReturnFaults() {
		t.Run(fault.name, func(t *testing.T) {
			c := resolverCycleFixtureMode(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
			c.checkRefreshTurn(ctx, first, refreshFault{})
			old := c.owner.active
			back := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 86500, []string{"second.example\n"}}
			c.checkRefreshTurn(ctx, back, fault)
			if c.owner.active != old || c.starts != 2 || c.stops != 1 || c.helpers != 18 {
				t.Fatal("interruption disturbed the loaded B lifetime")
			}
		})
	}
}

func TestStockRefreshRetry(t *testing.T) {
	for _, fault := range []string{"malformed", "stale-worker"} {
		t.Run(fault, func(t *testing.T) {
			c := resolverCycleFixtureMode(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"ads.example\nfirst.example\n"}}
			c.checkRefreshTurn(ctx, first, refreshFault{})
			settled := c.owner.active.control.root.state
			rollback := *settled.Previous
			activePath := filepath.Join(c.paths["/var/unbound/nomvium"], "filter-b.rpz")
			active, err := os.ReadFile(activePath)
			if err != nil {
				t.Fatal(err)
			}
			rejected := refreshTurn{"b", "a", "", 3, 86500, []string{"rejected.example\n"}}
			c.checkRefreshTurn(ctx, rejected, refreshFault{name: fault})
			for _, now := range []uint64{86499, 172899} {
				c.checkRefreshTurn(ctx, refreshTurn{now: now}, refreshFault{name: "early"})
			}
			current := c.owner.active.control.root.state
			if data, err := os.ReadFile(activePath); err != nil || !bytes.Equal(active, data) ||
				current.Previous == nil || *current.Previous != rollback || current.acknowledged() != settled.acknowledged() {
				t.Fatal("lost active policy or rollback after rejection", err)
			}
			retry := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 4\nnomvium-rpz-b.\tserial 2\n", 4, 172900, []string{"second.example\nfeeds.example\n"}}
			c.checkRefreshTurn(ctx, retry, refreshFault{})
		})
	}
}

func TestStockRefreshMultiSource(t *testing.T) {
	hosts := filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://hosts.example/list"}
	c := resolverCycleWithFault(t, true, "", hosts)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	checkCatalog := func(want string, domains, aliases uint64) {
		t.Helper()
		state := c.owner.active.control.root.state
		data, err := os.ReadFile(filepath.Join(c.paths[filterNames()[6]], "filter.catalog"))
		if err != nil || string(data) != want || state.Catalog.SHA256 != publisherDigest(data) ||
			len(state.Sources) != 2 || state.Sources[0].Names != domains || state.Sources[1].Names != aliases {
			t.Fatalf("unexpected catalog %q or receipts %+v: %v", data, state.Sources, err)
		}
	}
	first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100,
		[]string{"FIRST.example.\r\nfirst.example\nads.example\n", "0.0.0.0 first.example ADS.example hosts.example x.home.arpa\n"}}
	c.checkRefreshTurn(ctx, first, refreshFault{})
	const merged = "NVFILTER2\nads.example.\t03\texcept\nfirst.example.\t03\tfeed\nhosts.example.\t02\tprotected\nother.example.\t00\tmanual\nx.home.arpa.\t02\tprotected\n"
	checkCatalog(merged, 3, 4)

	// A valid replacement from source one cannot publish on its own.
	for i, fault := range []string{"malformed", "missing-receipt", "reversed-receipts"} {
		rejected := refreshTurn{"b", "a", "", 3 + uint32(i), 86500 + uint64(i)*86400,
			[]string{"partial.example\n", ":: replacement.example\n"}}
		c.checkRefreshTurn(ctx, rejected, refreshFault{name: fault})
		checkCatalog(merged, 3, 4)
	}

	retry := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 6\nnomvium-rpz-b.\tserial 2\n", 6, 345700,
		[]string{"ads.example\nfeeds.example\n", ":: second.example"}}
	c.checkRefreshTurn(ctx, retry, refreshFault{})
	checkCatalog("NVFILTER2\nads.example.\t01\texcept\nfeeds.example.\t01\tprotected\nother.example.\t00\tmanual\nsecond.example.\t02\tfeed\n", 2, 1)
}

func workerHandoffFaults(feed bool) []refreshFault {
	faults := []refreshFault{{name: "exit-nonzero"}, {name: "exit-signal"}}
	for _, reply := range []string{"", "reply-short", "reply-repeat", "reply-error"} {
		if reply != "" {
			faults = append(faults, refreshFault{name: reply})
		}
		for _, change := range []string{"extra-member", "directory-missing", "directory-replaced", "directory-link"} {
			faults = append(faults, refreshFault{name: reply, workspace: change})
		}
		if feed {
			for _, change := range []string{"missing-used", "missing-unused", "replaced-used", "replaced-unused"} {
				faults = append(faults, refreshFault{name: reply, workspace: change})
			}
		}
		for _, input := range []string{"ledger", "policy", "enrollment", "directory", "lock"} {
			faults = append(faults, refreshFault{name: reply, reservation: input})
		}
		for _, stage := range []string{"stage-empty", "stage-partial", "stage-prior-clean"} {
			faults = append(faults, refreshFault{name: reply, reservation: stage})
		}
		for _, retirement := range []string{"wait-unknown", "release-unknown", "close-unknown"} {
			faults = append(faults, refreshFault{name: reply, retirement: retirement})
		}
	}
	return faults
}

func (f refreshFault) handoffName() string {
	suffix := f.retirement
	if f.unexpectedStage() {
		suffix = f.reservation
	} else if f.reservation != "" {
		suffix = "replace-" + f.reservation
	}
	if f.workspace != "" {
		suffix = f.workspace
	}
	if f.name == "" {
		return suffix
	}
	if suffix == "" {
		return f.name
	}
	return f.name + "/" + suffix
}

func (f refreshFault) invalidReply() bool {
	return f.name == "reply-short" || f.name == "reply-repeat" || f.name == "reply-error"
}

func (f refreshFault) retryDelivery() refreshFault {
	if f.invalidReply() {
		return refreshFault{name: "fragmented-eof"}
	}
	return refreshFault{}
}

func (f refreshFault) unexpectedStage() bool {
	return strings.HasPrefix(f.reservation, "stage-")
}

func (f refreshFault) checksWorkspace() bool {
	return f.workspace != "" || f.reservation != ""
}

func (f refreshFault) needsRecovery() bool {
	return f.checksWorkspace() || f.retirement != ""
}

func TestStockRefreshWorkerExit(t *testing.T) {
	for _, fault := range workerHandoffFaults(true) {
		t.Run(fault.handoffName(), func(t *testing.T) {
			c := resolverCycleFixtureMode(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
			c.checkRefreshTurn(ctx, first, refreshFault{})
			next := refreshTurn{"b", "a", "", 3, 86500, []string{"second.example\n"}}
			c.checkRefreshTurn(ctx, next, fault)
			c.checkRestartedRules("ads.example.\texcept\nother.example.\tblock\n",
				"ads.example.\t00\texcept\nfirst.example.\t01\tfeed\nother.example.\t00\tmanual\n")
			c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
			if fault.needsRecovery() {
				return
			}
			c.checkRefreshTurn(ctx, refreshTurn{now: 172899}, refreshFault{name: "early"})
			retry := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 4\nnomvium-rpz-b.\tserial 2\n", 4, 172900, next.feeds}
			c.checkRefreshTurn(ctx, retry, fault.retryDelivery())
		})
	}
}

func TestStockRefreshPartialRunRejection(t *testing.T) {
	hosts := filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://hosts.example/list"}
	c := resolverCycleWithFault(t, true, "", hosts)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100,
		[]string{"first.example\n", ":: first.example\n"}}
	c.checkRefreshTurn(ctx, first, refreshFault{})
	const manual = "ads.example.\texcept\nother.example.\tblock\n"
	const prior = "ads.example.\t00\texcept\nfirst.example.\t03\tfeed\nother.example.\t00\tmanual\n"
	c.checkRestartedRules(manual, prior)

	// Source one writes a compacted run before source two fails.
	raw := strings.Repeat("ads.example\n", 250001)
	c.checkRefreshTurn(ctx, refreshTurn{"b", "a", "", 3, 86500, []string{raw, ":: invalid!\n"}}, refreshFault{name: "partial-run"})
	c.checkRestartedRules(manual, prior)
	c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
	c.checkRefreshTurn(ctx, refreshTurn{now: 172899}, refreshFault{name: "early"})
	c.checkRestartedRules(manual, prior)

	retry := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 4\nnomvium-rpz-b.\tserial 2\n", 4, 172900,
		[]string{raw, ":: second.example\n"}}
	c.checkRefreshTurn(ctx, retry, refreshFault{})
	c.checkRestartedRules(manual, "ads.example.\t01\texcept\nother.example.\t00\tmanual\nsecond.example.\t02\tfeed\n")
}

func TestStockRefreshRunHandoff(t *testing.T) {
	c := resolverCycleFixtureMode(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
	c.checkRefreshTurn(ctx, first, refreshFault{})

	// The row bound applies before compaction. The exception straddles the
	// chunk boundary and only the second run contains the new trigger.
	raw := strings.Repeat("ads.example\n", 250000) + "ads.example\nsecond.example\n"
	for i, fault := range []string{"short-run", "extra-run", "changed-run", "two-runs"} {
		turn := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 6\nnomvium-rpz-b.\tserial 2\n",
			3 + uint32(i), 86500 + uint64(i)*86400, []string{raw}}
		c.checkRefreshTurn(ctx, turn, refreshFault{name: fault})
	}
	state := c.owner.active.control.root.state
	data, err := os.ReadFile(filepath.Join(c.paths[filterNames()[6]], "filter.catalog"))
	const want = "NVFILTER2\nads.example.\t01\texcept\nother.example.\t00\tmanual\nsecond.example.\t01\tfeed\n"
	if err != nil || string(data) != want || state.Catalog.SHA256 != publisherDigest(data) || state.Sources[0].Names != 250002 {
		t.Fatalf("unexpected merged catalog %q or source count %+v: %v", data, state.Sources, err)
	}
}

type refreshRestartTiming int

const (
	restartAtRename refreshRestartTiming = iota + 1 // Zero requests a fresh restart after unlock.
	restartQueuedBeforeWriter
	keepRestartQueued
	consumeQueuedRestart
)

type refreshFault struct {
	restart     refreshRestartTiming
	reservation string
	workspace   string
	retirement  string // Independent failure after reading the reply.
	name        string
	stop        int // Inject a control fault at this command, zero for no control fault.
}

type refreshTurn struct {
	from, to, serials string
	generation        uint32
	now               uint64
	feeds             []string
}

func (c *resolverCycle) checkRefreshTurn(ctx context.Context, turn refreshTurn, tc refreshFault) {
	c.t.Helper()
	triggers := "first.example CNAME .\nother.example CNAME .\n"
	if turn.to == "a" {
		triggers = "other.example CNAME .\nsecond.example CNAME .\n"
	}
	c.checkStockTurn(ctx, turn, tc, nil, triggers)
}

func (c *resolverCycle) checkStockTurn(ctx context.Context, turn refreshTurn, tc refreshFault, edit *filtering.ManualEdit, triggers string) {
	t := c.t
	t.Helper()
	var queued *resolverRestartRequest
	switch tc.restart {
	case keepRestartQueued, consumeQueuedRestart:
		queued = c.owner.pending
		if queued == nil || queued.life != c.owner.active || c.files.lockHeld || len(c.requests) != 1 {
			t.Fatal("missing restart carried across publications")
		}
	case restartQueuedBeforeWriter:
		queued = c.owner.observeRestart(syscall.SIGUSR1)
		if queued == nil || c.files.lockHeld || len(c.requests) != 0 {
			t.Fatal("expected a restart request before publication")
		}
		c.requests <- syscall.SIGUSR1
	}
	until, _ := ctx.Deadline()
	s, err := openFilterStore(c.files)
	if err != nil {
		t.Fatal(err)
	}
	writer := s.disk.held[7]
	prior, proof, success := s.state.acknowledged(), s.state.Settlement, s.state.LastSuccess
	receipts := slices.Clone(s.state.Sources)
	attempt, failure := s.state.LastAttempt, s.state.Failure
	checkHealth := func(state *filterState) {
		t.Helper()
		if state.LastAttempt != attempt || state.LastSuccess != success || state.Failure != failure ||
			!slices.Equal(state.Sources, receipts) {
			t.Fatal("manual publication changed feed health or provenance")
		}
	}
	var q filterStockInstalledQualification = refreshQualification{c.stock}
	var management *stockManualQualification
	if edit != nil {
		management = c.manualQualification(s)
		q = management
		c.files.afterRename = func(phase string) {
			var durable filterState
			if json.Unmarshal(c.files.nodes[filterNames()[8]].data, &durable) != nil || durable.Phase != phase {
				t.Fatal("missing durable manual transition", phase)
			}
			checkHealth(&durable)
		}
		defer func() { c.files.afterRename = nil }()
	}
	var spent *resolverRestartRequest
	var observed []string
	if tc.restart == restartAtRename {
		previous := c.files.afterRename
		defer func() { c.files.afterRename = previous }()
		c.files.afterRename = func(phase string) {
			if previous != nil {
				previous(phase)
			}
			ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
			spent = c.checkBusyRestart(ctx)
			if !bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) {
				t.Fatal("busy restart changed the ledger", phase)
			}
			observed = append(observed, phase)
		}
	}
	checkRestart := func() {
		t.Helper()
		if tc.restart == restartAtRename && (spent == nil || !slices.Equal(observed, c.files.trace)) {
			t.Fatalf("restart phases %v, expected %v", observed, c.files.trace)
		}
		if tc.restart == keepRestartQueued {
			if c.files.lockHeld || c.owner.pending != queued || c.owner.active != queued.life ||
				!queued.life.loaded || queued.life.frozen || c.owner.uncertain || c.owner.transitioning ||
				len(c.requests) != 1 || c.owner.requestRestart() != nil {
				t.Fatal("publication disturbed the serving lifetime or queued request")
			}
			return
		}
		c.checkRefreshRestart(ctx, s.state, spent, queued)
	}
	control, err := newStockFilterControl(s, c.owner.installation, q, until)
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
	files := c.owner.currentCalls().filterResolverCalls
	files.statPath = c.owner.currentCalls().lstat
	files.sync = func(*os.File) error { return nil }
	native := &filterResolverNative{root: s, settlement: control, calls: &files}
	var cell filterInvocationCell
	inv, err := cell.start(s, c.owner.installation, q, native, until, turn.now)
	if err != nil {
		t.Fatal(err)
	}
	job := inv.job
	var channel *filterChannelFixture
	if edit != nil {
		if err := inv.bindManual(management, management.input); err != nil {
			t.Fatal(err)
		}
		channel = c.connectManagement(ctx, job, turn, *edit, tc)
	} else {
		channel = c.connectUpdater(job, turn, tc)
	}
	// Alter delivery of a real response independently of worker retirement.
	if tc.invalidReply() || tc.name == "fragmented-eof" {
		channel.fault = tc.name
		respond := channel.consume
		channel.consume = func(frame []byte) error {
			if err := respond(frame); err != nil {
				return err
			}
			if channel.Len() == 0 {
				t.Fatal("missing worker response")
			}
			switch tc.name {
			case "reply-short":
				channel.Truncate(channel.Len() - 1)
			case "reply-repeat":
				channel.frameSize = channel.Len()
				channel.Buffer.Write(bytes.Clone(channel.Bytes()))
			}
			return nil
		}
	}
	if tc.retirement == "close-unknown" {
		channel.failClose = true
	}
	if tc.retirement == "release-unknown" {
		job.calls.release = func(*os.Process) error { return ErrUnavailable }
	}
	var checkMembers func()
	var stage *filterNode
	if tc.unexpectedStage() {
		if s.state.Phase != "Clean" || c.files.nodes[filterNext] != nil {
			t.Fatal("expected clean initial ledger")
		}
		data := bytes.Clone(c.files.nodes[filterNames()[8]].data)
		switch tc.reservation {
		case "stage-empty":
			data = nil
		case "stage-partial":
			data = data[:len(data)/2]
		case "stage-prior-clean":
		default:
			t.Fatal("unexpected stage fixture")
		}
		stage = &filterNode{facts: verifierFacts{device: 1, inode: 900001, mode: 0o100600, links: 1, size: int64(len(data))}, data: data}
	}
	if tc.checksWorkspace() {
		release := job.calls.release
		job.calls.release = func(proc *os.Process) error {
			if err := release(proc); err != nil {
				return err
			}
			if tc.reservation != "" {
				if !s.updatingCurrent() {
					t.Fatal("reservation lost before worker release")
				}
				checkMembers = c.changeReservation(job.work, edit == nil, tc.reservation, stage)
			} else {
				checkMembers = c.changeWorkspace(job.work, edit == nil, tc.workspace)
			}
			return nil
		}
		job.workCalls.manualStat = func() (os.FileInfo, error) {
			t.Fatal("workspace drift reached protected rule metadata")
			return nil, ErrUnavailable
		}
	}
	helpers := *c.owner.calls.control
	helpers.start = func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
		if !job.terminal || !job.success || job.charged != 0 || !job.work.retired || channel.closeCount != 1 {
			t.Fatal("control before worker retirement")
		}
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
		if edit != nil {
			checkHealth(&ledger)
			if ledger.Operation != "Manual" || ledger.Manifest == nil || len(ledger.Manifest.Runs) != 0 ||
				!slices.Equal(ledger.Manifest.Sources, receipts) {
				t.Fatal("manual Pending lost feed binding")
			}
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
				if turn.to == "a" {
					reply = "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n"
				}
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
	c.files.trace = nil
	if tc.name == "clean-readback" {
		c.files.faultPhase, c.files.fault = "Clean", "stage-read"
	}
	before := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	err = inv.run(ctx)
	if tc.name == "early" {
		s.disk.closeLock()
		if err != ErrUnavailable || job.work != nil || channel.writes != 0 || starts != 0 ||
			len(c.files.trace) != 0 || c.files.lockHeld || !bytes.Equal(before, c.files.nodes[filterNames()[8]].data) {
			t.Fatalf("premature retry at %d: err=%v trace=%v", turn.now, err, c.files.trace)
		}
		checkRestart()
		return
	}
	if tc.invalidReply() && (!channel.sawReplyFault || job.edit != nil || len(job.manifest.Sources) != 0 || len(job.manifest.Runs) != 0) {
		t.Fatal("worker reply fault missed or publisher inputs populated")
	}
	if tc.needsRecovery() {
		var durable filterState
		if err != ErrUnavailable || starts != 0 || control.count != 0 || channel.writes != 1 || channel.closeCount != 1 ||
			job.work.manual.attempted || job.work.catalog.attempted || job.work.rpz.attempted {
			t.Fatalf("unexpected worker handoff: err=%v starts=%d", err, starts)
		}
		if tc.checksWorkspace() {
			w := job.work
			if checkMembers == nil || !job.osChild.reaped || !job.osChild.released || job.osChild.unknown || !job.child.channelClosed ||
				w.manual.file != nil || w.currentCatalog.file != nil || w.manualNext.file != nil || w.catalog.file != nil || w.rpz.file != nil {
				t.Fatal("workspace drift reached protected inputs or outputs or missed worker release")
			}
			if tc.reservation != "" {
				// Retirement checks the held lock first. Other inputs are
				// checked after retirement and before compilation or disposal.
				lostLock := tc.reservation == "lock"
				if job.closed || w.closed || w.guard() != nil || job.terminal == lostLock || w.retired == lostLock ||
					job.child.uncertain != lostLock || (job.charged != 0) != lostLock || s.disk.uncertain != lostLock {
					t.Fatal("incorrect worker accounting after reservation drift")
				}
			} else if tc.workspace == "extra-member" {
				if !job.terminal || !job.success || !w.retired || job.charged != 0 || !job.closed || !job.uncertain || !w.closed || !w.uncertain {
					t.Fatal("unexpected file did not stop disposal after confirmed worker exit")
				}
			} else {
				if job.terminal || job.charged == 0 || !job.child.uncertain || job.closed || w.closed || w.retired {
					t.Fatal("lost workspace identity did not retain workspace and charge after process release")
				}
				if (w.guard() != nil) != strings.HasPrefix(tc.workspace, "directory-") {
					t.Fatal("unexpected workspace directory identity")
				}
			}
			checkMembers()
		} else {
			closeFailed := tc.retirement == "close-unknown"
			if job.terminal || job.charged == 0 || !job.child.uncertain || job.osChild.unknown != !closeFailed ||
				job.osChild.reaped != (tc.retirement != "wait-unknown") || job.osChild.released != closeFailed ||
				(job.child.channel != nil) != closeFailed ||
				job.closed || job.work.closed || job.work.retired || job.work.guard() != nil {
				t.Fatal("unexpected worker retirement")
			}
		}
		if !c.files.lockHeld || c.files.lockFD != writer || s.disk.held[7] != writer ||
			!slices.Equal(c.files.trace, []string{"Updating"}) || s.updatingCurrent() != (tc.reservation == "") ||
			json.Unmarshal(c.files.nodes[filterNames()[8]].data, &durable) != nil || !sameFilterState(durable, *s.state) ||
			durable.Phase != "Updating" || durable.MaxGeneration != turn.generation ||
			durable.acknowledged() != prior || durable.Settlement != proof || durable.LastSuccess != success ||
			!slices.Equal(durable.Sources, receipts) {
			t.Fatalf("unresolved update lost its reservation: err=%v trace=%v", err, c.files.trace)
		}
		if edit != nil {
			checkHealth(&durable)
			if durable.Operation != "Manual" || job.work.manualNext.attempted || job.work.currentCatalog.attempted {
				t.Fatal("unresolved edit reached manual compilation")
			}
		} else if durable.LastAttempt != turn.now || durable.Failure != "" {
			t.Fatal("unresolved update changed feed attempt or failure")
		}
		if stage != nil {
			c.checkRestartRefusal(ctx, stage, queued)
		} else {
			c.checkUnresolvedRestart(ctx, durable, false, queued)
		}
		if tc.checksWorkspace() {
			checkMembers()
			return
		}
		if edit != nil {
			entries, err := os.ReadDir(filepath.Join(c.paths[filterNames()[6]], job.work.name))
			if err != nil || len(entries) != 0 {
				t.Fatal("expected retained empty manual workspace", err)
			}
			return
		}
		data, readErr := os.ReadFile(filepath.Join(c.paths[filterNames()[6]], job.work.name, "run0"))
		if readErr != nil || string(data) != "second.example.\t0\n" {
			t.Fatal("restart refusal lost the worker output", readErr)
		}
		return
	}
	if !job.terminal || job.charged != 0 || channel.writes != 1 || channel.closeCount != 1 {
		t.Fatalf("worker handoff failed: err=%v trace=%v", err, c.files.trace)
	}
	work := filepath.Join(c.paths[filterNames()[6]], job.work.name)
	if tc.stop == 0 {
		if _, statErr := os.Lstat(work); !os.IsNotExist(statErr) || !job.closed || !job.work.closed {
			t.Fatalf("workspace not disposed: err=%v trace=%v", err, c.files.trace)
		}
	}
	switch tc.name {
	case "exit-nonzero", "exit-signal":
		if job.success || !job.work.retired || job.work.manual.attempted || job.work.catalog.attempted || job.work.rpz.attempted ||
			job.work.currentCatalog.attempted || job.work.manualNext.attempted {
			t.Fatal("unsuccessful worker reached compilation or did not retire")
		}
	case "partial-run":
		if !job.success || !job.work.retired || job.work.manual.attempted || job.work.catalog.attempted || job.work.rpz.attempted {
			t.Fatal("partial run reached compilation or worker did not retire normally")
		}
	case "short-run", "extra-run", "changed-run", "two-runs":
		compiled := tc.name == "changed-run" || tc.name == "two-runs"
		if !job.success || !job.work.retired || job.work.manual.attempted != compiled ||
			job.work.catalog.attempted != compiled || job.work.rpz.attempted != compiled {
			t.Fatalf("%s: unexpected compiler handoff after worker retirement", tc.name)
		}
	}
	if tc.invalidReply() {
		if !job.success || !job.work.retired ||
			job.work.manual.attempted || job.work.catalog.attempted || job.work.rpz.attempted ||
			job.work.currentCatalog.attempted || job.work.manualNext.attempted {
			t.Fatal("invalid reply accepted or worker did not retire normally")
		}
	}
	if edit != nil && (tc.invalidReply() || tc.name == "stale-edit" || tc.name == "exit-nonzero" || tc.name == "exit-signal") {
		if err != ErrInput || starts != 0 || control.count != 0 || c.files.lockHeld ||
			!slices.Equal(c.files.trace, []string{"Updating", "Clean"}) ||
			s.state.acknowledged() != prior || s.state.MaxGeneration != turn.generation || s.state.Settlement != proof {
			t.Fatalf("rejected manual edit reached publication: err=%v trace=%v", err, c.files.trace)
		}
		checkHealth(s.state)
		checkRestart()
		return
	}
	switch tc.name {
	case "reply-short", "reply-repeat", "reply-error", "exit-nonzero", "exit-signal", "partial-run", "malformed", "stale-worker", "missing-receipt", "reversed-receipts", "short-run", "extra-run", "changed-run":
		if err != ErrInput || starts != 0 || control.count != 0 || c.files.lockHeld ||
			!slices.Equal(c.files.trace, []string{"Updating", "Clean"}) || s.state.Failure != "source-rejected" ||
			s.state.acknowledged() != prior || !slices.Equal(s.state.Sources, receipts) ||
			s.state.LastAttempt != turn.now || s.state.LastSuccess != success ||
			s.state.MaxGeneration != turn.generation || s.state.Settlement != proof {
			t.Fatalf("rejected worker reached publication: err=%v trace=%v", err, c.files.trace)
		}
		checkRestart()
		return
	}
	staged := tc.name == "clean-readback"
	if tc.stop != 0 || staged {
		commands := tc.stop
		trace := []string{"Updating", "Pending"}
		if staged {
			commands = len(want)
			trace = append(trace, "Clean")
		} else {
			t.Cleanup(func() { cleanupResolverFixture(t, native) })
		}
		var durable filterState
		if err != ErrUnavailable || starts != commands || control.count != starts ||
			!slices.Equal(c.files.trace, trace) || !c.files.lockHeld ||
			c.files.lockFD != writer || s.disk.held[7] != writer ||
			json.Unmarshal(c.files.nodes[filterNames()[8]].data, &durable) != nil || !sameFilterState(durable, *s.state) ||
			s.state.Phase != "Pending" || s.state.acknowledged() != prior || s.state.Settlement != proof ||
			s.state.LastSuccess != success || !slices.Equal(s.state.Sources, receipts) ||
			durable.Pending == nil || durable.Manifest == nil ||
			durable.Pending.Generation != turn.generation || durable.Pending.Slot != turn.to {
			t.Fatalf("failed control advanced publication: err=%v starts=%d trace=%v", err, starts, c.files.trace)
		}
		if edit != nil {
			checkHealth(&durable)
			if durable.Operation != "Manual" || durable.Manual == prior.Manual ||
				len(durable.Manifest.Runs) != 0 || !slices.Equal(durable.Manifest.Sources, receipts) {
				t.Fatal("interrupted edit lost manual candidate or feed binding")
			}
		} else if durable.LastAttempt != turn.now {
			t.Fatal("interrupted refresh lost the attempt timestamp")
		}
		if turn.to == "a" {
			c.checkUnresolvedRestart(ctx, durable, staged, queued)
			if edit != nil {
				if c.owner.active.control.root.state.acknowledged() != prior {
					t.Fatal("restart refusal changed the loaded revision")
				}
				c.checkSlotTriggers(turn.to, triggers)
			}
			db, manual, rpz := c.paths[filterNames()[6]], c.paths[filterNames()[2]], c.paths["/var/unbound/nomvium"]
			for path, digest := range map[string]string{
				filepath.Join(db, "filter.catalog"):             durable.Pending.Catalog.SHA256,
				filepath.Join(db, "filter.catalog.previous"):    prior.Catalog.SHA256,
				filepath.Join(manual, "filter.manual"):          durable.Manual,
				filepath.Join(manual, "filter.manual.previous"): prior.Manual,
				filepath.Join(rpz, "filter-a.rpz"):              durable.Pending.RPZ.SHA256,
				filepath.Join(rpz, "filter-b.rpz"):              prior.RPZ.SHA256,
			} {
				data, err := os.ReadFile(path)
				if err != nil || publisherDigest(data) != digest {
					t.Fatal("lost candidate or rollback file", path, err)
				}
			}
		}
		if staged {
			return
		}
		if job.closed || job.work.closed || job.work.guard() != nil || !job.work.stableRuns() {
			t.Fatal("lost pending workspace or runs")
		}
		if _, err := job.work.stageEntries(); err != nil {
			t.Fatal("lost pending workspace", err)
		}
		artifacts := map[string]string{"catalog": durable.Pending.Catalog.SHA256, "rpz": durable.Pending.RPZ.SHA256}
		if edit != nil {
			artifacts["manual-next"] = durable.Manual
		}
		for name, digest := range artifacts {
			data, err := os.ReadFile(filepath.Join(work, name))
			if err != nil || publisherDigest(data) != digest {
				t.Fatal("lost sealed artifact", name, err)
			}
		}
		return
	}
	if err != nil || starts != len(want) || control.count != starts || control.known() != nil ||
		!slices.Equal(c.files.trace, []string{"Updating", "Pending", "Clean"}) || c.files.lockHeld ||
		s.state.Slot != turn.to || s.state.AckGeneration != turn.generation || s.state.Previous == nil ||
		*s.state.Previous != prior || s.state.Settlement != publisherDigest(transcript) {
		t.Fatalf("switch to %s: err=%v starts=%d trace=%v", turn.to, err, starts, c.files.trace)
	}
	if edit != nil {
		checkHealth(s.state)
	} else if s.state.LastAttempt != turn.now || s.state.Failure != "" || s.state.LastSuccess != turn.now ||
		len(s.state.Sources) != len(turn.feeds) {
		t.Fatal("refresh did not acknowledge the expected attempt and sources")
	}
	for i, raw := range turn.feeds {
		r := s.state.Sources[i]
		if r.Source != s.policy.Sources[i].Source || r.SHA256 != publisherDigest([]byte(raw)) || r.Bytes != int64(len(raw)) {
			t.Fatalf("wrong source receipt at index %d: %+v", i, r)
		}
	}
	checkRestart()
	c.checkSlotTriggers(turn.to, triggers)
}

func (c *resolverCycle) checkSlotTriggers(slot, triggers string) {
	t := c.t
	t.Helper()
	// Count all triggers so an unexpected earlier entry cannot hide behind a matching suffix.
	data, err := os.ReadFile(filepath.Join(c.paths["/var/unbound/nomvium"], "filter-"+slot+".rpz"))
	if err != nil || bytes.Count(data, []byte(" CNAME ")) != strings.Count(triggers, " CNAME ") || !bytes.HasSuffix(data, []byte(triggers)) {
		t.Fatalf("unexpected slot %s triggers: %q, %v", slot, data, err)
	}
}

func (c *resolverCycle) checkRefreshRestart(ctx context.Context, want *filterState, spent, queued *resolverRestartRequest) {
	c.t.Helper()
	ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
	old, starts, stops := c.owner.active, c.starts, c.stops
	var err error
	if queued == nil {
		err = c.retryRestart(ctx, spent)
	} else {
		if c.files.lockHeld || c.owner.pending != queued || queued.life != old || len(c.requests) != 1 || c.owner.requestRestart() != nil {
			c.t.Fatal("publication lost or displaced the queued restart")
		}
		err = c.owner.restart(ctx, queued, c.stock, c.requests)
		if err == nil && c.owner.restart(ctx, queued, c.stock, c.requests) != ErrNativeQualification {
			c.t.Fatal("consumed request reused after publication")
		}
	}
	if err != nil || c.owner.pending != nil || len(c.requests) != 0 || c.owner.uncertain || c.owner.transitioning ||
		c.owner.active == old || !old.fullyRetired() || c.starts != starts+1 || c.stops != stops+1 ||
		!c.owner.active.loaded || !sameFilterState(*want, *c.owner.active.control.root.state) ||
		!bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) {
		c.t.Fatal("guarded restart changed the refresh ledger", err)
	}
}

// Replace a named input or introduce an unrelated stage. The held writer
// must remain bound to the original lock even if its name now differs.
func (c *resolverCycle) changeReservation(work *filterWork, feed bool, input string, stage *filterNode) func() {
	t := c.t
	t.Helper()
	f := c.files
	writer := f.fd[f.lockFD]
	ledger := bytes.Clone(f.nodes[filterNames()[8]].data)
	if writer == nil {
		t.Fatal("missing writer")
	}
	name := filterNext
	if stage != nil {
		if f.nodes[name] != nil {
			t.Fatal("existing stage before fixture injection")
		}
		f.nodes[name] = stage
	} else {
		idx := map[string]int{"ledger": 8, "policy": 3, "enrollment": 9, "directory": 6, "lock": 7}[input]
		if idx == 0 {
			t.Fatal("invalid reservation fixture", input)
		}
		name = filterNames()[idx]
		prior := f.nodes[name]
		originalBytes := bytes.Clone(prior.data)
		f.replaceInput(input)
		if prior.facts.inode == f.nodes[name].facts.inode || !bytes.Equal(originalBytes, f.nodes[name].data) {
			t.Fatal("expected different identity with identical input bytes")
		}
	}
	replacement := f.nodes[name]
	facts := replacement.facts
	expected := bytes.Clone(replacement.data)
	checkFiles := c.changeWorkspace(work, feed, "")
	return func() {
		if f.nodes[name] != replacement || replacement.facts != facts || !bytes.Equal(expected, replacement.data) ||
			!f.lockHeld || f.fd[f.lockFD] != writer || !bytes.Equal(ledger, f.nodes[filterNames()[8]].data) {
			t.Fatal("replacement, original writer or Updating bytes changed")
		}
		checkFiles()
	}
}

// Simulate directory drift after the worker exits. Check both identity and
// contents after disposal and restart have been refused.
func (c *resolverCycle) changeWorkspace(work *filterWork, feed bool, change string) func() {
	t := c.t
	t.Helper()
	dir := filepath.Join(c.paths[filterNames()[6]], work.name)
	want := make(map[string]string)
	heldRuns := make([]os.FileInfo, len(work.readers))
	if feed {
		if len(work.readers) != filtering.MaxSources {
			t.Fatal("incomplete run inventory")
		}
		for i := 0; i < filtering.MaxSources; i++ {
			name := "run" + strconv.Itoa(i)
			info, err := work.readers[i].file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			heldRuns[i] = info
			want[name] = ""
		}
		want["run0"] = "second.example.\t0\n"
	}
	var checkName func()
	if strings.HasPrefix(change, "directory-") {
		dir, checkName = c.moveWorkspace(work, dir, change)
	} else if change == "extra-member" {
		want["unexpected"] = "unowned"
		if err := os.WriteFile(filepath.Join(dir, "unexpected"), []byte(want["unexpected"]), 0600); err != nil {
			t.Fatal(err)
		}
	} else if change != "" {
		// Move the original outside the workspace, keeping its link count and
		// the publisher's held descriptor intact. A replacement has identical bytes.
		index := 0
		if strings.HasSuffix(change, "-unused") {
			index = filtering.MaxSources - 1
		}
		name := "run" + strconv.Itoa(index)
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want[name] {
			t.Fatal("unexpected original run contents", err)
		}
		if err := os.Rename(path, filepath.Join(t.TempDir(), name)); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(change, "missing-") {
			delete(want, name)
		} else {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			replacement, err := os.Lstat(path)
			if err != nil || os.SameFile(heldRuns[index], replacement) {
				t.Fatal("expected a distinct replacement", err)
			}
		}
	}
	checkFiles := c.checkWorkspaceFiles(dir, want)
	return func() {
		if checkName != nil {
			checkName()
		}
		for i, held := range heldRuns {
			if info, err := work.readers[i].file.Stat(); err != nil || !os.SameFile(held, info) {
				t.Fatal("lost held run", i, err)
			}
		}
		checkFiles()
	}
}

// Move the original without closing the publisher's directory handle. A link
// back to it resolves to the same inode, but must fail the named entry check.
func (c *resolverCycle) moveWorkspace(work *filterWork, path, change string) (string, func()) {
	t := c.t
	t.Helper()
	held, err := work.dir.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	moved := path + ".held"
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	var checkReplacement func()
	switch change {
	case "directory-missing":
	case "directory-replaced":
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "marker"), []byte("unowned"), 0600); err != nil {
			t.Fatal(err)
		}
		checkReplacement = c.checkWorkspaceFiles(path, map[string]string{"marker": "unowned"})
	case "directory-link":
		if err := os.Symlink(filepath.Base(moved), path); err != nil {
			t.Fatal(err)
		}
		if target, err := os.Stat(path); err != nil || !os.SameFile(target, held) {
			t.Fatal("link does not resolve to held workspace", err)
		}
	default:
		t.Fatal("unexpected workspace fault", change)
	}
	named, err := os.Lstat(path)
	if change == "directory-missing" {
		if !os.IsNotExist(err) {
			t.Fatal("workspace name still present", err)
		}
	} else if err != nil || os.SameFile(named, held) {
		t.Fatal("expected different workspace entry", err)
	}
	return moved, func() {
		if info, err := work.dir.Stat("."); err != nil || !os.SameFile(info, held) {
			t.Fatal("lost held workspace", err)
		}
		if info, err := os.Lstat(moved); err != nil || !os.SameFile(info, held) {
			t.Fatal("lost moved workspace", err)
		}
		current, err := os.Lstat(path)
		if change == "directory-missing" {
			if !os.IsNotExist(err) {
				t.Fatal("missing name recreated", err)
			}
			return
		}
		if err != nil || !os.SameFile(current, named) {
			t.Fatal("replacement entry changed", err)
		}
		if checkReplacement != nil {
			checkReplacement()
		} else if dest, err := os.Readlink(path); err != nil || dest != filepath.Base(moved) {
			t.Fatal("workspace link changed", err)
		}
	}
}

func (c *resolverCycle) checkWorkspaceFiles(dir string, want map[string]string) func() {
	t := c.t
	t.Helper()
	original := make(map[string]os.FileInfo)
	for name := range want {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			t.Fatal("missing fixture file", name, err)
		}
		original[name] = info
	}
	return func() {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != len(want) {
			t.Fatal("workspace inventory changed", err)
		}
		for name, expected := range want {
			path := filepath.Join(dir, name)
			info, err := os.Lstat(path)
			if err != nil || !os.SameFile(original[name], info) {
				t.Fatal("workspace member replaced or removed", name, err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != expected {
				t.Fatal("workspace contents changed", name, err)
			}
		}
	}
}

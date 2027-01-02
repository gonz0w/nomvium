// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func TestStockRefreshPublicationRetry(t *testing.T) {
	checkPublicationRestart(t, restartAtRename)
}

func TestStockRefreshQueuedRestart(t *testing.T) {
	checkPublicationRestart(t, restartQueuedBeforeWriter)
}

func checkPublicationRestart(t *testing.T, timing refreshRestartTiming) {
	t.Helper()
	c := resolverCycleWithRoles(t, true, "", true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	restart := refreshFault{restart: timing}
	first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
	c.checkRefreshTurn(ctx, first, restart)
	c.checkRefreshTurn(ctx, refreshTurn{generation: 3, now: 86500, feeds: []string{"bad.example\n"}},
		refreshFault{name: "malformed", restart: timing})

	edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
	c.checkStockTurn(ctx, refreshTurn{generation: 4, now: 86501}, refreshFault{name: "reply-short", restart: timing}, &edit, "")
	c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
	retry := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 2\n", 5, 86502, nil}
	c.checkStockTurn(ctx, retry, restart, &edit, "other.example CNAME .\n")
	c.checkRefreshTurn(ctx, refreshTurn{now: 172899}, refreshFault{name: "early"})
	next := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 6\n", 6, 172900, []string{"first.example\n"}}
	c.checkStockTurn(ctx, next, restart, nil, "other.example CNAME .\n")
	c.checkRestartedRules("ads.example.\texcept\nfirst.example.\texcept\nother.example.\tblock\n",
		"ads.example.\t00\texcept\nfirst.example.\t01\texcept\nother.example.\t00\tmanual\n")
}

// The slot name alone cannot identify the policy when a restart spans
// two switches. Keep one request pending through both writer lifetimes.
func TestStockRefreshSlotRotation(t *testing.T) {
	for _, last := range []string{"feed", "manual"} {
		t.Run(last, func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			old := c.owner.active
			request := c.owner.observeRestart(syscall.SIGUSR1)
			if request == nil || old.control.root.state.Slot != "a" || old.control.root.state.AckGeneration != 1 {
				t.Fatal("expected queued restart on original slot A")
			}
			c.requests <- syscall.SIGUSR1
			first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
			c.checkRefreshTurn(ctx, first, refreshFault{restart: keepRestartQueued})
			c.checkRefreshTurn(ctx, refreshTurn{generation: 3, now: 86500, feeds: []string{"bad.example\n"}},
				refreshFault{name: "malformed", restart: keepRestartQueued})
			if c.owner.pending != request || c.owner.active != old || c.starts != 1 || c.stops != 0 {
				t.Fatal("restart ran before slot reuse")
			}

			back := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 4\nnomvium-rpz-b.\tserial 2\n", 4, 86501, nil}
			finish := refreshFault{restart: consumeQueuedRestart}
			if last == "feed" {
				back.now, back.feeds = 172900, []string{"second.example\n"}
				c.checkRefreshTurn(ctx, back, finish)
				c.checkRestartedRules("ads.example.\texcept\nother.example.\tblock\n",
					"ads.example.\t00\texcept\nother.example.\t00\tmanual\nsecond.example.\t01\tfeed\n")
			} else {
				edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
				c.checkStockTurn(ctx, back, finish, &edit, "other.example CNAME .\n")
				c.checkRestartedRules("ads.example.\texcept\nfirst.example.\texcept\nother.example.\tblock\n",
					"ads.example.\t00\texcept\nfirst.example.\t01\texcept\nother.example.\t00\tmanual\n")
			}
			state := c.owner.active.control.root.state
			if state.Slot != "a" || state.AckGeneration != 4 || state.Previous == nil || state.Previous.Slot != "b" ||
				c.starts != 2 || c.stops != 1 || !old.fullyRetired() {
				t.Fatal("queued restart did not load the new slot A revision exactly once")
			}
			c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
		})
	}
}

func (c *resolverCycle) queueThroughFeed(ctx context.Context) *resolverRestartRequest {
	t := c.t
	t.Helper()
	request := c.owner.observeRestart(syscall.SIGUSR1)
	if request == nil {
		t.Fatal("expected a queued restart")
	}
	c.requests <- syscall.SIGUSR1
	hold := refreshFault{restart: keepRestartQueued}
	first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
	c.checkRefreshTurn(ctx, first, hold)
	return request
}

func (c *resolverCycle) queueAcrossRotation(ctx context.Context) *resolverRestartRequest {
	c.t.Helper()
	request := c.queueThroughFeed(ctx)
	hold := refreshFault{restart: keepRestartQueued}
	back := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 101, nil}
	edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
	c.checkStockTurn(ctx, back, hold, &edit, "other.example CNAME .\n")
	return request
}

// Intercept only the checks between opening the latest policy and stopping
// the original resolver. Delegate successful checks to the stock fixture.
type restartGateFixture struct {
	*sequentialStockQualification
	fault  string
	cancel context.CancelFunc
	calls  []string
}

func (q *restartGateFixture) resourceEnvelope() (filterResourceEnvelope, error) {
	q.calls = append(q.calls, "resources")
	e, err := q.sequentialStockQualification.resourceEnvelope()
	switch q.fault {
	case "resources":
		return filterResourceEnvelope{}, ErrNativeQualification
	case "changed":
		e.p.nofile++
	}
	return e, err
}

func (q *restartGateFixture) admission(s *filterStore, i *publisherInstallation) error {
	q.calls = append(q.calls, "admission")
	if q.fault == "admission" {
		return ErrNativeQualification
	}
	return q.sequentialStockQualification.admission(s, i)
}

func (q *restartGateFixture) stockProfile(s *filterStore) error {
	q.calls = append(q.calls, "profile")
	if q.fault == "profile" {
		return ErrNativeQualification
	}
	if q.fault == "cancel" {
		q.cancel()
	}
	return q.sequentialStockQualification.stockProfile(s)
}

func TestStockRefreshRestartGates(t *testing.T) {
	for _, tc := range []struct {
		fault string
		calls []string
		want  error
	}{
		{"resources", []string{"resources"}, ErrNativeQualification},
		{"changed", []string{"resources"}, ErrNativeQualification},
		{"admission", []string{"resources", "admission"}, ErrNativeQualification},
		{"profile", []string{"resources", "admission", "profile"}, ErrNativeQualification},
		{"cancel", []string{"resources", "admission", "profile"}, context.Canceled},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			o := c.owner
			old, ordinal := o.active, o.ordinal
			request := c.queueAcrossRotation(ctx)
			ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
			var want filterState
			if json.Unmarshal(ledger, &want) != nil || want.Phase != "Clean" || want.Slot != "a" || want.AckGeneration != 3 {
				t.Fatal("missing rotated Clean revision")
			}
			attempt, stop := context.WithCancel(ctx)
			defer stop()
			q := &restartGateFixture{sequentialStockQualification: c.stock, fault: tc.fault, cancel: stop}
			helpers := c.helpers
			err := o.restart(attempt, request, q, c.requests)
			if err != tc.want || !slices.Equal(q.calls, tc.calls) {
				t.Fatalf("restart checks %v, result %v", q.calls, err)
			}
			if o.active != old || o.ordinal != ordinal || !old.loaded || old.frozen || old.opening != nil ||
				o.uncertain || o.transitioning || o.pending != nil || len(c.requests) != 0 || c.helpers != helpers ||
				c.starts != 1 || c.stops != 0 || c.files.lockHeld || len(c.files.fd) != 0 ||
				!bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) {
				t.Fatal("refusal disturbed the original resolver, retained resources or changed the ledger")
			}
			c.checkRefreshRestart(ctx, &want, request, nil)
			c.checkSlotTriggers("a", "other.example CNAME .\n")
			c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
		})
	}
}

func TestStockRefreshRevisionDrift(t *testing.T) {
	for _, pair := range []struct{ dir, current, previous string }{
		{filterNames()[6], "filter.catalog", "filter.catalog.previous"},
		{filterNames()[2], "filter.manual", "filter.manual.previous"},
		{"/var/unbound/nomvium", "filter-a.rpz", "filter-b.rpz"},
	} {
		for _, name := range []string{pair.current, pair.previous} {
			t.Run(name, func(t *testing.T) {
				c := resolverCycleWithRoles(t, true, "", true)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				old := c.owner.active
				request := c.queueAcrossRotation(ctx)

				// Substitute actual bytes from the other revision on the same inode.
				other := pair.previous
				if name == pair.previous {
					other = pair.current
				}
				path := filepath.Join(c.paths[pair.dir], name)
				original, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mixed, err := os.ReadFile(filepath.Join(c.paths[pair.dir], other))
				if err != nil || bytes.Equal(original, mixed) {
					t.Fatal("expected distinct revision artifacts", err)
				}
				ledger := bytes.Clone(c.files.nodes[filterNames()[8]].data)
				var want filterState
				if json.Unmarshal(ledger, &want) != nil || want.Phase != "Clean" || want.Slot != "a" || want.AckGeneration != 3 {
					t.Fatal("missing rotated Clean revision")
				}
				if err := os.WriteFile(path, mixed, 0o600); err != nil {
					t.Fatal(err)
				}
				o := c.owner
				if err := o.restart(ctx, request, c.stock, c.requests); err != ErrUnavailable ||
					o.active != old || !old.loaded || old.frozen || old.opening != nil || o.uncertain || o.transitioning ||
					o.pending != nil || len(c.requests) != 0 || c.starts != 1 || c.stops != 0 || c.files.lockHeld || len(c.files.fd) != 0 {
					t.Fatal("mixed revision disturbed the serving resolver", err)
				}
				if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, mixed) || !bytes.Equal(ledger, c.files.nodes[filterNames()[8]].data) {
					t.Fatal("refusal changed the artifact or ledger", err)
				}

				// Only the fixture restores the file. Retry must reopen the latest revision.
				if err := os.WriteFile(path, original, 0o600); err != nil {
					t.Fatal(err)
				}
				c.checkRefreshRestart(ctx, &want, request, nil)
				c.checkSlotTriggers("a", "other.example CNAME .\n")
				c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
				c.checkRestartedRules("ads.example.\texcept\nfirst.example.\texcept\nother.example.\tblock\n",
					"ads.example.\t00\texcept\nfirst.example.\t01\texcept\nother.example.\t00\tmanual\n")
			})
		}
	}
}

func TestStockRefreshQueuedRefusal(t *testing.T) {
	faults := interruptedReturnFaults()
	for _, f := range workerHandoffFaults(false) {
		if f.name == "" && (f.retirement != "" || f.unexpectedStage()) {
			faults = append(faults, f)
		}
	}
	for _, role := range []string{"feed", "manual"} {
		for _, fault := range faults {
			t.Run(role+"/"+fault.handoffName(), func(t *testing.T) {
				c := resolverCycleWithRoles(t, true, "", true)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
				c.checkRefreshTurn(ctx, first, refreshFault{})
				old := c.owner.active
				prior := old.control.root.state.acknowledged()
				fault.restart = restartQueuedBeforeWriter
				next := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 86500, nil}
				if role == "feed" {
					next.feeds = []string{"second.example\n"}
					c.checkRefreshTurn(ctx, next, fault)
				} else {
					edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
					c.checkStockTurn(ctx, next, fault, &edit, "other.example CNAME .\n")
				}
				if c.owner.active != old || old.control.root.state.acknowledged() != prior || c.owner.pending != nil || len(c.requests) != 0 {
					t.Fatal("interrupted publication displaced the acknowledged resolver or retained a request")
				}
				c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
			})
		}
	}
}

func TestStockRefreshManagementExit(t *testing.T) {
	for _, fault := range workerHandoffFaults(false) {
		t.Run(fault.handoffName(), func(t *testing.T) {
			c := resolverCycleWithRoles(t, true, "", true)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
			c.checkRefreshTurn(ctx, first, refreshFault{})
			c.checkRefreshTurn(ctx, refreshTurn{generation: 3, now: 86500, feeds: []string{"bad.example\n"}}, refreshFault{name: "malformed"})

			// A valid edit and confirmed logout alone cannot authorize publication.
			edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
			c.checkStockTurn(ctx, refreshTurn{generation: 4, now: 86501}, fault, &edit, "")
			c.checkRestartedRules("ads.example.\texcept\nother.example.\tblock\n",
				"ads.example.\t00\texcept\nfirst.example.\t01\tfeed\nother.example.\t00\tmanual\n")
			c.checkSlotTriggers("b", "first.example CNAME .\nother.example CNAME .\n")
			if fault.needsRecovery() {
				return
			}

			// A confirmed failure spends only the manual generation. Retry the
			// same edit immediately and keep the original feed retry deadline.
			retry := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 2\n", 5, 86502, nil}
			c.checkStockTurn(ctx, retry, fault.retryDelivery(), &edit, "other.example CNAME .\n")
			c.checkRefreshTurn(ctx, refreshTurn{now: 172899}, refreshFault{name: "early"})
			next := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 6\n", 6, 172900, []string{"first.example\n"}}
			c.checkStockTurn(ctx, next, refreshFault{}, nil, "other.example CNAME .\n")
			c.checkRestartedRules("ads.example.\texcept\nfirst.example.\texcept\nother.example.\tblock\n",
				"ads.example.\t00\texcept\nfirst.example.\t01\texcept\nother.example.\t00\tmanual\n")
		})
	}
}

func TestStockRefreshManualException(t *testing.T) {
	checkManualException(t, refreshFault{})
}

func TestStockRefreshInterruptedManualException(t *testing.T) {
	for _, fault := range interruptedReturnFaults() {
		t.Run(fault.name, func(t *testing.T) {
			checkManualException(t, fault)
		})
	}
}

func checkManualException(t *testing.T, fault refreshFault) {
	t.Helper()
	c := resolverCycleWithRoles(t, true, "", true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	first := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{"first.example\n"}}
	c.checkRefreshTurn(ctx, first, refreshFault{})
	rejected := refreshTurn{"b", "a", "", 3, 86500, []string{"bad.example\n"}}
	c.checkRefreshTurn(ctx, rejected, refreshFault{name: "malformed"})

	// A stale request spends a generation. A fresh request can still edit
	// the last good policy without waiting for another daily feed attempt.
	edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
	c.checkStockTurn(ctx, refreshTurn{generation: 4, now: 86501}, refreshFault{name: "stale-edit"}, &edit, "")
	manual := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 2\n", 5, 86502, nil}
	c.checkStockTurn(ctx, manual, fault, &edit, "other.example CNAME .\n")
	checkRules := func(wantCatalog string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(c.paths[filterNames()[2]], "filter.manual"))
		if err != nil || string(data) != "ads.example.\texcept\nfirst.example.\texcept\nother.example.\tblock\n" ||
			(fault.name == "" && c.owner.active.control.root.state.AckManual != publisherDigest(data)) {
			t.Fatal("manual exception was not retained", err)
		}
		catalog, err := os.ReadFile(filepath.Join(c.paths[filterNames()[6]], "filter.catalog"))
		if err != nil || string(catalog) != wantCatalog || (fault.name == "" && c.owner.active.control.root.state.Catalog.SHA256 != publisherDigest(catalog)) {
			t.Fatalf("wrong feed provenance after manual edit: %q, %v", catalog, err)
		}
	}
	const prefix = "NVFILTER2\nads.example.\t00\texcept\nfirst.example.\t01\texcept\n"
	checkRules(prefix + "other.example.\t00\tmanual\n")
	// Pending files belong to the proposed revision. The loaded resolver
	// still acknowledges the previous manual rules and catalog.
	if fault.name != "" {
		return
	}
	c.checkRefreshTurn(ctx, refreshTurn{now: 172899}, refreshFault{name: "early"})
	retry := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 6\n", 6, 172900,
		[]string{"first.example\nnext.example\n"}}
	c.checkStockTurn(ctx, retry, refreshFault{}, nil, "next.example CNAME .\nother.example CNAME .\n")
	checkRules(prefix + "next.example.\t01\tfeed\nother.example.\t00\tmanual\n")
}

func (c *resolverCycle) queueThroughManualRecovery(ctx context.Context, data string) *resolverRestartRequest {
	c.t.Helper()
	const edited = "nomvium-rpz-a.\tserial 5\n"
	const current = "nomvium-rpz-b.\tserial 6\n"
	request := c.queueThroughFeed(ctx)
	hold := refreshFault{restart: keepRestartQueued}
	c.checkRefreshTurn(ctx, refreshTurn{generation: 3, now: 86500, feeds: []string{"bad.example\n"}},
		refreshFault{name: "malformed", restart: keepRestartQueued})
	edit := filtering.ManualEdit{Name: "first.example.", Action: "except"}
	c.checkStockTurn(ctx, refreshTurn{generation: 4, now: 86501},
		refreshFault{name: "stale-edit", restart: keepRestartQueued}, &edit, "")
	c.checkStockTurn(ctx, refreshTurn{"b", "a", edited + "nomvium-rpz-b.\tserial 2\n", 5, 86502, nil},
		hold, &edit, "other.example CNAME .\n")
	checkEdited := c.publishedPairCheck("a", "b", 5)
	c.checkRefreshTurn(ctx, refreshTurn{now: 172899}, refreshFault{name: "early", restart: keepRestartQueued})
	checkEdited()
	c.checkStockTurn(ctx, refreshTurn{"a", "b", edited + current, 6, 172900, []string{data}},
		hold, nil, "next.example CNAME .\nother.example CNAME .\n")
	return request
}

func (c *resolverCycle) checkRecoveredFeed(data string) {
	c.t.Helper()
	state := c.owner.active.control.root.state
	if state.LastAttempt != 172900 || state.LastSuccess != 172900 || state.Failure != "" ||
		len(state.Sources) != 1 || state.Sources[0].Bytes != int64(len(data)) ||
		state.Sources[0].SHA256 != publisherDigest([]byte(data)) {
		c.t.Fatal("replacement lost recovered feed health or receipt")
	}
}

func TestStockRefreshQueuedManualRecovery(t *testing.T) {
	const (
		manual  = "ads.example.\texcept\nfirst.example.\texcept\nother.example.\tblock\n"
		edited  = "nomvium-rpz-a.\tserial 5\n"
		current = "nomvium-rpz-b.\tserial 6\n"
	)
	for _, feed := range []struct{ name, data, mask string }{
		{"retained", "first.example\nnext.example\n", "01"},
		{"withdrawn", "next.example\n", "00"},
	} {
		for _, tc := range []struct {
			name, reply string
			accept      bool
		}{
			{"current", edited + current, true},
			{"reordered", current + edited, true},
			{"prior-feed", edited + "nomvium-rpz-b.\tserial 2\n", false},
			{"rejected-feed", edited + "nomvium-rpz-b.\tserial 3\n", false},
			{"stale-edit", edited + "nomvium-rpz-b.\tserial 4\n", false},
			{"manual", edited + "nomvium-rpz-b.\tserial 5\n", false},
			{"wrong-slot", "nomvium-rpz-a.\tserial 6\nnomvium-rpz-b.\tserial 2\n", false},
		} {
			t.Run(feed.name+"/"+tc.name, func(t *testing.T) {
				c := resolverCycleWithRoles(t, true, "", true)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				request := c.queueThroughManualRecovery(ctx, feed.data)
				checkRecovered := c.publishedPairCheck("b", "a", 6)
				c.checkReplacementSerial(ctx, request, "b", 6, tc.reply, tc.accept)
				checkRecovered()
				c.checkSlotTriggers("a", "other.example CNAME .\n")
				c.checkRestartedRules(manual, "ads.example.\t00\texcept\nfirst.example.\t"+feed.mask+
					"\texcept\nnext.example.\t01\tfeed\nother.example.\t00\tmanual\n")
				c.checkRecoveredFeed(feed.data)
			})
		}
	}
}

func TestStockRefreshQueuedExceptionRemoval(t *testing.T) {
	const (
		current  = "nomvium-rpz-a.\tserial 7\n"
		previous = "nomvium-rpz-b.\tserial 6\n"
		base     = "next.example CNAME .\nother.example CNAME .\n"
	)
	for _, feed := range []struct{ name, data, triggers, row string }{
		{"retained", "first.example\nnext.example\n", "first.example CNAME .\n" + base, "first.example.\t01\tfeed\n"},
		{"withdrawn", "next.example\n", base, ""},
	} {
		for _, tc := range []struct {
			name, reply string
			accept      bool
		}{
			{"current", current + previous, true},
			{"reordered", previous + current, true},
			{"old-exception", "nomvium-rpz-a.\tserial 5\n" + previous, false},
			{"rollback", "nomvium-rpz-a.\tserial 6\n" + previous, false},
			{"wrong-slot", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 7\n", false},
		} {
			t.Run(feed.name+"/"+tc.name, func(t *testing.T) {
				c := resolverCycleWithRoles(t, true, "", true)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				request := c.queueThroughManualRecovery(ctx, feed.data)
				remove := filtering.ManualEdit{Name: "first.example.", Action: "remove"}
				c.checkStockTurn(ctx, refreshTurn{"b", "a", current + previous, 7, 172901, nil},
					refreshFault{restart: keepRestartQueued}, &remove, feed.triggers)
				checkPublished := c.publishedPairCheck("a", "b", 7)
				c.checkReplacementSerial(ctx, request, "a", 7, tc.reply, tc.accept)
				checkPublished()
				c.checkSlotTriggers("a", feed.triggers)
				c.checkSlotTriggers("b", base)
				c.checkRestartedRules("ads.example.\texcept\nother.example.\tblock\n",
					"ads.example.\t00\texcept\n"+feed.row+"next.example.\t01\tfeed\nother.example.\t00\tmanual\n")
				c.checkRecoveredFeed(feed.data)
			})
		}
	}
}

func (c *resolverCycle) checkRestartedRules(manual, catalog string) {
	t := c.t
	t.Helper()
	state := c.owner.active.control.root.state
	for _, file := range []struct{ dir, name, want, digest string }{
		{filterNames()[2], "filter.manual", manual, state.AckManual},
		{filterNames()[6], "filter.catalog", "NVFILTER2\n" + catalog, state.Catalog.SHA256},
	} {
		data, err := os.ReadFile(filepath.Join(c.paths[file.dir], file.name))
		if err != nil || string(data) != file.want || publisherDigest(data) != file.digest {
			t.Fatalf("unexpected %s after restart: %q, %v", file.name, data, err)
		}
	}
}

func TestStockRefreshExactAliasException(t *testing.T) {
	hosts := filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://hosts.example/list"}
	c := resolverCycleWithRoles(t, true, "", true, hosts)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	// These are independent QNAME triggers. Following a CNAME chain is a
	// separate native resolver check.
	const (
		alias         = "alias.ads.example."
		target        = "target.ads.example."
		aliasTrigger  = "alias.ads.example CNAME .\n"
		neighbors     = "child.alias.ads.example CNAME .\nother.example CNAME .\n"
		targetTrigger = "target.ads.example CNAME .\n"
		ads           = "ads.example.\texcept\n"
		other         = "other.example.\tblock\n"
		exceptAlias   = ads + alias + "\texcept\n" + other
		exceptTarget  = target + "\texcept\n"
		prefix        = "ads.example.\t00\texcept\nalias.ads.example.\t"
		middle        = "\nchild.alias.ads.example.\t01\tfeed\nother.example.\t00\tmanual\ntarget.ads.example.\t"
	)
	initial := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100,
		[]string{"alias.ads.example\nchild.alias.ads.example\n", ":: ALIAS.ads.example target.ads.example\n"}}
	c.checkStockTurn(ctx, initial, refreshFault{}, nil, aliasTrigger+neighbors+targetTrigger)
	c.checkRestartedRules(ads+other, prefix+"03\tfeed"+middle+"02\tfeed\n")

	edit := filtering.ManualEdit{Name: alias, Action: "except"}
	c.checkStockTurn(ctx, refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 101, nil},
		refreshFault{}, &edit, neighbors+targetTrigger)
	c.checkRestartedRules(exceptAlias, prefix+"03\texcept"+middle+"02\tfeed\n")

	// Moving the overlap to the target must not move the exception.
	next := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 4\n", 4, 86500,
		[]string{"child.alias.ads.example\ntarget.ads.example\n", "0.0.0.0 target.ads.example alias.ads.example\n"}}
	c.checkStockTurn(ctx, next, refreshFault{}, nil, neighbors+targetTrigger)
	c.checkRestartedRules(exceptAlias, prefix+"02\texcept"+middle+"03\tfeed\n")

	edit = filtering.ManualEdit{Name: target, Action: "except"}
	c.checkStockTurn(ctx, refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 4\n", 5, 86501, nil},
		refreshFault{}, &edit, neighbors)
	c.checkRestartedRules(exceptAlias+exceptTarget, prefix+"02\texcept"+middle+"03\texcept\n")

	edit = filtering.ManualEdit{Name: alias, Action: "block"}
	c.checkStockTurn(ctx, refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 6\n", 6, 86502, nil},
		refreshFault{}, &edit, aliasTrigger+neighbors)
	c.checkRestartedRules(ads+alias+"\tblock\n"+other+exceptTarget, prefix+"02\tmanual"+middle+"03\texcept\n")

	edit = filtering.ManualEdit{Name: target, Action: "remove"}
	c.checkStockTurn(ctx, refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 7\nnomvium-rpz-b.\tserial 6\n", 7, 86503, nil},
		refreshFault{}, &edit, aliasTrigger+neighbors+targetTrigger)
	c.checkRestartedRules(ads+alias+"\tblock\n"+other, prefix+"02\tmanual"+middle+"03\tfeed\n")
}

func TestStockRefreshProtectedManualBlocks(t *testing.T) {
	c := resolverCycleWithRoles(t, true, "", true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	// Exact infrastructure and feed hosts do not protect their children.
	// The private suffix lan. covers x.lan. but does not cover x.plan.
	const (
		neighbors = "child.feeds.example\nchild.ns.example\nx.plan\n"
		protected = "feeds.example\nns.example\nx.lan\n"
		triggers  = "child.feeds.example CNAME .\nchild.ns.example CNAME .\nother.example CNAME .\nx.plan CNAME .\n"
		prefix    = "ads.example.\t00\texcept\nchild.feeds.example.\t01\tfeed\nchild.ns.example.\t01\tfeed\n"
		middle    = "other.example.\t00\tmanual\n"
		suffix    = "x.plan.\t01\tfeed\n"
		listed    = prefix + "feeds.example.\t01\tprotected\nns.example.\t01\tprotected\n" + middle + "x.lan.\t01\tprotected\n" + suffix
		unlisted  = prefix + "feeds.example.\t00\tprotected\nns.example.\t00\tprotected\n" + middle + "x.lan.\t00\tprotected\n" + suffix
		ads       = "ads.example.\texcept\n"
		other     = "other.example.\tblock\n"
		feed      = "feeds.example.\tblock\n"
		ns        = "ns.example.\tblock\n"
		private   = "x.lan.\tblock\n"
		all       = ads + feed + ns + other + private
	)

	initial := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100, []string{neighbors + protected}}
	c.checkStockTurn(ctx, initial, refreshFault{}, nil, triggers)
	c.checkRestartedRules(ads+other, listed)

	block := func(turn refreshTurn, name, manual string) {
		t.Helper()
		c.checkStockTurn(ctx, turn, refreshFault{}, &filtering.ManualEdit{Name: name, Action: "block"}, triggers)
		c.checkRestartedRules(manual, listed)
	}
	block(refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 101, nil}, "x.lan.", ads+other+private)
	block(refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 4\n", 4, 102, nil}, "ns.example.", ads+ns+other+private)
	block(refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 4\n", 5, 103, nil}, "feeds.example.", all)

	// A feed withdrawal clears the bits, but the stored manual blocks
	// still cannot emit triggers. Relisting restores only the bits.
	withdraw := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 5\nnomvium-rpz-b.\tserial 6\n", 6, 86500, []string{neighbors}}
	c.checkStockTurn(ctx, withdraw, refreshFault{}, nil, triggers)
	c.checkRestartedRules(all, unlisted)
	restore := refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 7\nnomvium-rpz-b.\tserial 6\n", 7, 172900, []string{protected + neighbors}}
	c.checkStockTurn(ctx, restore, refreshFault{}, nil, triggers)
	c.checkRestartedRules(all, listed)
}

func TestStockRefreshManualRemoval(t *testing.T) {
	hosts := filtering.EnrolledSource{Source: filtering.Source{ID: "two", Format: "hosts"}, URL: "https://hosts.example/list"}
	c := resolverCycleWithRoles(t, true, "", true, hosts)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	const (
		ads    = "ads.example.\texcept\n"
		first  = "first.example.\texcept\n"
		other  = "other.example.\tblock\n"
		block  = "other.example.\t00\tmanual\n"
		shared = "ads.example.\t03\texcept\nfirst.example.\t03\texcept\n" + block
		second = "second.example.\t01\tfeed\n"
	)
	initial := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\tserial 2\n", 2, 100,
		[]string{"ads.example\nfirst.example\n", ":: first.example ads.example\n"}}
	c.checkRefreshTurn(ctx, initial, refreshFault{})
	c.checkRestartedRules(ads+other, "ads.example.\t03\texcept\nfirst.example.\t03\tfeed\n"+block)
	exclude := filtering.ManualEdit{Name: "first.example.", Action: "except"}
	c.checkStockTurn(ctx, refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 2\n", 3, 101, nil},
		refreshFault{}, &exclude, "other.example CNAME .\n")
	c.checkRestartedRules(ads+first+other, shared)

	// Neither exception may lose a source bit on a partial replacement.
	replacement := []string{"second.example\n", ":: first.example\n"}
	c.checkRefreshTurn(ctx, refreshTurn{"a", "b", "", 4, 86500, replacement}, refreshFault{name: "malformed"})
	c.checkRestartedRules(ads+first+other, shared)
	const triggers = "other.example CNAME .\nsecond.example CNAME .\n"
	c.checkStockTurn(ctx, refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 3\nnomvium-rpz-b.\tserial 5\n", 5, 172900, replacement},
		refreshFault{}, nil, triggers)
	c.checkRestartedRules(ads+first+other, "ads.example.\t00\texcept\nfirst.example.\t02\texcept\n"+block+second)

	// Removing each override must reveal only the latest accepted sources.
	remove := func(turn refreshTurn, name, want string) {
		t.Helper()
		c.checkStockTurn(ctx, turn, refreshFault{}, &filtering.ManualEdit{Name: name, Action: "remove"}, want)
	}
	remove(refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 6\nnomvium-rpz-b.\tserial 5\n", 6, 172901, nil}, "ads.example.", triggers)
	c.checkRestartedRules(first+other, "first.example.\t02\texcept\n"+block+second)
	remove(refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 6\nnomvium-rpz-b.\tserial 7\n", 7, 172902, nil}, "first.example.", "first.example CNAME .\n"+triggers)
	c.checkRestartedRules(other, "first.example.\t02\tfeed\n"+block+second)
	remove(refreshTurn{"b", "a", "nomvium-rpz-a.\tserial 8\nnomvium-rpz-b.\tserial 7\n", 8, 172903, nil}, "other.example.", "first.example CNAME .\nsecond.example CNAME .\n")
	c.checkRestartedRules("", "first.example.\t02\tfeed\n"+second)

	// A later feed can reintroduce a name without reviving its old exception.
	returning := refreshTurn{"a", "b", "nomvium-rpz-a.\tserial 8\nnomvium-rpz-b.\tserial 9\n", 9, 259300,
		[]string{"ads.example\n", ":: ads.example first.example\n"}}
	c.checkStockTurn(ctx, returning, refreshFault{}, nil, "ads.example CNAME .\nfirst.example CNAME .\n")
	c.checkRestartedRules("", "ads.example.\t03\tfeed\nfirst.example.\t02\tfeed\n")
}

type stockManualQualification struct {
	refreshQualification
	store *filterStore
	input *os.File
}

func (c *resolverCycle) manualQualification(s *filterStore) *stockManualQualification {
	c.t.Helper()
	input, err := os.CreateTemp(c.t.TempDir(), "operator-")
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() {
		if err := input.Close(); err != nil {
			c.t.Error(err)
		}
	})
	return &stockManualQualification{refreshQualification{c.stock}, s, input}
}

func (q *stockManualQualification) manualAdmission(s *filterStore, input *os.File) error {
	if s != q.store || input != q.input {
		return ErrNativeQualification
	}
	return nil
}

func (q *stockManualQualification) resourceEnvelope() (filterResourceEnvelope, error) {
	e, err := q.refreshQualification.resourceEnvelope()
	e.management = e.updater
	return e, err
}

func (q *stockManualQualification) executableDigest(path string) (string, error) {
	if path == filterManagementPath {
		return strings.Repeat("7", 64), nil
	}
	return q.refreshQualification.executableDigest(path)
}

// Intercept the M process boundary. Use the real one-request CLI handler
// with a synthetic login and the publisher's framed current revision.
func (c *resolverCycle) connectManagement(ctx context.Context, job *filterUpdaterJob, turn refreshTurn, edit filtering.ManualEdit, fault refreshFault) *filterChannelFixture {
	stale := fault.name == "stale-edit"
	t, s := c.t, job.root
	t.Helper()
	c.connectWork(job)
	channel := &filterChannelFixture{}
	var completed bool
	channel.consume = func(frame []byte) error {
		h, err := filtering.ReadManualHello(bytes.NewReader(frame))
		want := filtering.ManualBinding{
			Binding: filtering.Binding{Policy: s.policyHash, Incarnation: s.policy.Incarnation, Generation: turn.generation},
			Base:    s.state.AckGeneration, Manual: s.state.AckManual, Catalog: s.state.Catalog,
		}
		if err != nil || h.Binding != want || h.Principal != s.policy.Principal || h.Reference != s.policy.Reference || !s.updatingCurrent() {
			t.Fatal("wrong manual reservation or revision", err)
		}
		if stale {
			want.Base--
		}
		body, err := json.Marshal(filterManualInput{Version: 1, Current: want, Edit: edit})
		if err != nil {
			t.Fatal(err)
		}
		m, provider, bootstrap, _ := httpFixture(t, map[string]any{})
		bootstrap.value.policy = s.policy.Reference
		provider.arrange(int64(0), []string{"zero", "all255"})
		raw := publicPattern("ascending")
		secret := base64.RawURLEncoding.EncodeToString(raw[:])
		if _, err := job.input.WriteString(secret + "\n" + string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := job.input.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		err = runFilterManualCLI(ctx, bootstrap, job.input, &channel.Buffer, h)
		if stale && err != ErrCLIUnavailable || !stale && err != nil || m.state.authenticated != 0 ||
			bytes.Contains(channel.Bytes(), []byte(secret)) {
			t.Fatal("unexpected manual CLI outcome", err)
		}
		completed = true
		return nil
	}
	calls := c.owner.calls.control.publisherOSCalls
	calls.pair = func() (publisherDeadlineChannel, *os.File, error) {
		f, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		return channel, f, err
	}
	calls.start = func(path string, args []string, attr *os.ProcAttr) (*os.Process, error) {
		if path != publisherEntryPath || !slices.Equal(args, []string{publisherEntryPath, "filter-management"}) ||
			len(attr.Files) != 4 || attr.Files[0] != job.input || attr.Sys == nil || attr.Sys.Credential == nil ||
			attr.Sys.Credential.Uid != s.policy.ManagementUID || attr.Sys.Credential.Gid != s.policy.ManagementGID ||
			len(job.work.writers) != 0 || len(job.work.readers) != 0 || s.state.Operation != "Manual" || !s.updatingCurrent() {
			t.Fatal("wrong management launch or feed descriptors inherited")
		}
		return &os.Process{Pid: 322}, nil
	}
	calls.wait4 = func(pid int, status *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
		if pid != 322 || !completed {
			t.Fatal("unexpected management wait")
		}
		if !stale && !fault.invalidReply() && (job.edit == nil || *job.edit != edit) {
			t.Fatal("management wait preceded the authenticated edit")
		}
		*status = 0
		if fault.retirement == "wait-unknown" {
			return 0, syscall.ECHILD
		}
		switch fault.name {
		case "stale-edit", "exit-nonzero":
			*status = 1 << 8
		case "exit-signal":
			*status = syscall.WaitStatus(syscall.SIGTERM)
		}
		return pid, nil
	}
	job.calls = &calls
	return channel
}

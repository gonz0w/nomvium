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
func (c *resolverCycle) connectManagement(ctx context.Context, job *filterUpdaterJob, turn refreshTurn, edit filtering.ManualEdit, stale bool) *filterChannelFixture {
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
		*status = 0
		if stale {
			*status = 1 << 8
		}
		return pid, nil
	}
	job.calls = &calls
	return channel
}

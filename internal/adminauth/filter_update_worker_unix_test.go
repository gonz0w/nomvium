// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type filterChannelFixture struct {
	bytes.Buffer
	consume       func([]byte) error
	onDeadline    func()
	beforeRead    func() error
	beforeWrite   func() error
	deadline      time.Time
	frameSize     int
	sawReplyFault bool
	failClose     bool
	closeCount    int
	writes        int
	fault         string
}

func (c *filterChannelFixture) Write(b []byte) (int, error) {
	c.writes++
	if c.beforeWrite != nil {
		if e := c.beforeWrite(); e != nil {
			return 0, e
		}
	}
	if e := c.consume(b); e != nil {
		return 0, e
	}
	return len(b), nil
}
func (c *filterChannelFixture) Read(b []byte) (int, error) {
	if c.beforeRead != nil {
		if e := c.beforeRead(); e != nil {
			return 0, e
		}
	}
	if c.fault == "fragmented-eof" && len(b) > 1 {
		b = b[:1]
	}
	n, err := c.Buffer.Read(b)
	if (c.fault == "reply-short" && err == io.EOF) || (c.fault == "reply-repeat" && n > 0 && c.Buffer.Len() < c.frameSize) {
		c.sawReplyFault = true
	}
	if c.fault == "fragmented-eof" && n > 0 && c.Buffer.Len() == 0 {
		return n, io.EOF
	}
	if c.fault == "reply-error" && n > 0 && c.Buffer.Len() == 0 {
		c.sawReplyFault = true
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}
func (c *filterChannelFixture) Close() error {
	c.closeCount++
	if c.closeCount != 1 {
		panic("repeated privatechannel close")
	}
	if c.failClose || c.fault == "close" || c.fault == "setup-cancel-close" {
		return ErrUnavailable
	}
	return nil
}
func (c *filterChannelFixture) SetDeadline(t time.Time) error {
	if t.IsZero() {
		return ErrInput
	}
	c.deadline = t
	if c.onDeadline != nil {
		c.onDeadline()
	}
	return nil
}

// Only for handles on test-owned temporary files retained after assertions.
func closeFilterWorkFixture(t *testing.T, work *filterWork) {
	t.Helper()
	if work == nil {
		return
	}
	closeFile := func(item *filterHeldFile) {
		if !item.attempted {
			if err := item.close(); err != nil {
				t.Error(err)
			}
		}
	}
	for _, group := range [][]filterHeldFile{work.writers, work.readers} {
		for i := range group {
			closeFile(&group[i])
		}
	}
	for _, item := range []*filterHeldFile{&work.catalog, &work.rpz, &work.manualNext, &work.manual, &work.currentCatalog, &work.dirSync, &work.baseSync} {
		closeFile(item)
	}
	if work.dir != nil && !work.dirCloseTried {
		if err := work.dir.Close(); err != nil {
			t.Error(err)
		}
	}
	if work.base != nil && !work.baseCloseTried {
		if err := work.base.Close(); err != nil {
			t.Error(err)
		}
	}
}

// The fixture policy enrolls a distinct updater image. All other image
// observations continue through the guarded resolver fixture.
type refreshQualification struct{ *sequentialStockQualification }

func (q refreshQualification) executableDigest(path string) (string, error) {
	if path == filterUpdaterPath {
		return strings.Repeat("d", 64), nil
	}
	return q.sequentialStockQualification.executableDigest(path)
}

func (c *resolverCycle) connectWork(job *filterUpdaterJob) {
	t := c.t
	t.Helper()
	base := c.paths[filterNames()[6]]
	manual := filepath.Join(c.paths[filterNames()[2]], "filter.manual")
	job.workCalls = &filterWorkCalls{
		openBase:   func() (*os.Root, error) { return os.OpenRoot(base) },
		statBase:   func() (os.FileInfo, error) { return os.Stat(base) },
		openManual: func() (*os.File, error) { return os.Open(manual) },
		manualStat: func() (os.FileInfo, error) { return os.Lstat(manual) },
		facts:      c.owner.currentCalls().facts,
		sync:       func(*os.File) error { return nil },
	}
	t.Cleanup(func() { closeFilterWorkFixture(t, job.work) })
}

// Intercept process creation, transport, metadata and sync. The publisher
// writes its real request, closes its write ends and consumes the runs
// produced through the simulated child's inherited descriptors.
func (c *resolverCycle) connectUpdater(job *filterUpdaterJob, turn refreshTurn, tc refreshFault) *filterChannelFixture {
	fault := tc.name
	c.connectWork(job)
	t, s := c.t, job.root
	t.Helper()
	channel := &filterChannelFixture{}
	var writers []*os.File
	closeWriters := func() {
		for _, f := range writers {
			if err := f.Close(); err != nil {
				t.Error(err)
			}
		}
		writers = nil
	}
	t.Cleanup(closeWriters)
	channel.consume = func(frame []byte) error {
		req, err := filtering.ReadWorkerRequest(bytes.NewReader(frame))
		want := filtering.Binding{Policy: s.policyHash, Incarnation: s.policy.Incarnation, Generation: turn.generation}
		if err != nil || req.Binding != want || len(req.Sources) != len(turn.feeds) || !slices.Equal(req.Sources, s.policy.Sources) ||
			len(writers) != filtering.MaxSources || !s.updatingCurrent() {
			t.Fatal("wrong updater request or reservation", err)
		}
		var runs [filtering.MaxSources]io.Writer
		for i, w := range writers {
			runs[i] = w
		}
		inputs := make([]filtering.Input, len(req.Sources))
		for i, source := range req.Sources {
			raw := turn.feeds[i]
			if fault == "malformed" && i == len(inputs)-1 {
				raw = "||unsupported.example^\n"
			}
			inputs[i] = filtering.Input{Source: source.Source, Reader: strings.NewReader(raw)}
		}
		manifest, err := filtering.Prepare(inputs, runs)
		response := filtering.WorkerResponse{Version: 1, Binding: req.Binding, Kind: "Rejected"}
		if err == nil {
			response.Kind, response.Manifest = "Compiled", &manifest
		} else if fault == "partial-run" {
			info, statErr := writers[0].Stat()
			if statErr != nil || info.Size() != int64(len("ads.example.\t0\n")) || len(manifest.Runs) != 0 || len(manifest.Sources) != 0 {
				t.Fatal("expected a populated run without a usable manifest", statErr)
			}
		} else if fault != "malformed" {
			t.Fatal(err)
		}
		switch fault {
		case "stale-worker":
			response.Binding.Generation--
		case "missing-receipt":
			manifest.Sources = manifest.Sources[:1]
		case "reversed-receipts":
			slices.Reverse(manifest.Sources)
		}
		return filtering.WriteWorkerResponse(&channel.Buffer, response)
	}
	calls := c.owner.calls.control.publisherOSCalls
	calls.pair = func() (publisherDeadlineChannel, *os.File, error) {
		f, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		return channel, f, err
	}
	calls.start = func(path string, args []string, attr *os.ProcAttr) (*os.Process, error) {
		if path != publisherEntryPath || !slices.Equal(args, []string{publisherEntryPath, "feed-updater"}) ||
			len(attr.Files) != 4+filtering.MaxSources || attr.Sys == nil || attr.Sys.Credential == nil || attr.Sys.Credential.Uid != s.policy.UpdaterUID ||
			attr.Sys.Credential.Gid != s.policy.UpdaterGID || len(writers) != 0 || !s.updatingCurrent() {
			t.Fatal("unexpected updater launch")
		}
		for _, f := range attr.Files[4:] {
			fd, err := syscall.Dup(int(f.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			writers = append(writers, os.NewFile(uintptr(fd), "fixture-updater"))
		}
		return &os.Process{Pid: 321}, nil
	}
	calls.wait4 = func(pid int, status *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
		if pid != 321 || len(writers) != filtering.MaxSources {
			t.Fatal("unexpected updater wait")
		}
		// The reply has already committed to the original run bytes. Model
		// final writes on the inherited descriptors before the child exits.
		if fault == "exit-nonzero" || fault == "exit-signal" || (tc.unresolvedExit() && !tc.invalidReply()) {
			const run = "second.example.\t0\n"
			if len(job.manifest.Runs) != 1 || job.manifest.Runs[0].SHA256 != publisherDigest([]byte(run)) ||
				len(job.manifest.Sources) != 1 || job.manifest.Sources[0].SHA256 != publisherDigest([]byte(turn.feeds[0])) {
				t.Fatal("worker fault preceded the compiled reply")
			}
		}
		if tc.retirement == "wait-unknown" {
			return 0, syscall.ECHILD
		}
		switch fault {
		case "short-run", "extra-run", "changed-run", "two-runs":
			const first = "ads.example.\t0\n"
			const second = first + "second.example.\t0\n"
			want := []filtering.RunReceipt{
				{Bytes: int64(len(first)), SHA256: publisherDigest([]byte(first)), Rows: 1},
				{Bytes: int64(len(second)), SHA256: publisherDigest([]byte(second)), Rows: 2},
			}
			if !slices.Equal(job.manifest.Runs, want) {
				t.Fatalf("unexpected compacted runs: %+v", job.manifest.Runs)
			}
			var err error
			switch fault {
			case "short-run":
				err = writers[1].Truncate(int64(len(first)))
			case "extra-run":
				_, err = writers[2].WriteString(first)
			case "changed-run":
				// Preserve length, ordering, syntax and source index.
				_, err = writers[1].WriteAt([]byte("silver"), int64(len(first)))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		closeWriters()
		*status = 0
		switch fault {
		case "exit-nonzero":
			*status = 1 << 8
		case "exit-signal":
			*status = syscall.WaitStatus(syscall.SIGTERM)
		}
		return pid, nil
	}
	job.calls = &calls
	return channel
}

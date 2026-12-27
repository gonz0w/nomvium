// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"hash"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const filterControlPath = "/usr/sbin/unbound-control"
const filterControlConfig = "/var/unbound/etc/unbound.conf"
const filterControlMaximum = 9

// No production issuer exists. This is the existing root resolver role's local
// config/control, effective allocator, one-worker and exclusion premise, not a
// new listener or a capability issued by the parser/seed/command exit status.
type filterStockInstalledQualification interface {
	filterInstalledQualification
	stockProfile(*filterStore) error
}

type filterStockCommand struct{ name, slot string }

func initialStockCommands() []filterStockCommand {
	return startupStockCommands("a")
}
func startupStockCommands(slot string) []filterStockCommand {
	if _, _, ok := filtering.StockSlot(slot); !ok {
		return nil
	}
	return []filterStockCommand{{"guard", ""}, {"disable", "a"}, {"disable", "b"},
		{"reload", slot}, {"serial", slot}, {"enable", slot}, {"requests", ""}, {"cache", ""}, {"unguard", ""}}
}
func updateStockCommands(slot string) []filterStockCommand {
	old, ok := filtering.OtherStockSlot(slot)
	if !ok {
		return nil
	}
	return []filterStockCommand{{"disable", slot}, {"reload", slot}, {"serial", slot},
		{"enable", slot}, {"disable", old}, {"requests", ""}, {"cache", ""}}
}
func (c filterStockCommand) arguments(initial bool) ([]string, error) {
	a := []string{"-c", filterControlConfig}
	zone, _, slotOK := filtering.StockSlot(c.slot)
	switch c.name {
	case "guard":
		if initial && c.slot == "" {
			return append(a, "local_zone", ".", "refuse"), nil
		}
	case "unguard":
		if initial && c.slot == "" {
			return append(a, "local_zone_remove", "."), nil
		}
	case "disable", "enable":
		if slotOK {
			return append(a, "rpz_"+c.name, zone), nil
		}
	case "reload":
		if slotOK {
			return append(a, "auth_zone_reload", zone), nil
		}
	case "serial":
		if slotOK {
			return append(a, "list_auth_zones"), nil
		}
	case "requests":
		if c.slot == "" {
			return append(a, "flush_requestlist"), nil
		}
	case "cache":
		if c.slot == "" {
			return append(a, "flush_zone", "."), nil
		}
	}
	return nil, ErrInput
}

func stockDecimal(s string, bits int, nonzero bool) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil && (!nonzero || n > 0) && strconv.FormatUint(n, 10) == s
}
func stockZoneSerial(b []byte, slot string, generation uint32) bool {
	zone, _, ok := filtering.StockSlot(slot)
	if !ok || generation == 0 || len(b) == 0 || len(b) > 512 || b[len(b)-1] != '\n' {
		return false
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if len(lines) != 2 {
		return false
	}
	seen := map[string]bool{}
	selected := false
	for _, line := range lines {
		f := strings.Split(line, "\t")
		if len(f) < 2 || len(f) > 3 || f[0] != "nomvium-rpz-a." && f[0] != "nomvium-rpz-b." || seen[f[0]] {
			return false
		}
		seen[f[0]] = true
		if f[1] == "no serial" {
			if f[0] == zone || len(f) != 2 {
				return false
			}
			continue
		}
		serial, present := strings.CutPrefix(f[1], "serial ")
		n, valid := stockDecimal(serial, 32, true)
		if !present || !valid {
			return false
		}
		if len(f) == 3 {
			metadata, present := strings.CutPrefix(f[2], " ")
			if !present {
				return false
			}
			meta := strings.Split(metadata, " ")
			if len(meta) != 3 || meta[0] != "since" {
				return false
			}
			if _, valid = stockDecimal(meta[1], 32, false); !valid {
				return false
			}
			d, err := time.Parse("2006-01-02T15:04:05", meta[2])
			if err != nil || d.Format("2006-01-02T15:04:05") != meta[2] {
				return false
			}
		}
		if f[0] == zone {
			selected = n == uint64(generation)
		}
	}
	return selected
}
func stockControlReply(c filterStockCommand, b []byte, generation uint32) bool {
	if len(b) == 0 || len(b) > 512 {
		return false
	}
	if c.name == "serial" {
		return stockZoneSerial(b, c.slot, generation)
	}
	if c.name != "cache" {
		return bytes.Equal(b, []byte("ok\n"))
	}
	f := strings.Split(string(b), " ")
	if len(f) != 10 || f[0] != "ok" || f[1] != "removed" || f[3] != "rrsets," || f[5] != "messages" || f[6] != "and" || f[8] != "key" || f[9] != "entries\n" {
		return false
	}
	for _, i := range []int{2, 4, 7} {
		if _, ok := stockDecimal(f[i], 64, false); !ok {
			return false
		}
	}
	return true
}

type filterControlAttempt struct {
	owner                *filterStockControl
	child                publisherOwnedChild
	original             publisherOSChild
	read, write, null    filterHeldFile
	setupKnown, terminal bool
	charged              uint64
}

// Private syscall interception only; the fixed installed composition uses nil.
// Reuse original-child calls rather than introduce another process owner.
type filterControlCalls struct {
	publisherOSCalls
	pipe func() (*os.File, *os.File, error)
}
type filterStockControl struct {
	resolverOwner      *resolverOwner
	resolverLife       *resolverLifetime
	resolverOrdinal    uint64
	root               *filterStore
	profile            *filterLedgerProfile
	qualified          filterStockInstalledQualification
	until              time.Time
	seed               *filterSeed
	current            *filterCurrent
	currentCalls       *filterCurrentCalls
	calls              *filterControlCalls
	history            [filterControlMaximum]*filterControlAttempt
	count              int
	used               bool
	publicationMatches func() bool
	initialAttempted   bool
	uncertain          bool
}

// This is an actual source factory over the same private qualification and
// installation as F. It does not accept paths, executors or a caller receipt.
func newStockFilterControl(s *filterStore, installed *publisherInstallation, q filterStockInstalledQualification, until time.Time) (*filterStockControl, error) {
	o := &filterStockControl{root: s, qualified: q, until: until}
	if s == nil || s.state == nil || !s.state.validate(s.policy, s.policyHash) || q == nil || installed == nil || until.IsZero() || !time.Now().Before(until) || time.Until(until) > 10*time.Minute {
		return o, ErrNativeQualification
	}
	envelope, err := q.resourceEnvelope()
	if err != nil {
		return o, err
	}
	if _, _, ok := envelope.charge(); !ok {
		return o, ErrNativeQualification
	}
	pb, err := json.Marshal(s.policy)
	if err != nil {
		return o, ErrNativeQualification
	}
	o.profile = &filterLedgerProfile{base: q, root: s, installation: installed, policy: s.policy, policyBytes: string(pb), envelope: envelope}
	return o, o.admission(s)
}
func (o *filterStockControl) stockProfile(s *filterStore) error {
	if o == nil || o.qualified == nil || s == nil || s != o.root || s.policy == nil || s.policy.ResolverMode != filtering.StockResolverMode {
		return ErrNativeQualification
	}
	return o.qualified.stockProfile(s)
}
func (o *filterStockControl) admission(s *filterStore) error {
	// Bind before consulting old profiles/files: stale callbacks must not touch
	// or poison a later lifetime, even when the numeric PID was reused.
	if o != nil && o.resolverOwner != nil && o.resolverOwner.controlAdmission(o) != nil {
		return ErrNativeQualification
	}
	if o == nil || s == nil || s != o.root || o.profile == nil || o.uncertain || o.profile.admission(s) != nil || o.stockProfile(s) != nil || !time.Now().Before(o.until) {
		return ErrNativeQualification
	}
	if o.publicationMatches != nil && !o.publicationMatches() {
		return ErrNativeQualification
	}
	if o.seed != nil && o.seed.guard() != nil {
		return ErrNativeQualification
	}
	if o.current != nil && o.current.guard() != nil {
		return ErrNativeQualification
	}
	return nil
}
func (o *filterStockControl) known() error {
	if o == nil || o.uncertain || o.count == 0 {
		return ErrUnavailable
	}
	for _, a := range o.history[:o.count] {
		if a == nil || !a.terminal || !a.setupKnown || a.charged != 0 {
			return ErrUnavailable
		}
	}
	return nil
}

func (o *filterStockControl) initial(ctx context.Context, c filtering.Candidate) ([32]byte, error) {
	if o == nil || o.root == nil || o.root.state == nil || o.root.state.Phase != "Loading" || o.root.state.Initial == nil || c != o.root.state.Initial.Candidate || o.seed == nil {
		return [32]byte{}, ErrNativeQualification
	}
	return o.sequence(ctx, c, true)
}
func (o *filterStockControl) currentStartup(ctx context.Context, c filtering.Candidate) ([32]byte, error) {
	if o == nil || o.root == nil || o.root.state == nil || o.root.state.Phase != "Clean" ||
		o.current == nil || c != o.current.candidate {
		return [32]byte{}, ErrNativeQualification
	}
	return o.sequence(ctx, c, true)
}
func (o *filterStockControl) settle(ctx context.Context, p filterPlan) ([32]byte, error) {
	if o == nil || o.publicationMatches == nil || p.owner == nil || p.owner != o.root || p.owner.state == nil || p.owner.state.Phase != "Pending" || p.owner.state.Pending == nil || p.candidate != *p.owner.state.Pending || p.candidate.Slot == p.owner.state.Slot {
		return [32]byte{}, ErrNativeQualification
	}
	return o.sequence(ctx, p.candidate, false)
}
func (o *filterStockControl) sequence(ctx context.Context, candidate filtering.Candidate, initial bool) ([32]byte, error) {
	if o == nil || ctx == nil || ctx.Err() != nil || o.admission(o.root) != nil || o.used {
		return [32]byte{}, ErrNativeQualification
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(o.until) || !time.Now().Before(deadline) {
		return [32]byte{}, ErrUnavailable
	}
	o.used = true
	commands := updateStockCommands(candidate.Slot)
	if initial {
		commands = startupStockCommands(candidate.Slot)
	}
	if len(commands) == 0 || candidate.Generation == 0 {
		return [32]byte{}, ErrInput
	}
	transcript, err := stockTranscript(candidate)
	if err != nil {
		return [32]byte{}, err
	}
	for _, command := range commands {
		if ctx.Err() != nil || o.admission(o.root) != nil {
			return [32]byte{}, ErrUnavailable
		}
		args, err := command.arguments(initial)
		if err != nil {
			return [32]byte{}, err
		}
		reply, err := o.command(ctx, args, deadline)
		if err != nil || !stockControlReply(command, reply, candidate.Generation) {
			o.uncertain = true
			return [32]byte{}, ErrUnavailable
		}
		recordStockReply(transcript, command, reply)
	}
	if ctx.Err() != nil || o.admission(o.root) != nil || o.known() != nil {
		return [32]byte{}, ErrUnavailable
	}
	var result [32]byte
	copy(result[:], transcript.Sum(nil))
	return result, nil
}

func (o *filterStockControl) command(ctx context.Context, arguments []string, until time.Time) (out []byte, result error) {
	if o.admission(o.root) != nil || o.count >= len(o.history) || until.After(o.until) || !time.Now().Before(until) {
		return nil, ErrUnavailable
	}
	if o.count > 0 && o.known() != nil {
		return nil, ErrUnavailable
	}
	a := &filterControlAttempt{owner: o}
	o.history[o.count] = a // Retain this exact attempt before any possible effect.
	o.count++
	h, ok := o.profile.envelope.helper.peak()
	p, ok2 := o.profile.envelope.p.peak()
	if !ok || !ok2 {
		o.uncertain = true
		return nil, ErrNativeQualification
	}
	a.charged = max(p, h) // Same conservative helper overlap; never a new profile.
	defer func() {
		if result != nil {
			o.uncertain = true
			if !a.read.attempted {
				_ = a.read.close()
			}
			if !a.write.attempted {
				_ = a.write.close()
			}
			if !a.null.attempted {
				_ = a.null.close()
			}
			a.child.cleanupFailed() // One retained original child only; no retry/refund.
		}
	}()
	for _, path := range []string{publisherEntryPath, filterControlPath} {
		digest, err := o.qualified.executableDigest(path)
		if err != nil {
			return nil, ErrNativeQualification
		}
		unknown, err := publisherExecutable(o.profile.installation.files, path, digest)
		if unknown {
			o.profile.installation.uncertain = true
		}
		if err != nil {
			return nil, ErrUnavailable
		}
	}
	pipe, openNull, start := os.Pipe, func() (*os.File, error) { return os.OpenFile("/dev/null", os.O_RDWR, 0) }, os.StartProcess
	if o.calls != nil {
		if o.calls.pipe != nil {
			pipe = o.calls.pipe
		}
		if o.calls.openNull != nil {
			openNull = o.calls.openNull
		}
		if o.calls.start != nil {
			start = o.calls.start
		}
	}
	var err error
	a.read.file, a.write.file, err = pipe()
	if err != nil || a.read.file == nil || a.write.file == nil || a.read.file.Fd() < 3 || a.write.file.Fd() < 3 {
		return nil, ErrUnavailable
	}
	end := time.Now().Add(publisherTerminalGrace)
	if until.Before(end) {
		end = until
	}
	if a.read.file.SetReadDeadline(end) != nil {
		return nil, ErrUnavailable
	}
	a.null.file, err = openNull()
	if err != nil || a.null.file == nil || a.null.file.Fd() < 3 {
		return nil, ErrUnavailable
	}
	a.child.started, a.child.process, a.child.lease = true, &a.original, filterControlLease{a}
	attr := &os.ProcAttr{Dir: "/", Env: []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin", "LANG=C"},
		Sys: &syscall.SysProcAttr{Setpgid: true}, Files: []*os.File{a.null.file, a.write.file, a.null.file}}
	argv := append([]string{publisherEntryPath, "filter-control"}, arguments...)
	if o.admission(o.root) != nil || ctx.Err() != nil || !time.Now().Before(until) {
		return nil, ErrNativeQualification
	}
	a.original.process, err = start(publisherEntryPath, argv, attr)
	if a.original.process != nil {
		a.original.startPID = a.original.process.Pid
	}
	if o.calls != nil {
		a.original.wait4 = o.calls.wait4
		if o.calls.kill != nil {
			a.original.kill = func() error { return o.calls.kill(a.original.process) }
		}
		if o.calls.release != nil {
			a.original.release = func() error { return o.calls.release(a.original.process) }
		}
	}
	writeClosed, nullClosed := a.write.close(), a.null.close()
	a.setupKnown = err == nil && a.original.process != nil && a.original.startPID > 0 && writeClosed == nil && nullClosed == nil
	if !a.setupKnown {
		return nil, ErrUnavailable
	}
	out, err = io.ReadAll(io.LimitReader(a.read.file, 513))
	readClosed := a.read.close()
	if err != nil || readClosed != nil || len(out) == 0 || len(out) > 512 {
		return nil, ErrUnavailable
	}
	if a.child.finishBeforeContext(ctx, false, until, publisherTerminalGrace) != nil || !a.terminal {
		return nil, ErrUnavailable
	}
	return out, nil
}

type filterControlLease struct{ attempt *filterControlAttempt }

func (l filterControlLease) terminal(status publisherProcessStatus) error {
	a := l.attempt
	if a == nil || a.owner == nil || !a.setupKnown || a.owner.uncertain || !a.child.channelClosed || a.child.channel != nil || !a.read.attempted || !a.write.attempted || !a.null.attempted || a.owner.admission(a.owner.root) != nil {
		return ErrUnavailable
	}
	c := &a.original
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := status.native.(*publisherKernelReceipt)
	if !ok || r == nil || r != c.receipt || r.child != c || r.pid != c.startPID || c.startPID <= 0 || c.process == nil || c.unknown || !c.reaped || !c.released || !status.known || !status.success || status != c.status {
		return ErrUnavailable
	}
	a.terminal, a.charged = true, 0
	return nil
}

// Normal updates and guarded first load use the existing one-shot retained cell,
// actual inherited installation and fixed filter store. The outer installed
// caller still needs the absent genuine entry/profile issuer before effects.
func prepareInstalledStockFilterPublisher(entry publisherEntryQualification, q filterStockInstalledQualification, input *os.File, initial bool, until time.Time, now uint64) (*filterInstalledInvocation, error) {
	if entry == nil || q == nil || entry.admission() != nil || initial && input != nil {
		return nil, ErrNativeQualification
	}
	var manual filterManualInstalledQualification
	if input != nil {
		var ok bool
		manual, ok = q.(filterManualInstalledQualification)
		if !ok {
			return nil, ErrNativeQualification
		}
	}
	cell := &filterProcessInvocation
	if !cell.attempted.CompareAndSwap(false, true) {
		return nil, ErrUnavailable
	}
	i := &filterInstalledInvocation{cell: cell, until: until, now: now}
	cell.retained.Store(i)
	if until.IsZero() || !time.Now().Before(until) || time.Until(until) > 10*time.Minute || now == 0 {
		return i, ErrNativeQualification
	}
	var err error
	i.installation, err = acceptPublisherInstallation(nativePublisherInstallFiles{}, entry)
	if err != nil {
		return i, err
	}
	i.root, err = openFilterStore(nativeFilterFiles{})
	if err != nil {
		return i, err
	}
	control, err := newStockFilterControl(i.root, i.installation, q, until)
	if err != nil {
		return i, err
	}
	if initial {
		i.firstLoad, i.profile = control, control.profile
		if i.root.state.Phase != "Prepared" {
			return i, ErrUnavailable
		}
		return i, nil
	}
	i.native = &filterResolverNative{root: i.root, settlement: control}
	wired, err := wireFilterInvocation(i.root, i.installation, q, i.native, until, now)
	i.profile, i.job = wired.profile, wired.job
	if err == nil && input != nil {
		err = i.bindManual(manual, input)
	}
	return i, err
}

func stockTranscript(candidate filtering.Candidate) (hash.Hash, error) {
	data, err := json.Marshal(candidate)
	if err != nil {
		return nil, ErrInput
	}
	transcript := sha256.New()
	_, _ = transcript.Write(data)
	return transcript, nil
}

func recordStockReply(transcript hash.Hash, command filterStockCommand, reply []byte) {
	_, _ = transcript.Write([]byte("\n" + command.name + ":" + command.slot + "\n"))
	_, _ = transcript.Write(reply)
}

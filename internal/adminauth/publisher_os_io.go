// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Native I/O source, not a qualification provider. No production factory binds
// profile or settlement today. The installed entrypoint stays fail-closed.
type publisherOSIO struct {
	root           *publisherStore
	policy         *publisherPolicy
	profile        publisherInstalledProfile
	backend        publisherProcessBackend
	files          verifierFiles
	settlement     publisherReloadSettlement
	deadline       time.Time
	dial           func(context.Context, string, string) (net.Conn, error)
	uncertain      atomic.Bool
	busy           atomic.Bool
	completionUsed atomic.Bool
	mu             sync.Mutex
	child          *publisherOwnedChild
}

// This must qualify the actual patched NSD/control endpoint, image/configuration,
// fork/queue protocol and resource lifetime. No production issuer exists. A
// parsed policy/status, helper exit, timer or point query cannot construct it.
type publisherReloadSettlement interface {
	admission(*publisherPolicy) error
	// Reusable non-releasing check during polling and final cleanup. It cannot
	// refund resources or consume the underlying installed lifetime capability.
	terminal() error
}

var _ publisherOwnedNative = (*publisherOSIO)(nil)

func (o *publisherOSIO) admission() error {
	if o == nil || o.policy == nil || o.profile == nil || o.backend == nil || o.files == nil || o.settlement == nil || o.deadline.IsZero() || !o.policy.validate() || o.files.effectiveUID() != 0 || o.uncertain.Load() {
		return ErrNativeQualification
	}
	if o.profile.admission(o.policy) != nil {
		return ErrNativeQualification
	}
	return o.settlement.admission(o.policy)
}
func (o *publisherOSIO) command(c publisherCommand) error {
	if o == nil {
		return ErrNativeQualification
	}
	if !o.busy.CompareAndSwap(false, true) {
		return ErrBusy
	}
	defer o.busy.Store(false)
	if o.admission() != nil || !time.Now().Before(o.deadline) {
		return ErrNativeQualification
	}
	// Exact known command vector, never an arbitrary caller-provided executable.
	p := o.policy
	expected := []publisherCommand{{"/usr/local/sbin/nsd-checkzone", []string{p.Zone, p.ZoneFile + ".next"}}, {"/usr/local/sbin/unbound-control", []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}}}
	matches := false
	for _, e := range expected {
		if c.executable != e.executable || len(c.arguments) != len(e.arguments) {
			continue
		}
		same := true
		for i, a := range e.arguments {
			same = same && a == c.arguments[i]
		}
		matches = matches || same
	}
	if !matches {
		return ErrInput
	}
	_, err := o.runCommand(c, false, o.deadline)
	return err
}

// Private caller already holds busy and validates the exact fixed vector or
// live durable plan. No request can invoke an arbitrary captured command.
func (o *publisherOSIO) runCommand(c publisherCommand, capture bool, until time.Time) (out []byte, result error) {
	o.mu.Lock()
	held := o.child != nil
	o.mu.Unlock()
	if held || o.uncertain.Load() || until.IsZero() || until.After(o.deadline) || !time.Now().Before(until) {
		return nil, ErrUnavailable
	}
	hash, err := o.profile.executableDigest(c.executable)
	if err != nil {
		return nil, ErrNativeQualification
	}
	unknown, err := publisherExecutable(o.files, c.executable, hash)
	if unknown {
		o.uncertain.Store(true)
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var read, write *os.File
	var lease publisherProcessLease
	var child *publisherOwnedChild
	closeFile := func(f *os.File) error {
		var err error
		if r, ok := lease.(*publisherRoleReservation); ok {
			err = r.closeCapture(f)
		} else {
			err = f.Close()
		}
		if err != nil && child != nil {
			child.mu.Lock()
			child.uncertain = true
			child.mu.Unlock()
		}
		return err
	}
	defer func() {
		if read != nil {
			f := read
			read = nil
			if closeFile(f) != nil {
				o.uncertain.Store(true)
				result = ErrUnavailable
			}
		}
		if write != nil {
			f := write
			write = nil
			if closeFile(f) != nil {
				o.uncertain.Store(true)
				result = ErrUnavailable
			}
		}
		if result != nil && child != nil {
			child.cleanupFailed()
			o.uncertain.Store(true)
		}
	}()
	if capture {
		read, write, err = os.Pipe()
		if err != nil {
			return nil, ErrUnavailable
		}
		end := time.Now().Add(publisherTerminalGrace)
		if until.Before(end) {
			end = until
		}
		// Failure to support a deadline refuses before a helper is started.
		if read.SetReadDeadline(end) != nil {
			return nil, ErrUnavailable
		}
	}
	spec := publisherProcessSpec{executable: c.executable, arguments: append([]string(nil), c.arguments...), output: write}
	lease, err = o.profile.claimProcess(spec)
	if err != nil || lease == nil {
		return nil, ErrNativeQualification
	}
	if r, ok := lease.(*publisherRoleReservation); ok && capture {
		if r.bindCapture(read, write) != nil {
			return nil, ErrUnavailable
		}
	}
	child = &publisherOwnedChild{}
	o.mu.Lock()
	o.child = child
	o.mu.Unlock()
	startErr := child.start(o.backend, spec, lease)
	if write != nil {
		f := write
		write = nil
		closeErr := closeFile(f) // Start borrows this FD; parent closes it once.
		if closeErr != nil {
			o.uncertain.Store(true)
			return nil, ErrUnavailable
		}
	}
	if startErr != nil {
		o.uncertain.Store(true)
		return nil, ErrUnavailable
	}
	if capture {
		out, err = io.ReadAll(io.LimitReader(read, 513))
		if err != nil || len(out) == 0 || len(out) > 512 {
			result = ErrUnavailable
		}
		f := read
		read = nil
		closeErr := closeFile(f)
		if closeErr != nil {
			o.uncertain.Store(true)
			return nil, ErrUnavailable // Retain child/lease; never retry this close.
		}
	}
	if child.finishBefore(false, until, publisherTerminalGrace) != nil {
		o.uncertain.Store(true)
		return nil, ErrUnavailable
	}
	o.mu.Lock()
	o.child = nil
	o.mu.Unlock()
	return out, result
}
func (o *publisherOSIO) cleanupFailed() {
	if o == nil {
		return
	}
	o.mu.Lock()
	child := o.child
	o.mu.Unlock()
	if child != nil {
		child.cleanupFailed()
		o.uncertain.Store(true)
	}
}
func (o *publisherOSIO) settle(plan publisherNativePlan) ([32]byte, error) {
	if o == nil {
		return [32]byte{}, ErrNativeQualification
	}
	if !o.busy.CompareAndSwap(false, true) {
		return [32]byte{}, ErrBusy
	}
	defer o.busy.Store(false)
	p := plan.policy
	if o.admission() != nil || p == nil || o.root != nil && plan.reservation != o.root || *p != *o.policy || !publisherLivePlan(plan) || !time.Now().Before(o.deadline) {
		return [32]byte{}, ErrNativeQualification
	}
	if !o.completionUsed.CompareAndSwap(false, true) {
		return [32]byte{}, ErrUnavailable
	}
	end := time.Now().Add(12 * time.Second)
	if o.deadline.Before(end) {
		end = o.deadline
	}
	tuple := p.Zone + " " + strconv.FormatUint(uint64(plan.serial), 10) + " " + publisherDigest(plan.zone) + " " + plan.attempt + "\n"
	queued, err := o.runCommand(plan.commands[1], true, end)
	if err != nil || string(queued) != "nomvium1 queued "+tuple {
		return [32]byte{}, ErrUnavailable
	}
	status := publisherCommand{"/usr/local/sbin/nsd-control", []string{"-c", p.NSDConfig, "nomvium_status", plan.attempt}}
	for range 64 {
		if !time.Now().Before(end) || o.admission() != nil || !publisherLivePlan(plan) {
			return [32]byte{}, ErrUnavailable
		}
		line, err := o.runCommand(status, true, end)
		if err != nil || !time.Now().Before(end) || o.settlement.terminal() != nil {
			return [32]byte{}, ErrUnavailable
		}
		if string(line) == "nomvium1 done "+tuple {
			if o.admission() != nil || !publisherLivePlan(plan) || !time.Now().Before(end) {
				return [32]byte{}, ErrUnavailable
			}
			return sha256.Sum256(append([]byte("nomvium-nsd-completion-v1\n"+p.Profile+"\n"), line...)), nil
		}
		if string(line) != "nomvium1 pending "+tuple {
			return [32]byte{}, ErrUnavailable
		}
		pause := time.Until(end)
		if pause > 200*time.Millisecond {
			pause = 200 * time.Millisecond
		}
		if pause > 0 {
			time.Sleep(pause)
		}
	}
	return [32]byte{}, ErrUnavailable
}
func (o *publisherOSIO) terminal() error {
	if o == nil || o.uncertain.Load() || o.busy.Load() {
		return ErrUnavailable
	}
	o.mu.Lock()
	held := o.child != nil
	o.mu.Unlock()
	if held {
		return ErrUnavailable
	}
	if o.settlement != nil && o.settlement.terminal() != nil {
		return ErrUnavailable
	}
	return nil
}
func (o *publisherOSIO) exchange(q publisherDNSQuestion) (out []byte, result error) {
	if o == nil {
		return nil, ErrNativeQualification
	}
	if !o.busy.CompareAndSwap(false, true) {
		return nil, ErrBusy
	}
	defer o.busy.Store(false)
	if o.admission() != nil || !q.endpoint.IsValid() || !q.endpoint.Addr().IsLoopback() || q.endpoint.Addr().Zone() != "" || len(q.packet) < 12 || len(q.packet) > 514 {
		return nil, ErrNativeQualification
	}
	allowed := false
	for _, s := range []string{o.policy.Authority4, o.policy.Authority6, o.policy.Resolver4, o.policy.Resolver6} {
		allowed = allowed || q.endpoint.String() == s
	}
	if !allowed {
		return nil, ErrInput
	}
	end := time.Now().Add(2 * time.Second)
	if o.deadline.Before(end) {
		end = o.deadline
	}
	if !time.Now().Before(end) {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	network := "udp4"
	if q.endpoint.Addr().Is6() {
		network = "udp6"
	}
	if q.tcp {
		network = "tcp4"
		if q.endpoint.Addr().Is6() {
			network = "tcp6"
		}
	}
	dial := o.dial
	if dial == nil {
		d := net.Dialer{Deadline: end, KeepAlive: -1}
		dial = d.DialContext
	}
	conn, err := dial(ctx, network, q.endpoint.String())
	if conn == nil {
		o.uncertain.Store(true)
		return nil, ErrUnavailable
	}
	defer func() {
		if conn.Close() != nil {
			o.uncertain.Store(true)
			result = ErrUnavailable
		}
	}()
	if err != nil {
		o.uncertain.Store(true)
		return nil, ErrUnavailable
	}
	// Dial always receives a numeric address and explicit family; no resolver,
	// proxy or fallback. Actual socket provenance still needs native qualification.
	if conn.RemoteAddr() == nil || conn.RemoteAddr().String() != q.endpoint.String() || conn.SetDeadline(end) != nil {
		return nil, ErrUnavailable
	}
	n, err := conn.Write(q.packet)
	if err != nil || n != len(q.packet) {
		return nil, ErrUnavailable
	}
	if !q.tcp {
		data := make([]byte, 4097)
		n, err := conn.Read(data)
		if err != nil || n < 12 || n > 4096 {
			return nil, ErrUnavailable
		}
		return data[:n], nil
	}
	read := func(b []byte) error {
		for len(b) > 0 {
			n, e := conn.Read(b)
			if n <= 0 || n > len(b) {
				return ErrUnavailable
			}
			b = b[n:]
			if e != nil && len(b) > 0 {
				return ErrUnavailable
			}
		}
		return nil
	}
	var prefix [2]byte
	if read(prefix[:]) != nil {
		return nil, ErrUnavailable
	}
	size := int(binary.BigEndian.Uint16(prefix[:]))
	if size < 12 || size > 4096 {
		return nil, ErrUnavailable
	}
	out = make([]byte, size+2)
	copy(out, prefix[:])
	if read(out[2:]) != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

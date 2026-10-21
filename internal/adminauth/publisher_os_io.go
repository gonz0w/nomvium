// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Native I/O source, not a qualification provider. No production factory binds
// profile or settlement today. The installed entrypoint stays fail-closed.
type publisherOSIO struct {
	policy     *publisherPolicy
	profile    publisherInstalledProfile
	backend    publisherProcessBackend
	files      verifierFiles
	settlement publisherReloadSettlement
	deadline   time.Time
	dial       func(context.Context, string, string) (net.Conn, error)
	uncertain  atomic.Bool
	busy       atomic.Bool
	mu         sync.Mutex
	child      *publisherOwnedChild
}

// The queued-reload predicate remains explicitly separate and unqualified.
// A parsed status, helper exit, timer or point query cannot construct this.
type publisherReloadSettlement interface {
	settled(*publisherPolicy, uint32, string) ([32]byte, error)
	terminal() error
}

var _ publisherOwnedNative = (*publisherOSIO)(nil)

func (o *publisherOSIO) admission() error {
	if o == nil || o.policy == nil || o.profile == nil || o.backend == nil || o.files == nil || o.settlement == nil || o.deadline.IsZero() || !o.policy.validate() || o.files.effectiveUID() != 0 || o.uncertain.Load() {
		return ErrNativeQualification
	}
	return o.profile.admission(o.policy)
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
	expected := []publisherCommand{{"/usr/local/sbin/nsd-checkzone", []string{p.Zone, p.ZoneFile + ".next"}}, {"/usr/local/sbin/nsd-control", []string{"-c", p.NSDConfig, "reload", p.Zone}}, {"/usr/local/sbin/unbound-control", []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}}}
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
	hash, err := o.profile.executableDigest(c.executable)
	if err != nil {
		return ErrNativeQualification
	}
	unknown, err := publisherExecutable(o.files, c.executable, hash)
	if unknown {
		o.uncertain.Store(true)
	}
	if err != nil {
		return ErrUnavailable
	}
	lease, err := o.profile.claimProcess()
	if err != nil || lease == nil {
		return ErrNativeQualification
	}
	child := &publisherOwnedChild{}
	o.mu.Lock()
	if o.child != nil {
		o.mu.Unlock()
		return ErrUnavailable
	}
	o.child = child
	o.mu.Unlock()
	if child.start(o.backend, publisherProcessSpec{executable: c.executable, arguments: append([]string(nil), c.arguments...)}, lease) != nil {
		o.uncertain.Store(true)
		return ErrUnavailable
	}
	if err := child.finishBefore(false, o.deadline, publisherTerminalGrace); err != nil {
		o.uncertain.Store(true)
		return err
	}
	o.mu.Lock()
	o.child = nil
	o.mu.Unlock()
	return nil
}
func (o *publisherOSIO) settle(p *publisherPolicy, serial uint32, hash string) ([32]byte, error) {
	if o == nil {
		return [32]byte{}, ErrNativeQualification
	}
	if !o.busy.CompareAndSwap(false, true) {
		return [32]byte{}, ErrBusy
	}
	defer o.busy.Store(false)
	if o.admission() != nil || p == nil || *p != *o.policy || !time.Now().Before(o.deadline) {
		return [32]byte{}, ErrNativeQualification
	}
	receipt, err := o.settlement.settled(p, serial, hash)
	if err != nil {
		return [32]byte{}, err
	}
	if o.settlement.terminal() != nil {
		o.uncertain.Store(true)
		return [32]byte{}, ErrUnavailable
	}
	return receipt, nil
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

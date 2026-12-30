// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// These private capabilities require the still-unqualified installed/native
// resource owner. There is no production constructor or parsed-data substitute.
// A lease cannot be refunded from an error, deadline, PID or stop request.
type publisherInstalledProfile interface {
	admission(*publisherPolicy) error
	claimProcess(publisherProcessSpec) (publisherProcessLease, error)
	executableDigest(string) (string, error)
}
type publisherProcessLease interface {
	terminal(publisherProcessStatus) error
}
type publisherProcessStatus struct {
	known, success bool
	pid            int
	native         any
}
type publisherChildProcess interface {
	poll() (publisherProcessStatus, bool, error)
	stop() error
}
type publisherProcessSpec struct {
	executable  string
	arguments   []string
	uid, gid    uint32
	input       io.Reader
	output      *os.File
	management  bool
	reservation *publisherRoleReservation
}
type publisherProcessBackend interface {
	start(publisherProcessSpec) (publisherChildProcess, io.ReadWriteCloser, error)
}

type publisherOwnedChild struct {
	mu                                                                            sync.Mutex
	process                                                                       publisherChildProcess
	channel                                                                       io.ReadWriteCloser
	lease                                                                         publisherProcessLease
	started, waitAttempted, waitReturned, stopAttempted, channelClosed, uncertain bool
	status                                                                        publisherProcessStatus
}

// stop targets only the retained exact child, once, before a terminal receipt.
// The backend serializes it with nonblocking reaping; never use concurrent
// Process.Wait/Signal on OpenBSD. A stop is never resource-release evidence.
func (c *publisherOwnedChild) stop() error {
	c.mu.Lock()
	if c.process == nil || c.waitReturned || c.uncertain || c.stopAttempted {
		c.mu.Unlock()
		return ErrUnavailable
	}
	c.stopAttempted = true
	p := c.process
	c.mu.Unlock()
	return p.stop()
}
func (c *publisherOwnedChild) closeChannel() bool {
	c.mu.Lock()
	if c.channelClosed {
		known := c.channel == nil && !c.uncertain
		c.mu.Unlock()
		return known
	}
	c.channelClosed = true
	ch := c.channel
	c.mu.Unlock()
	err := error(nil)
	if ch != nil {
		if r, ok := c.lease.(*publisherRoleReservation); ok {
			err = r.closeChannel(ch)
		} else {
			err = ch.Close()
		}
	}
	c.mu.Lock()
	if err != nil {
		c.uncertain = true
	} else {
		c.channel = nil
	}
	known := !c.uncertain
	c.mu.Unlock()
	return known
}

func (c *publisherOwnedChild) terminal() error { return c.finish(false) }
func (c *publisherOwnedChild) finish(noApply bool) error {
	return c.finishBefore(noApply, time.Now().Add(publisherTerminalGrace), publisherTerminalGrace)
}

const publisherTerminalGrace = 2 * time.Second
const publisherPollInterval = 10 * time.Millisecond

// These finite source bounds are not native timing qualification. No blocking
// waiter/goroutine escapes a timeout. The exact child and lease stay retained if
// reaping or any later cleanup proof is unknown. Tests use shorter private bounds.
func (c *publisherOwnedChild) finishBefore(noApply bool, until time.Time, reapFor time.Duration) error {
	return c.finishBeforeContext(context.Background(), noApply, until, reapFor)
}

func (c *publisherOwnedChild) finishBeforeContext(ctx context.Context, noApply bool, until time.Time, reapFor time.Duration) error {
	if until.IsZero() || reapFor <= 0 || reapFor > publisherTerminalGrace {
		return ErrUnavailable
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	if cap := time.Now().Add(publisherTerminalGrace); cap.Before(until) {
		until = cap
	}
	c.mu.Lock()
	if !c.started || c.process == nil || c.lease == nil || c.waitAttempted || c.uncertain {
		c.mu.Unlock()
		return ErrUnavailable
	}
	c.waitAttempted = true
	p := c.process
	c.mu.Unlock()
	var status publisherProcessStatus
	var err error
	var done, expired, escalated bool
	end := until
	for {
		if !escalated && (ctx.Err() != nil || !time.Now().Before(until)) {
			expired = true
		}
		status, done, err = p.poll() // WNOHANG; exact terminal consumption at most once.
		if ctx.Err() != nil || !time.Now().Before(until) {
			expired = true
		}
		if done || err != nil {
			break
		}
		if !escalated && expired {
			_ = c.stop() // Neither success nor failure of this request proves reap.
			escalated = true
			end = time.Now().Add(reapFor)
			continue
		}
		remaining := time.Until(end)
		if remaining <= 0 {
			break
		}
		if remaining > publisherPollInterval {
			remaining = publisherPollInterval
		}
		time.Sleep(remaining)
	}
	knownClose := c.closeChannel()
	c.mu.Lock()
	c.waitReturned = done
	c.status = status
	if err != nil || !done || !status.known || !knownClose {
		c.uncertain = true
	}
	unknown := c.uncertain
	c.mu.Unlock()
	if unknown {
		if r, ok := c.lease.(*publisherRoleReservation); ok {
			r.poison()
		}
		return ErrUnavailable
	}
	// Native lease must additionally prove descendants, descriptors, drains,
	// resource accounting and exact installed-profile lineage. Reap is insufficient.
	if c.lease.terminal(status) != nil {
		c.mu.Lock()
		c.uncertain = true
		c.mu.Unlock()
		return ErrUnavailable
	}
	if expired || !noApply && !status.success {
		return ErrUnavailable
	}
	return nil
}
func (c *publisherOwnedChild) start(b publisherProcessBackend, s publisherProcessSpec, l publisherProcessLease) error {
	c.mu.Lock()
	if c.started || c.process != nil || c.lease != nil || b == nil || l == nil {
		c.mu.Unlock()
		return ErrUnavailable
	}
	c.started = true
	c.lease = l
	c.mu.Unlock()
	if r, ok := l.(*publisherRoleReservation); ok {
		s.reservation = r
	}
	p, ch, err := b.start(s) // No state mutex held across native setup/Start.
	c.mu.Lock()
	c.process = p
	c.channel = ch
	if err != nil || p == nil {
		c.uncertain = true
		c.mu.Unlock()
		return ErrUnavailable
	}
	c.mu.Unlock()
	return nil
}

type publisherManagementLauncher struct {
	root    *publisherStore
	profile publisherInstalledProfile
	backend publisherProcessBackend
	files   verifierFiles
	policy  *publisherPolicy
	input   io.Reader
	child   publisherOwnedChild
}

func (l *publisherManagementLauncher) admission() error {
	if l == nil || l.profile == nil || l.backend == nil || l.files == nil || l.policy == nil || !l.policy.validate() || l.files.effectiveUID() != 0 || l.input == nil {
		return ErrNativeQualification
	}
	return l.profile.admission(l.policy)
}
func (l *publisherManagementLauncher) start(binding publisherBinding, root *publisherStore) (io.ReadWriter, error) {
	if l.admission() != nil {
		return nil, ErrNativeQualification
	}
	if root == nil || l.root != nil && root != l.root || root.disk == nil || root.disk.uncertain || root.disk.held[7] < 0 || root.policy == nil || *root.policy != *l.policy || !binding.matches(root.state) {
		return nil, ErrUnavailable
	}
	// Profile admission must hold its installed-file exclusion window through
	// Start. Protected path/hash checks alone are not a concurrent-upgrade fence.
	installedHash, e := l.profile.executableDigest(l.policy.ManagementExecutable)
	if e != nil || installedHash != l.policy.ManagementExecutableSHA256 {
		return nil, ErrNativeQualification
	}
	unknown, err := publisherExecutable(l.files, l.policy.ManagementExecutable, l.policy.ManagementExecutableSHA256)
	if unknown {
		root.disk.uncertain = true
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	spec := publisherProcessSpec{executable: l.policy.ManagementExecutable, uid: l.policy.UID, gid: l.policy.GID, input: l.input, management: true}
	lease, err := l.profile.claimProcess(spec)
	if err != nil || lease == nil {
		return nil, ErrNativeQualification
	}
	if l.child.start(l.backend, spec, lease) != nil {
		return nil, ErrUnavailable
	}
	return l.child.channel, nil
}
func (l *publisherManagementLauncher) terminal(noApply bool) error { return l.child.finish(noApply) }
func (l *publisherManagementLauncher) cleanupFailed()              { l.child.cleanupFailed() }

// On a failed transaction close the exact owned protocol endpoint and make one
// bounded terminal attempt. A failed/ambiguous Start may still retain a real
// child. Reaping it is useful cleanup, never permission to clear uncertainty or
// recover the durable transaction. No second wait/signal/descriptor close.
func (c *publisherOwnedChild) cleanupFailed() {
	c.mu.Lock()
	if !c.started || c.waitAttempted {
		c.mu.Unlock()
		return
	}
	c.waitAttempted = true
	p := c.process
	c.mu.Unlock()
	knownClose := c.closeChannel()
	var status publisherProcessStatus
	var done bool
	var err error
	if p != nil {
		status, done, err = p.poll()
		if !done && err == nil {
			c.mu.Lock()
			request := !c.stopAttempted
			c.stopAttempted = true
			c.mu.Unlock()
			if request {
				_ = p.stop()
			}
			until := time.Now().Add(publisherTerminalGrace)
			for time.Now().Before(until) {
				status, done, err = p.poll()
				if done || err != nil {
					break
				}
				time.Sleep(publisherPollInterval)
			}
		}
	}
	c.mu.Lock()
	c.waitReturned = done
	c.status = status
	if err != nil || !done || !status.known || !knownClose {
		c.uncertain = true
	}
	known := !c.uncertain
	c.mu.Unlock()
	if !known {
		if r, ok := c.lease.(*publisherRoleReservation); ok {
			r.poison()
		}
	}
	if known && c.lease.terminal(status) != nil {
		c.mu.Lock()
		c.uncertain = true
		c.mu.Unlock()
	}
}

// Only fixed executable paths are accepted. Every ancestor is held and checked
// against its named identity; read/hash is bounded and close is attempted once.
func publisherExecutable(f verifierFiles, name, want string) (unknown bool, result error) {
	if f == nil || !digestText(want) || name != publisherEntryPath && name != "/usr/local/libexec/nomvium-management" && name != "/usr/local/sbin/nsd-checkzone" && name != "/usr/local/sbin/nsd-control" && name != "/usr/sbin/unbound-control" && name != "/usr/sbin/unbound" && name != "/usr/local/libexec/nomvium-resolver-owner" {
		return false, ErrConfiguration
	}
	parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
	names := []string{"/"}
	for i := range parts {
		names = append(names, "/"+strings.Join(parts[:i+1], "/"))
	}
	held := make([]int, len(names))
	facts := make([]verifierFacts, len(names))
	for i := range held {
		held[i] = -1
	}
	defer func() {
		for i := len(held) - 1; i >= 0; i-- {
			if held[i] >= 0 {
				fd := held[i]
				held[i] = -1
				if f.close(fd) != nil {
					unknown = true
					result = ErrUnavailable
				}
			}
		}
	}()
	for i, p := range names {
		before, err := f.lstat(p)
		if err != nil || before.uid != 0 || before.mode&0o7022 != 0 {
			return false, ErrConfiguration
		}
		dir := i < len(names)-1
		if dir {
			if before.mode&0o170000 != 0o040000 || before.links == 0 {
				return false, ErrConfiguration
			}
		} else if before.mode&0o170000 != 0o100000 || before.mode&0o111 == 0 || before.links != 1 || before.size < 1 || before.size > 16777216 {
			return false, ErrConfiguration
		}
		fd, err := f.open(p, dir)
		if err != nil || fd < 0 {
			return false, ErrConfiguration
		}
		held[i] = fd
		after, err := f.fstat(fd)
		if err != nil || after != before {
			return false, ErrConfiguration
		}
		facts[i] = before
	}
	h := sha256.New()
	fd := held[len(held)-1]
	var offset int64
	var buf [32768]byte
	for offset < facts[len(facts)-1].size {
		size := int64(len(buf))
		if left := facts[len(facts)-1].size - offset; left < size {
			size = left
		}
		n, err := f.pread(fd, buf[:size], offset)
		if err != nil || n != int(size) {
			return false, ErrConfiguration
		}
		h.Write(buf[:n])
		offset += int64(n)
	}
	if !bytes.Equal([]byte(hex.EncodeToString(h.Sum(nil))), []byte(want)) {
		return false, ErrConfiguration
	}
	for i, p := range names {
		after, err := f.fstat(held[i])
		named, e := f.lstat(p)
		if err != nil || e != nil || after != facts[i] || named != facts[i] {
			return false, ErrConfiguration
		}
	}
	return false, nil
}

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

type publisherLeaseFixture struct {
	calls  int
	err    error
	status publisherProcessStatus
}

func (l *publisherLeaseFixture) terminal(s publisherProcessStatus) error {
	l.calls++
	l.status = s
	return l.err
}

type publisherProfileFixture struct {
	policy                    *publisherPolicy
	digests                   map[string]string
	claims                    int
	admitErr, errorAtTerminal error
	leases                    []*publisherLeaseFixture
	envelope                  *publisherResourceEnvelope
}

func (p *publisherProfileFixture) admission(policy *publisherPolicy) error {
	if p.admitErr != nil {
		return p.admitErr
	}
	if policy != p.policy || !policy.validate() {
		return ErrNativeQualification
	}
	return nil
}
func (p *publisherProfileFixture) claimProcess(publisherProcessSpec) (publisherProcessLease, error) {
	p.claims++
	l := &publisherLeaseFixture{err: p.errorAtTerminal}
	p.leases = append(p.leases, l)
	return l, nil
}
func (p *publisherProfileFixture) resourceEnvelope() (publisherResourceEnvelope, error) {
	if p.envelope != nil {
		return *p.envelope, nil
	}
	// Synthetic arithmetic literals only; never a positive native profile.
	b := publisherRoleBound{data: 100, stack: 100, nofile: 8, other: 100, entry: 100}
	return publisherResourceEnvelope{p: b, fixed: publisherFixedResources{resolver: 30, authority: 30, owner: 40}, management: b, checkzone: b, nsd: b, unbound: b}, nil
}
func (p *publisherProfileFixture) executableDigest(path string) (string, error) {
	s, ok := p.digests[path]
	if !ok {
		return "", ErrNativeQualification
	}
	return s, nil
}

type publisherPipeFixture struct {
	publisherPipe
	closes   int
	closeErr error
}

func (p *publisherPipeFixture) Close() error {
	p.closes++
	if p.closes > 1 {
		panic("source retried channel close")
	}
	_ = p.r.Close()
	_ = p.w.Close()
	return p.closeErr
}

type publisherProcessFixture struct {
	done         chan error
	waits, stops int
	waitErr      error
	known        bool
}

func (p *publisherProcessFixture) poll() (publisherProcessStatus, bool, error) {
	err := p.waitErr
	if p.done != nil {
		select {
		case err = <-p.done:
		default:
			return publisherProcessStatus{}, false, nil
		}
	}
	p.waits++ // Terminal-result consumption, not live WNOHANG observations.
	if !p.known {
		return publisherProcessStatus{}, true, ErrUnavailable
	}
	return publisherProcessStatus{known: true, success: err == nil, pid: 1, native: "synthetic-goroutine-only"}, true, nil
}
func (p *publisherProcessFixture) stop() error { p.stops++; return nil }

type publisherBackendFixture struct {
	spec    publisherProcessSpec
	calls   int
	process *publisherProcessFixture
	pair    *publisherPipeFixture
	err     error
	onStart func(publisherProcessSpec) (*publisherProcessFixture, *publisherPipeFixture)
}

func (b *publisherBackendFixture) start(s publisherProcessSpec) (publisherChildProcess, io.ReadWriteCloser, error) {
	b.calls++
	b.spec = s
	if b.onStart != nil {
		b.process, b.pair = b.onStart(s)
	}
	if b.pair == nil {
		return b.process, nil, b.err
	}
	return b.process, b.pair, b.err
}

func TestPublisherOwnedProcessLifetimeRefusals(t *testing.T) {
	for _, fault := range []string{"success", "start", "wait", "exit", "channel-close", "descendant-proof"} {
		t.Run(fault, func(t *testing.T) {
			a, b := io.Pipe()
			c, d := io.Pipe()
			defer a.Close()
			defer b.Close()
			defer c.Close()
			defer d.Close()
			pair := &publisherPipeFixture{publisherPipe: publisherPipe{a, d}}
			proc := &publisherProcessFixture{known: true}
			lease := &publisherLeaseFixture{}
			backend := &publisherBackendFixture{process: proc, pair: pair}
			switch fault {
			case "start":
				backend.err = ErrUnavailable
			case "wait":
				proc.known = false
				proc.waitErr = ErrUnavailable
			case "exit":
				proc.waitErr = errors.New("synthetic nonzero exit")
			case "channel-close":
				pair.closeErr = ErrUnavailable
			case "descendant-proof":
				lease.err = ErrUnavailable
			}
			var child publisherOwnedChild
			err := child.start(backend, publisherProcessSpec{executable: "fixed-synthetic-not-executed"}, lease)
			if fault == "start" {
				if err == nil || !child.uncertain || lease.calls != 0 {
					t.Fatal("Start error refunded")
				}
				if child.start(backend, publisherProcessSpec{}, lease) == nil || backend.calls != 1 {
					t.Fatal("Start repeated")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			err = child.terminal()
			if (err == nil) != (fault == "success") || proc.waits != 1 || pair.closes != 1 {
				t.Fatal("terminal/close outcome")
			}
			if child.terminal() == nil || proc.waits != 1 || child.stop() == nil || proc.stops != 0 {
				t.Fatal("Wait or terminal signal repeated")
			}
			expected := 1
			if fault == "wait" || fault == "channel-close" {
				expected = 0
			}
			if lease.calls != expected {
				t.Fatal("resource proof called before known cleanup")
			}
		})
	}
}
func installSyntheticPublisherExecutables(t *testing.T, mf, rf *publicationFiles, p *publisherPolicy) *publisherProfileFixture {
	t.Helper()
	profile := &publisherProfileFixture{policy: p, digests: map[string]string{}}
	for _, name := range []string{publisherEntryPath, p.ManagementExecutable, "/usr/local/sbin/nsd-checkzone", "/usr/local/sbin/nsd-control", "/usr/sbin/unbound-control"} {
		parent := name[:strings.LastIndex(name, "/")]
		if err := os.MkdirAll(mf.path(parent), 0o755); err != nil {
			t.Fatal(err)
		}
		content := []byte("unexecuted public synthetic executable: " + name + "\n")
		if err := os.WriteFile(mf.path(name), content, 0o755); err != nil {
			t.Fatal(err)
		}
		profile.digests[name] = publisherDigest(content)
	}
	p.ManagementExecutableSHA256 = profile.digests[p.ManagementExecutable]
	// All files are newly created synthetic setup inputs before source startup.
	policy, _ := json.Marshal(p)
	old, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil {
		t.Fatal(err)
	}
	old.Policy = publisherDigest(policy)
	e := publisherEnrollment{Version: 1, Policy: old.Policy, Profile: p.Profile, Serial: 41, Catalog: old.Catalog, ZoneHash: old.ZoneHash}
	enrollment, _ := json.Marshal(e)
	for path, data := range map[string][]byte{publisherNames()[3]: policy, publisherNames()[8]: publisherStateBytes(old), publisherNames()[9]: enrollment} {
		mode := os.FileMode(0o640)
		if path == publisherNames()[3] {
			mode = 0o644
		}
		if err := os.WriteFile(mf.path(path), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	return profile
}
func TestPublisherConcreteLauncherConnectedChildStream(t *testing.T) {
	mf, rf, b, _, _, p := newPublicationFixture(t)
	profile := installSyntheticPublisherExecutables(t, mf, rf, p)
	native, _, _ := newPublisherNativeFixture(t, mf)
	raw := publicPattern("ascending")
	input := strings.NewReader(base64.RawURLEncoding.EncodeToString(raw[:]) + "\n" + reviewCandidate)
	var cell recordOwnerCell
	var childEnds []io.Closer
	childJoined := make(chan struct{})
	childStarted := false
	backend := &publisherBackendFixture{}
	backend.onStart = func(spec publisherProcessSpec) (*publisherProcessFixture, *publisherPipeFixture) {
		if spec.executable != p.ManagementExecutable || !spec.management || spec.uid != p.UID || spec.gid != p.GID || len(spec.arguments) != 0 || spec.input != input {
			t.Error("launch spec escaped fixed policy")
		}
		r, e := openPublisherStore(mf, false)
		if e != nil || !r.closeInputs() {
			t.Fatal("fixture pairing read")
		}
		binding := publisherBinding{r.state.Epoch, r.state.Policy, r.state.Incarnation, revisionOf(r.state.Catalog)}
		ar, aw := io.Pipe()
		br, bw := io.Pipe()
		childEnds = []io.Closer{ar, bw}
		process := &publisherProcessFixture{done: make(chan error, 1), known: true}
		pair := &publisherPipeFixture{publisherPipe: publisherPipe{br, aw}}
		childStarted = true
		go func() {
			defer close(childJoined)
			err := runPairedRecordStream(context.Background(), b, &cell, mf, spec.input, publisherPipe{ar, bw}, binding)
			_ = ar.Close()
			_ = bw.Close()
			process.done <- err
		}()
		return process, pair
	}
	launcher := &publisherManagementLauncher{profile: profile, backend: backend, files: rf, policy: p, input: input}
	defer func() {
		for _, c := range childEnds {
			_ = c.Close()
		}
		if backend.pair != nil && backend.pair.closes == 0 {
			_ = backend.pair.Close()
		}
		if childStarted {
			select {
			case <-childJoined:
			case <-time.After(2 * time.Second):
				t.Error("owned child stream fixture did not join")
			}
		}
	}()
	if err := runPublisher(rf, mf, launcher, native); err != nil {
		t.Fatal("connected owned-launch source", err)
	}
	if backend.calls != 1 || backend.process.waits != 1 || backend.process.stops != 0 || profile.claims != 1 || profile.leases[0].calls != 1 || backend.pair.closes != 1 || !cell.cleanupKnown() {
		t.Fatal("actual source lifetime not joined once")
	}
}

type publisherSettlementFixture struct{ calls int }

func (p *publisherSettlementFixture) terminal() error { return nil }
func (p *publisherSettlementFixture) admission(*publisherPolicy) error {
	p.calls++
	return nil
}

type publisherConnFixture struct {
	bytes.Reader
	remote         net.Addr
	writes, closes int
	written        []byte
	closeErr       error
}

func (c *publisherConnFixture) Write(b []byte) (int, error) {
	c.writes++
	c.written = bytes.Clone(b)
	return len(b), nil
}
func (c *publisherConnFixture) Close() error { c.closes++; return c.closeErr }
func (c *publisherConnFixture) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}
func (c *publisherConnFixture) RemoteAddr() net.Addr             { return c.remote }
func (c *publisherConnFixture) SetDeadline(time.Time) error      { return nil }
func (c *publisherConnFixture) SetReadDeadline(time.Time) error  { return nil }
func (c *publisherConnFixture) SetWriteDeadline(time.Time) error { return nil }
func TestPublisherOwnedSocketIOHasNoFallbackOrCloseRefund(t *testing.T) {
	for _, fault := range []string{"success", "close", "endpoint"} {
		t.Run(fault, func(t *testing.T) {
			mf, rf, _, _, _, p := newPublicationFixture(t)
			profile := installSyntheticPublisherExecutables(t, mf, rf, p)
			backend := &publisherBackendFixture{}
			o := &publisherOSIO{policy: p, profile: profile, backend: backend, files: rf, settlement: &publisherSettlementFixture{}, deadline: time.Now().Add(time.Minute)}
			question, err := publisherQuestion(publisherNativePlan{policy: p, changedName: "host.home.arpa."}, true, false, true, false)
			if err != nil {
				t.Fatal(err)
			}
			answer := independentPublisherResponses(t, false)[3]
			remote := question.endpoint.String()
			if fault == "endpoint" {
				remote = "127.0.0.1:9999"
			}
			addr, err := net.ResolveTCPAddr("tcp", remote)
			if err != nil {
				t.Fatal(err)
			}
			conn := &publisherConnFixture{Reader: *bytes.NewReader(answer), remote: addr}
			if fault == "close" {
				conn.closeErr = ErrUnavailable
			}
			dialCalls := 0
			o.dial = func(_ context.Context, network, address string) (net.Conn, error) {
				dialCalls++
				if network != "tcp4" || address != "127.0.0.1:5353" {
					t.Error("dial scope")
				}
				return conn, nil
			}
			got, err := o.exchange(question)
			if (err == nil) != (fault == "success") || conn.closes != 1 || dialCalls != 1 {
				t.Fatal("query/close outcome")
			}
			if fault == "success" && !bytes.Equal(got, answer) {
				t.Fatal("wire frame changed")
			}
			if fault == "close" && o.terminal() == nil {
				t.Fatal("socket close refunded")
			}
			if fault == "endpoint" && conn.writes != 0 {
				t.Fatal("wrong remote queried")
			}
		})
	}
}
func TestPublisherUnqualifiedLaunchAndCommandSourceNeverCallsBackend(t *testing.T) {
	mf, rf, _, _, _, p := newPublicationFixture(t)
	backend := &publisherBackendFixture{}
	l := &publisherManagementLauncher{backend: backend, files: rf, policy: p, input: strings.NewReader("public synthetic input")}
	if l.admission() != ErrNativeQualification || RunPublisherManagement(context.Background(), nil) != ErrNativeQualification {
		t.Fatal("unqualified management activation")
	}
	o := &publisherOSIO{policy: p, files: rf, backend: backend}
	if o.command(publisherCommand{}) != ErrNativeQualification || backend.calls != 0 || len(mf.held) != 0 || len(rf.held) != 0 {
		t.Fatal("unqualified command caused effects")
	}
}

func TestPublisherExecutableMismatchPreventsStart(t *testing.T) {
	for _, fault := range []string{"bytes", "profile-digest", "uid"} {
		t.Run(fault, func(t *testing.T) {
			mf, rf, _, _, _, p := newPublicationFixture(t)
			profile := installSyntheticPublisherExecutables(t, mf, rf, p)
			native, _, _ := newPublisherNativeFixture(t, mf)
			backend := &publisherBackendFixture{}
			switch fault {
			case "bytes":
				if err := os.WriteFile(mf.path(p.ManagementExecutable), []byte("changed synthetic executable, never run"), 0o755); err != nil {
					t.Fatal(err)
				}
			case "profile-digest":
				profile.digests[p.ManagementExecutable] = strings.Repeat("c", 64)
			case "uid":
				p.UID = 0
			}
			l := &publisherManagementLauncher{profile: profile, backend: backend, files: rf, policy: p, input: strings.NewReader("public synthetic")}
			if runPublisher(rf, mf, l, native) == nil || backend.calls != 0 || profile.claims != 0 {
				t.Fatal("mismatched installed launch created process")
			}
		})
	}
}
func TestPublisherConcreteOwnedCommandAndNoConcurrentRefund(t *testing.T) {
	mf, rf, _, _, _, p := newPublicationFixture(t)
	profile := installSyntheticPublisherExecutables(t, mf, rf, p)
	proc := &publisherProcessFixture{known: true}
	backend := &publisherBackendFixture{process: proc}
	o := &publisherOSIO{policy: p, profile: profile, backend: backend, files: rf, settlement: &publisherSettlementFixture{}, deadline: time.Now().Add(time.Minute)}
	command := publisherCommand{"/usr/sbin/unbound-control", []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}}
	if err := o.command(command); err != nil {
		t.Fatal("fixed owned command source", err)
	}
	if backend.calls != 1 || backend.spec.management || backend.spec.input != nil || backend.spec.executable != command.executable || proc.waits != 1 || profile.leases[0].calls != 1 || o.terminal() != nil {
		t.Fatal("owned command lifetime")
	}
	if o.command(publisherCommand{"/bin/sh", []string{"anything"}}) != ErrInput || backend.calls != 1 {
		t.Fatal("arbitrary command executed")
	}
	o.busy.Store(true)
	claims := profile.claims
	if o.command(command) != ErrBusy || profile.claims != claims || o.terminal() == nil {
		t.Fatal("concurrent native work gained/refunded capacity")
	}
	o.busy.Store(false)
}
func TestPublisherOversizeUDPAndUnknownStartRetainOwnership(t *testing.T) {
	mf, rf, _, _, _, p := newPublicationFixture(t)
	profile := installSyntheticPublisherExecutables(t, mf, rf, p)
	backend := &publisherBackendFixture{process: &publisherProcessFixture{known: true}, err: ErrUnavailable}
	o := &publisherOSIO{policy: p, profile: profile, backend: backend, files: rf, settlement: &publisherSettlementFixture{}, deadline: time.Now().Add(time.Minute)}
	if o.command(publisherCommand{"/usr/local/sbin/nsd-checkzone", []string{p.Zone, p.ZoneFile + ".next"}}) == nil || o.child == nil || o.child.process == nil || profile.leases[0].calls != 0 || o.terminal() == nil {
		t.Fatal("uncertain Start dropped handle/lease")
	}
	o = &publisherOSIO{policy: p, profile: profile, backend: &publisherBackendFixture{}, files: rf, settlement: &publisherSettlementFixture{}, deadline: time.Now().Add(time.Minute)}
	q, _ := publisherQuestion(publisherNativePlan{policy: p, changedName: "host.home.arpa."}, true, false, false, false)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	conn := &publisherConnFixture{Reader: *bytes.NewReader(bytes.Repeat([]byte{'x'}, 4097)), remote: addr}
	o.dial = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	if _, err := o.exchange(q); err == nil || conn.closes != 1 {
		t.Fatal("truncated/oversize datagram accepted")
	}
}

func TestPublisherVerifiedNoApplyAllowsKnownRefusalOnly(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		proc := &publisherProcessFixture{known: !unknown, waitErr: ErrCLIUnavailable}
		backend := &publisherBackendFixture{process: proc}
		lease := &publisherLeaseFixture{}
		var child publisherOwnedChild
		if child.start(backend, publisherProcessSpec{}, lease) != nil {
			t.Fatal("fixture start")
		}
		err := child.finish(true) // Only coordinator's independently verified NoApply selects this.
		if (err != nil) != unknown || proc.waits != 1 {
			t.Fatal("NoApply failed known refusal or accepted unknown")
		}
		expected := 1
		if unknown {
			expected = 0
		}
		if lease.calls != expected {
			t.Fatal("NoApply refunded unknown resource")
		}
	}
	// The same known refusal still fails the ordinary publication terminal path.
	proc := &publisherProcessFixture{known: true, waitErr: ErrCLIUnavailable}
	backend := &publisherBackendFixture{process: proc}
	lease := &publisherLeaseFixture{}
	var child publisherOwnedChild
	if child.start(backend, publisherProcessSpec{}, lease) != nil || child.terminal() == nil {
		t.Fatal("ordinary completion accepted refusal")
	}
}

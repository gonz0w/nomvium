// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"encoding/json"
	"io"
	"math"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

type publisherDeadlineFixture struct {
	publisherPipeFixture
	until       time.Time
	deadlineErr error
	readErr     error
}

func (p *publisherDeadlineFixture) Read(b []byte) (int, error) {
	if p.readErr != nil {
		return 0, p.readErr
	}
	return p.publisherPipe.Read(b)
}

func (p *publisherDeadlineFixture) SetDeadline(until time.Time) error {
	p.until = until
	return p.deadlineErr
}

func publisherRetainedInput(t *testing.T, f *publicationFiles, content string) *os.File {
	t.Helper()
	p, err := os.CreateTemp(f.path("/runtime-fixtures"), "publisher-role-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	// Retain new fixture and handle: no historical data or borrowed input cleanup.
	return p
}
func publisherRoleInvocation(t *testing.T) (*publisherInstalledInvocation, *publisherProfileFixture, *publicationFiles) {
	t.Helper()
	mf, rf, _, _, _, policy := newPublicationFixture(t)
	base := installSyntheticPublisherExecutables(t, mf, rf, policy)
	w := newFactoryInstallation(t, rf)
	root, err := openPublisherStore(rf, true)
	if err != nil {
		t.Fatal(err)
	}
	base.policy = root.policy
	i, err := wirePublisherInvocation(root, w, base, &publisherSettlementFixture{}, publisherRetainedInput(t, mf, "public synthetic input"), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// Accounting-only scenarios; actual durable Busy/Observed and connected
	// authentication are exercised by TestPublisherInstalledFactoryUsesOneHeldLedger.
	root.state.Phase = "Busy"
	root.state.Epoch++
	return i, base, mf
}
func publisherInterceptedCalls(t *testing.T, f *publicationFiles) *publisherOSCalls {
	t.Helper()
	return &publisherOSCalls{
		openNull: func() (*os.File, error) { return publisherRetainedInput(t, f, ""), nil },
		pair:     func() (publisherDeadlineChannel, *os.File, error) { panic("unconfigured socket boundary") },
		start: func(path string, args []string, attr *os.ProcAttr) (*os.Process, error) {
			if path != publisherEntryPath || len(args) < 2 || attr.Dir != "/" || !attr.Sys.Setpgid {
				t.Fatal("fixed source launch")
			}
			return &os.Process{Pid: 12345}, nil
		},
		wait4: func(pid int, _ *syscall.WaitStatus, flags int, _ *syscall.Rusage) (int, error) {
			if pid != 12345 || flags != syscall.WNOHANG {
				t.Fatal("not exact wait")
			}
			return pid, nil
		},
		kill:    func(*os.Process) error { panic("unexpected synthetic signal") },
		release: func(p *os.Process) error { p.Pid = -1; return nil },
	}
}
func publisherReservedStart(t *testing.T, i *publisherInstalledInvocation, s publisherProcessSpec, calls *publisherOSCalls) (*publisherOwnedChild, *publisherRoleReservation) {
	t.Helper()
	l, err := i.profile.claimProcess(s)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := l.(*publisherRoleReservation)
	if !ok {
		t.Fatal("abstract lease used")
	}
	b := i.launcher.backend.(publisherOSProcessBackend)
	b.calls = calls
	c := &publisherOwnedChild{}
	if err = c.start(b, s, r); err != nil {
		t.Fatal(err)
	}
	return c, r
}
func publisherCheckSpec(i *publisherInstalledInvocation) publisherProcessSpec {
	return publisherProcessSpec{executable: "/usr/local/sbin/nsd-checkzone", arguments: []string{i.root.policy.Zone, i.root.policy.ZoneFile + ".next"}}
}

func TestPublisherConservativeResourceEnvelope(t *testing.T) {
	var frozen struct {
		Version int    `json:"version"`
		Runtime uint64 `json:"runtime_maximum_bytes"`
		Role    uint64 `json:"each_role_maximum_bytes"`
		Groups  struct {
			Resolver  uint64 `json:"resolver"`
			Authority uint64 `json:"authority_generations"`
			Owner     uint64 `json:"owner_setup_kernel"`
		} `json:"fixed_group_maximum_bytes"`
		Charges struct {
			Fixed      uint64 `json:"fixed_with_P"`
			Management uint64 `json:"management"`
			Helper     uint64 `json:"helper"`
			Total      uint64 `json:"allocated_total"`
		} `json:"maximum_charges"`
		Unallocated uint64 `json:"unallocated_bytes"`
	}
	if json.Unmarshal(mustRead(t, "testdata/publisher-runtime-v2-independent.json"), &frozen) != nil || frozen.Version != 2 || frozen.Runtime != publisherMaximumBytes {
		t.Fatal("independent runtime literal unavailable")
	}
	e, _ := (&publisherProfileFixture{}).resourceEnvelope()
	fork := e
	fork.p.other = 1000
	if fixed, management, helper, ok := fork.charge(); !ok || fixed != 1300 || management != 1200 || helper != 1200 {
		t.Fatal("fork-before-entry inherited P peak omitted")
	}
	// Deliberately non-native100-byte DATA/STACK literals. No positive profile
	// or proposed kernel limits can be copied from this arithmetic boundary.
	b := e.p
	b.other = frozen.Role - 200
	e.p, e.management, e.checkzone, e.nsd, e.unbound = b, b, b, b, b
	e.fixed = publisherFixedResources{frozen.Groups.Resolver, frozen.Groups.Authority, frozen.Groups.Owner}
	fixed, management, helper, ok := e.charge()
	if !ok || fixed != frozen.Charges.Fixed || management != frozen.Charges.Management || helper != frozen.Charges.Helper || fixed+management+helper != frozen.Charges.Total || frozen.Runtime-frozen.Charges.Total != frozen.Unallocated {
		t.Fatal("independent maximum allocation or unassigned reserve changed")
	}
	for _, fault := range []string{"resolver-over", "authority-over", "owner-over", "resolver-zero", "authority-zero", "owner-zero", "all-zero", "overflow", "unknown", "parent-target-over", "parent-entry-over", "management-target-over", "helper-target-over", "management-entry-over", "helper-entry-over", "data-inheritance", "stack-inheritance", "nofile-inheritance"} {
		bad := e
		switch fault {
		case "resolver-over":
			bad.fixed.resolver++
		case "authority-over":
			bad.fixed.authority++
		case "owner-over":
			bad.fixed.owner++
		case "resolver-zero":
			bad.fixed.resolver = 0
		case "authority-zero":
			bad.fixed.authority = 0
		case "owner-zero":
			bad.fixed.owner = 0
		case "all-zero":
			bad = publisherResourceEnvelope{}
		case "overflow":
			bad.fixed.owner = math.MaxUint64
		case "unknown":
			bad.management.other = 0
		case "parent-target-over":
			bad.p.other++
		case "parent-entry-over":
			bad.p.entry = frozen.Role + 1
		case "management-target-over":
			bad.management.other++
		case "helper-target-over":
			bad.checkzone.other++
		case "management-entry-over":
			bad.management.entry = frozen.Role + 1
		case "helper-entry-over":
			bad.nsd.entry = frozen.Role + 1
		case "data-inheritance":
			bad.management.data++
			bad.management.other--
		case "stack-inheritance":
			bad.checkzone.stack++
			bad.checkzone.other--
		case "nofile-inheritance":
			bad.unbound.nofile++
		}
		if _, _, _, ok := bad.charge(); ok {
			t.Fatal("unsafe envelope admitted", fault)
		}
	}
	if _, ok := publisherSum(math.MaxUint64, 1); ok {
		t.Fatal("addition overflow admitted")
	}
	// Preserve the old source-policy table as historical evidence, not the new cap.
	var historical struct {
		Maximum uint64         `json:"maximum_bytes"`
		Claims  map[string]int `json:"claims"`
	}
	if json.Unmarshal(mustRead(t, "testdata/publisher-roles-independent.json"), &historical) != nil || historical.Maximum != 134217727 || historical.Claims["total"] != 68 || historical.Claims["status"] != 64 {
		t.Fatal("historical independent literal changed")
	}
}

func TestPublisherFixedClaimsAndKernelRelease(t *testing.T) {
	i, base, f := publisherRoleInvocation(t)
	p := i.root.policy
	m := publisherProcessSpec{executable: p.ManagementExecutable, uid: p.UID, gid: p.GID, input: i.launcher.input, management: true}
	if _, err := i.profile.claimProcess(m); err != nil {
		t.Fatal(err)
	}
	if _, err := i.profile.claimProcess(m); err == nil {
		t.Fatal("second management lifetime")
	}
	commands := []publisherProcessSpec{publisherCheckSpec(i), {executable: "/usr/local/sbin/nsd-control", arguments: []string{"-c", p.NSDConfig, "nomvium_begin", p.Zone, "42", strings.Repeat("c", 64), strings.Repeat("d", 64)}}}
	status := publisherProcessSpec{executable: "/usr/local/sbin/nsd-control", arguments: []string{"-c", p.NSDConfig, "nomvium_status", strings.Repeat("d", 64)}}
	for range 64 {
		commands = append(commands, status)
	}
	commands = append(commands, publisherProcessSpec{executable: "/usr/local/sbin/unbound-control", arguments: []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}})
	for j, s := range commands {
		c, r := publisherReservedStart(t, i, s, publisherInterceptedCalls(t, f))
		if _, err := i.profile.claimProcess(s); err == nil {
			t.Fatal("overlapping helper")
		}
		if err := c.finish(false); err != nil || !r.released || r.ordinal != j+2 {
			t.Fatal("exact kernel release/ordinal", err)
		}
		if r.child.(*publisherOSChild).process.Pid != -1 {
			t.Fatal("release boundary not exercised")
		}
	}
	if i.profile.roles.used != 68 || i.profile.roles.charged != 700 || base.claims != 0 {
		t.Fatal("fixed book delegated/refunded management")
	}
	if _, err := i.profile.claimProcess(status); err == nil {
		t.Fatal("claim 69")
	}
}

func TestPublisherReservationRejectsFalseTerminal(t *testing.T) {
	for _, fault := range []string{"copied", "foreign", "wrong-pid", "unclosed-capture", "echild", "eintr", "release", "profile", "envelope", "replay"} {
		t.Run(fault, func(t *testing.T) {
			i, base, f := publisherRoleInvocation(t)
			calls := publisherInterceptedCalls(t, f)
			if fault == "echild" || fault == "eintr" {
				calls.wait4 = func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error) {
					if fault == "echild" {
						return -1, syscall.ECHILD
					}
					return -1, syscall.EINTR
				}
			}
			if fault == "release" {
				calls.release = func(*os.Process) error { return ErrUnavailable }
			}
			spec := publisherCheckSpec(i)
			var read, write *os.File
			if fault == "unclosed-capture" {
				var err error
				read, write, err = os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				spec.output = write
			}
			lease, err := i.profile.claimProcess(spec)
			if err != nil {
				t.Fatal(err)
			}
			r := lease.(*publisherRoleReservation)
			if read != nil && r.bindCapture(read, write) != nil {
				t.Fatal("capture bind")
			}
			backend := i.launcher.backend.(publisherOSProcessBackend)
			backend.calls = calls
			var c publisherOwnedChild
			if c.start(backend, spec, r) != nil {
				t.Fatal("start")
			}
			status, _, _ := c.process.poll()
			switch fault {
			case "copied":
				copy := *status.native.(*publisherKernelReceipt)
				status.native = &copy
			case "foreign":
				status.native = &publisherKernelReceipt{}
			case "wrong-pid":
				status.pid++
			case "profile":
				base.admitErr = ErrNativeQualification
			case "envelope":
				envelope := i.profile.envelope
				envelope.fixed.owner++
				base.envelope = &envelope
			case "replay":
				if r.terminal(status) != nil {
					t.Fatal("first actual release")
				}
			}
			if r.terminal(status) == nil || !i.profile.roles.poisoned || r.released != (fault == "replay") {
				t.Fatal("false terminal released claim")
			}
			if _, err := i.profile.claimProcess(publisherProcessSpec{executable: "/usr/local/sbin/unbound-control", arguments: []string{"-c", i.root.policy.ResolverConfig, "flush_zone", i.root.policy.Zone}}); err == nil {
				t.Fatal("replacement after uncertainty")
			}
			if read != nil {
				_ = r.closeCapture(read)
				_ = r.closeCapture(write)
			}
		})
	}
}

func TestPublisherReservationSpecAndStartUncertainty(t *testing.T) {
	for _, fault := range []string{"vector-mutation", "unbound-output", "ambiguous-start", "temporary-close", "nonzero"} {
		t.Run(fault, func(t *testing.T) {
			i, _, f := publisherRoleInvocation(t)
			s := publisherCheckSpec(i)
			calls := publisherInterceptedCalls(t, f)
			starts, releases := 0, 0
			original := calls.start
			calls.start = func(p string, a []string, v *os.ProcAttr) (*os.Process, error) {
				starts++
				proc, err := original(p, a, v)
				if fault == "ambiguous-start" {
					err = ErrUnavailable
				}
				return proc, err
			}
			calls.release = func(p *os.Process) error { releases++; p.Pid = -1; return nil }
			if fault == "temporary-close" {
				calls.openNull = func() (*os.File, error) { file := publisherRetainedInput(t, f, ""); _ = file.Close(); return file, nil }
			}
			if fault == "nonzero" {
				calls.wait4 = func(pid int, s *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
					*s = 1 << 8
					return pid, nil
				}
			}
			if fault == "unbound-output" {
				s.output = publisherRetainedInput(t, f, "")
			}
			l, err := i.profile.claimProcess(s)
			if err != nil {
				t.Fatal(err)
			}
			r := l.(*publisherRoleReservation)
			if fault == "vector-mutation" {
				s.arguments[0] = "other.arpa."
			}
			b := i.launcher.backend.(publisherOSProcessBackend)
			b.calls = calls
			var c publisherOwnedChild
			err = c.start(b, s, r)
			if fault == "nonzero" {
				if err != nil || c.finish(false) == nil || !r.released {
					t.Fatal("known failed exit lost reclamation")
				}
				return
			}
			if err == nil {
				t.Fatal("uncertain start accepted")
			}
			c.cleanupFailed()
			c.cleanupFailed()
			if r.released || !r.book.poisoned {
				t.Fatal("uncertain claim refunded")
			}
			if starts != boolInt(fault == "ambiguous-start" || fault == "temporary-close") || releases != starts {
				t.Fatal("wrong bounded intercepted cleanup")
			}
		})
	}
}

func TestPublisherManagementDeadlineRefusesBeforeStart(t *testing.T) {
	i, _, f := publisherRoleInvocation(t)
	p := i.root.policy
	s := publisherProcessSpec{executable: p.ManagementExecutable, uid: p.UID, gid: p.GID, input: i.launcher.input, management: true}
	calls := publisherInterceptedCalls(t, f)
	ar, aw := io.Pipe()
	br, bw := io.Pipe()
	endpoint := &publisherDeadlineFixture{publisherPipeFixture: publisherPipeFixture{publisherPipe: publisherPipe{br, aw}}, deadlineErr: ErrUnavailable}
	calls.pair = func() (publisherDeadlineChannel, *os.File, error) {
		return endpoint, publisherRetainedInput(t, f, ""), nil
	}
	calls.start = func(string, []string, *os.ProcAttr) (*os.Process, error) {
		t.Fatal("deadline failure launched")
		return nil, nil
	}
	l, err := i.profile.claimProcess(s)
	if err != nil {
		t.Fatal(err)
	}
	b := i.launcher.backend.(publisherOSProcessBackend)
	b.calls = calls
	var child publisherOwnedChild
	if child.start(b, s, l) == nil {
		t.Fatal("deadline refusal")
	}
	child.cleanupFailed()
	child.cleanupFailed()
	if endpoint.closes != 1 || !endpoint.until.Equal(b.deadline) || !i.profile.roles.poisoned || l.(*publisherRoleReservation).released {
		t.Fatal("deadline/cleanup ownership")
	}
	_ = ar.Close()
	_ = bw.Close()
}

func TestPublisherInstalledRoleCaptureAndCleanup(t *testing.T) {
	for _, fault := range []string{"success", "stdout-close", "empty", "release"} {
		t.Run(fault, func(t *testing.T) {
			i, base, f := publisherRoleInvocation(t)
			o := i.control
			o.files = i.root.disk.files
			b := o.backend.(publisherOSProcessBackend)
			calls := publisherInterceptedCalls(t, f)
			releases := 0
			calls.release = func(p *os.Process) error {
				releases++
				if fault == "release" {
					return ErrUnavailable
				}
				p.Pid = -1
				return nil
			}
			calls.start = func(path string, args []string, attr *os.ProcAttr) (*os.Process, error) {
				if path != publisherEntryPath || len(args) < 2 || args[1] != "nsd-control" || len(attr.Files) != 3 || attr.Sys.Credential != nil {
					t.Fatal("fixed helper launch")
				}
				if fault != "empty" {
					if _, err := attr.Files[1].WriteString("bounded completion frame\n"); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "stdout-close" {
					if attr.Files[1].Close() != nil {
						t.Fatal("fixture close")
					}
				}
				return &os.Process{Pid: 12345}, nil
			}
			b.calls = calls
			o.backend = b
			command := publisherCommand{"/usr/local/sbin/nsd-control", []string{"-c", i.root.policy.NSDConfig, "nomvium_status", strings.Repeat("d", 64)}}
			out, err := o.runCommand(command, true, o.deadline)
			r := &i.profile.roles.slots[0]
			known := fault == "success" || fault == "empty"
			if (err == nil) != (fault == "success") || r.released != known || releases != 1 || base.claims != 0 {
				t.Fatal("capture ownership", err)
			}
			if fault == "success" && (string(out) != "bounded completion frame\n" || o.child != nil) {
				t.Fatal("bounded capture not returned")
			}
			if !r.captureAttempted[0] || !r.captureAttempted[1] || !r.captureClosed[0] || r.captureClosed[1] != (fault != "stdout-close") {
				t.Fatal("capture descriptors not closed once")
			}
			if !known && (o.child == nil || !i.profile.roles.poisoned || o.terminal() == nil) {
				t.Fatal("uncertainty lost")
			}
		})
	}
}

func TestPublisherAcceptedClaimRefusalAndDeadline(t *testing.T) {
	for _, fault := range []string{"expired-before-backend", "expired-during-setup", "wrong-entry"} {
		t.Run(fault, func(t *testing.T) {
			i, _, f := publisherRoleInvocation(t)
			spec := publisherCheckSpec(i)
			l, err := i.profile.claimProcess(spec)
			if err != nil {
				t.Fatal(err)
			}
			b := i.launcher.backend.(publisherOSProcessBackend)
			calls := publisherInterceptedCalls(t, f)
			calls.start = func(string, []string, *os.ProcAttr) (*os.Process, error) {
				t.Fatal("expired/refused claim dispatched")
				return nil, nil
			}
			if fault == "expired-before-backend" {
				b.deadline = time.Now().Add(-time.Second)
			}
			if fault == "expired-during-setup" {
				b.deadline = time.Now().Add(25 * time.Millisecond)
				calls.openNull = func() (*os.File, error) {
					time.Sleep(time.Until(b.deadline) + time.Millisecond)
					return publisherRetainedInput(t, f, ""), nil
				}
			}
			if fault == "wrong-entry" {
				b.entry = nil
			}
			b.calls = calls
			var child publisherOwnedChild
			if child.start(b, spec, l) == nil || !i.profile.roles.poisoned {
				t.Fatal("accepted claim not retained/poisoned")
			}
			child.cleanupFailed()
			child.cleanupFailed()
		})
	}
}

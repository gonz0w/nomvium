// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Entirely synthetic descriptors/UIDs/images. No installed path, native process,
// hard limit, credential or socket is touched by these tests.
type installFixture struct {
	names map[string]verifierFacts
	fd    map[int]verifierFacts
	trace []string
	next  int
	fail  string
	bytes []byte
}

func newInstallFixture() *installFixture {
	f := &installFixture{names: map[string]verifierFacts{}, fd: map[int]verifierFacts{}, next: 20, bytes: []byte("synthetic entry image, never executable")}
	names := []string{"/", "/var", "/var/db", "/var/db/nomvium-publication", publisherInstallLock, "/usr", "/usr/local", "/usr/local/libexec", publisherEntryPath}
	for i, name := range names {
		fact := verifierFacts{device: 1, inode: uint64(i + 1), links: 2, mode: 0o040755}
		if name == publisherInstallLock {
			fact.mode, fact.links = 0o100600, 1
		}
		if name == publisherEntryPath {
			fact.mode, fact.links, fact.size = 0o100755, 1, int64(len(f.bytes))
		}
		f.names[name] = fact
	}
	f.fd[3] = f.names[publisherInstallLock]
	return f
}
func (f *installFixture) record(op string) error {
	f.trace = append(f.trace, op)
	if op == f.fail {
		return ErrUnavailable
	}
	return nil
}
func (f *installFixture) effectiveUID() int64 { return 0 }
func (f *installFixture) lstat(n string) (verifierFacts, error) {
	if err := f.record("lstat:" + n); err != nil {
		return verifierFacts{}, err
	}
	v, ok := f.names[n]
	if !ok {
		return v, ErrUnavailable
	}
	return v, nil
}
func (f *installFixture) fstat(fd int) (verifierFacts, error) {
	if err := f.record("fstat:" + strconv.Itoa(fd)); err != nil {
		return verifierFacts{}, err
	}
	v, ok := f.fd[fd]
	if !ok {
		return v, ErrUnavailable
	}
	return v, nil
}
func (f *installFixture) open(n string, dir bool) (int, error) {
	if err := f.record("open:" + n); err != nil {
		return -1, err
	}
	v, ok := f.names[n]
	if !ok || (v.mode&0o170000 == 0o040000) != dir {
		return -1, ErrUnavailable
	}
	fd := f.next
	f.next++
	f.fd[fd] = v
	return fd, nil
}
func (f *installFixture) pread(_ int, b []byte, off int64) (int, error) {
	return copy(b, f.bytes[off:]), nil
}
func (f *installFixture) close(fd int) error {
	if err := f.record("close:" + strconv.Itoa(fd)); err != nil {
		return err
	}
	delete(f.fd, fd)
	return nil
}
func (f *installFixture) installLock(fd int, exclusive bool) error {
	if !exclusive || fd == 3 {
		panic("attempt to alter P's inherited SH")
	}
	return f.record("exclusive")
}
func (f *installFixture) installCloexec(fd int) error {
	if fd != 3 {
		panic("wrong inherited FD")
	}
	return f.record("cloexec")
}

type entryQualificationFixture struct {
	err   error
	calls int
}

func (q *entryQualificationFixture) admission() error { return q.err }
func (q *entryQualificationFixture) inherited(fd int, f verifierFacts) error {
	q.calls++
	if fd != 3 || !installFacts(f, 4) || q.calls != 1 {
		return ErrNativeQualification
	}
	return q.err
}
func TestPublisherInheritedEntryLease(t *testing.T) {
	for _, fault := range []string{"none", "missing", "unqualified", "wrong-inode", "mode", "cloexec", "named-check"} {
		t.Run(fault, func(t *testing.T) {
			f := newInstallFixture()
			q := &entryQualificationFixture{}
			switch fault {
			case "unqualified":
				q.err = ErrNativeQualification
			case "wrong-inode":
				v := f.fd[3]
				v.inode++
				f.fd[3] = v
			case "mode":
				v := f.names[publisherInstallLock]
				v.mode = 0o100640
				f.names[publisherInstallLock] = v
			case "cloexec":
				f.fail = "cloexec"
			case "named-check":
				f.fail = "lstat:/var/db"
			}
			var authority publisherEntryQualification = q
			if fault == "missing" {
				authority = nil
			}
			w, err := acceptPublisherInstallation(f, authority)
			if (err == nil) != (fault == "none") {
				t.Fatalf("unexpected result %v", err)
			}
			if (fault == "missing" || fault == "unqualified") && len(f.trace) != 0 {
				t.Fatal("unqualified source performed effects")
			}
			for _, op := range f.trace {
				if strings.HasPrefix(op, "close:") || op == "exclusive" {
					t.Fatal("P lease closed or altered")
				}
			}
			if fault == "none" {
				if !w.ready || w.held[4] != 3 || q.calls != 1 || !slices.Contains(f.trace, "cloexec") {
					t.Fatal("handoff incomplete")
				}
				v := f.names[publisherInstallLock]
				v.inode++
				f.names[publisherInstallLock] = v
				if w.check() == nil || !w.uncertain {
					t.Fatal("replacement inode accepted")
				}
			}
		})
	}
}
func entryPolicy() *publisherPolicy {
	return &publisherPolicy{Version: 1, Principal: "admin", Reference: "public-fixture-policy", Incarnation: "owner-a", UID: 1000, GID: 1000, ManagementPolicy: strings.Repeat("a", 64), ZoneID: "lan", Zone: "home.arpa.", NS: "ns.home.arpa.", RName: "hostmaster.home.arpa.", NSAddress: "192.0.2.53", ZoneFile: "/var/nsd/zones/nomvium.zone", NSDConfig: "/var/nsd/etc/nsd.conf", ResolverConfig: "/var/unbound/etc/unbound.conf", ManagementExecutable: "/usr/local/libexec/nomvium-management", ManagementExecutableSHA256: strings.Repeat("a", 64), Profile: strings.Repeat("b", 64), Authority4: "127.0.0.1:5353", Authority6: "[::1]:5353", Resolver4: "127.0.0.1:53", Resolver6: "[::1]:53", TTL: 60, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}
}
func TestPublisherEntryRouting(t *testing.T) {
	f := newInstallFixture()
	w, err := acceptPublisherInstallation(f, &entryQualificationFixture{})
	if err != nil {
		t.Fatal(err)
	}
	p := entryPolicy()
	profile := &publisherProfileFixture{policy: p, digests: map[string]string{publisherEntryPath: publisherDigest(f.bytes)}}
	e := &publisherEntryBinding{w, profile, p}
	cases := []struct {
		spec publisherProcessSpec
		role string
	}{
		{publisherProcessSpec{executable: p.ManagementExecutable, uid: p.UID, gid: p.GID, input: strings.NewReader("synthetic"), management: true}, "management"},
		{publisherProcessSpec{executable: "/usr/local/sbin/nsd-checkzone", arguments: []string{p.Zone, p.ZoneFile + ".next"}}, "checkzone"},
		{publisherProcessSpec{executable: "/usr/local/sbin/unbound-control", arguments: []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}}, "unbound-control"},
		{publisherProcessSpec{executable: "/usr/local/sbin/nsd-control", arguments: []string{"-c", p.NSDConfig, "nomvium_begin", p.Zone, "42", strings.Repeat("c", 64), strings.Repeat("d", 64)}}, "nsd-control"},
		{publisherProcessSpec{executable: "/usr/local/sbin/nsd-control", arguments: []string{"-c", p.NSDConfig, "nomvium_status", strings.Repeat("d", 64)}}, "nsd-control"},
	}
	for _, c := range cases {
		a, err := e.prepare(c.spec)
		if err != nil || !reflect.DeepEqual(a, append([]string{c.role}, c.spec.arguments...)) {
			t.Fatalf("routing %s: %v", c.role, err)
		}
	}
	bad := []publisherProcessSpec{{executable: "/bin/sh"}, {executable: p.ManagementExecutable, uid: 0, gid: 0, management: true}, {executable: "/usr/local/sbin/nsd-control", arguments: []string{"-c", p.NSDConfig, "reload"}}, {executable: "/usr/local/sbin/nsd-control", arguments: []string{"-c", p.NSDConfig, "nomvium_begin", p.Zone, "042", strings.Repeat("c", 64), strings.Repeat("d", 64)}}}
	for _, s := range bad {
		if _, err := e.prepare(s); err == nil {
			t.Fatal("unfixed role/vector accepted")
		}
	}
	// Actual backend refuses before null/socket/credential/StartProcess effects.
	if proc, ch, err := (publisherOSProcessBackend{}).start(cases[0].spec); err != ErrNativeQualification || proc != nil || ch != nil {
		t.Fatal("direct target fallback")
	}
}

type updateProofFixture struct {
	want               publisherUpdateIdentity
	f                  *installFixture
	admitted, consumed int
	fail               bool
}

func (p *updateProofFixture) admission(id publisherUpdateIdentity) error {
	p.admitted++
	if p.fail || id != p.want || p.consumed != 0 {
		return ErrNativeQualification
	}
	return nil
}
func (p *updateProofFixture) consume(id publisherUpdateIdentity, fact verifierFacts) error {
	p.consumed++
	if p.fail || id != p.want || fact != p.f.names[publisherInstallLock] || p.consumed != 1 || !slices.Contains(p.f.trace, "exclusive") {
		return ErrUnavailable
	}
	return p.f.record("consume")
}

type updateActionFixture struct {
	f                     *installFixture
	calls                 int
	bootstrap, fail, swap bool
}

func (a *updateActionFixture) admission(publisherUpdateIdentity) error {
	if a.bootstrap {
		return ErrNativeQualification
	}
	return nil
}
func (a *updateActionFixture) replace() error {
	a.calls++
	if !slices.Contains(a.f.trace, "consume") {
		panic("mutation without terminal authority")
	}
	if a.swap {
		v := a.f.names[publisherInstallLock]
		v.inode++
		a.f.names[publisherInstallLock] = v
	}
	if a.fail {
		return ErrUnavailable
	}
	return a.f.record("replace")
}
func TestPublisherCooperatingUpdateBarrier(t *testing.T) {
	for _, fault := range []string{"none", "missing-proof", "stale", "bootstrap", "exclusive", "consume", "replace", "inode", "close"} {
		t.Run(fault, func(t *testing.T) {
			f := newInstallFixture()
			id := publisherUpdateIdentity{strings.Repeat("a", 64), strings.Repeat("b", 64)}
			proof := &updateProofFixture{want: id, f: f}
			action := &updateActionFixture{f: f}
			u := &publisherUpdater{window: newPublisherInstallation(f), identity: id, proof: proof, action: action}
			switch fault {
			case "missing-proof":
				u.proof = nil
			case "stale":
				u.identity.invocation = strings.Repeat("c", 64)
			case "bootstrap":
				action.bootstrap = true
			case "exclusive":
				f.fail = "exclusive"
			case "consume":
				f.fail = "consume"
			case "replace":
				action.fail = true
			case "inode":
				action.swap = true
			case "close":
				f.fail = "close:20"
			}
			err := u.activate()
			if (err == nil) != (fault == "none") {
				t.Fatalf("update result %v", err)
			}
			if (fault == "missing-proof" || fault == "stale" || fault == "bootstrap") && len(f.trace) != 0 {
				t.Fatal("unqualified update had effects")
			}
			if fault != "none" && fault != "replace" && fault != "inode" && fault != "close" && action.calls != 0 {
				t.Fatal("refused authority mutated")
			}
			before := len(f.trace)
			if u.activate() == nil || len(f.trace) != before {
				t.Fatal("update attempt replayed")
			}
			if proof.consumed > 0 {
				u2 := &publisherUpdater{window: newPublisherInstallation(f), identity: id, proof: proof, action: action}
				if u2.activate() == nil || len(f.trace) != before {
					t.Fatal("terminal capability reused after uncertainty")
				}
			}
		})
	}
}

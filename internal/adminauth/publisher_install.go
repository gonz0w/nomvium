// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"slices"
	"strconv"
	"sync"
)

const publisherEntryPath = "/usr/local/libexec/nomvium-entry"
const publisherInstallLock = "/var/db/nomvium-publication/install.lock"

type publisherInstallFiles interface {
	verifierFiles
	installLock(int, bool) error
	installCloexec(int) error
}

// Never supplied by a parsed policy, inherited FD alone or caller receipt. A
// future qualified factory must bind actual entry/foreground-owner lineage,
// installed closure, pre-loader limits and complete bounded lifetime. None exists.
type publisherEntryQualification interface {
	admission() error
	inherited(int, verifierFacts) error
}

type publisherInstallation struct {
	files     publisherInstallFiles
	held      [5]int
	facts     [5]verifierFacts
	uncertain bool
	ready     bool
}

func publisherInstallNames() [5]string {
	return [5]string{"/", "/var", "/var/db", "/var/db/nomvium-publication", publisherInstallLock}
}
func installFacts(f verifierFacts, i int) bool {
	if f.uid != 0 || f.mode&0o7022 != 0 {
		return false
	}
	if i < 4 {
		return f.mode&0o170000 == 0o040000 && f.links > 0
	}
	return f.mode&0o177777 == 0o100600 && f.links == 1 && f.size == 0
}
func newPublisherInstallation(f publisherInstallFiles) *publisherInstallation {
	w := &publisherInstallation{files: f}
	for i := range w.held {
		w.held[i] = -1
	}
	return w
}
func (w *publisherInstallation) open(inherited bool) error {
	if w == nil || w.files == nil || w.files.effectiveUID() != 0 {
		return ErrNativeQualification
	}
	for _, fd := range w.held {
		if fd >= 0 {
			return ErrUnavailable // Never reopen/reuse a partially owned window.
		}
	}
	for i, name := range publisherInstallNames() {
		before, err := w.files.lstat(name)
		if err != nil || !installFacts(before, i) {
			return ErrUnavailable
		}
		if i == 4 && inherited {
			w.held[i] = 3 // Only the qualified entry handoff may claim this FD.
		} else {
			fd, err := w.files.open(name, i < 4)
			if fd >= 0 {
				w.held[i] = fd
			}
			if err != nil || fd < 0 {
				return ErrUnavailable
			}
		}
		after, err := w.files.fstat(w.held[i])
		if err != nil || after != before {
			return ErrUnavailable
		}
		w.facts[i] = before
	}
	return w.check()
}
func (w *publisherInstallation) check() error {
	if w == nil || w.files == nil || w.uncertain {
		return ErrUnavailable
	}
	for i, name := range publisherInstallNames() {
		if w.held[i] < 0 {
			return ErrUnavailable
		}
		held, err := w.files.fstat(w.held[i])
		named, e := w.files.lstat(name)
		before := w.facts[i]
		if i < 4 {
			// Directory contents legitimately change when the held writer commits
			// native.next/state. Mutable directory size/times are not identity.
			// Keep inode/device, owner/mode/links/flags/generation exact, and still
			// require named and held observations to match each other completely.
			before.size, before.mtimeS, before.mtimeNS = held.size, held.mtimeS, held.mtimeNS
			before.ctimeS, before.ctimeNS = held.ctimeS, held.ctimeNS
		}
		if err != nil || e != nil || held != before || named != held || !installFacts(held, i) {
			w.uncertain = true
			return ErrUnavailable
		}
	}
	return nil
}

func acceptPublisherInstallation(f publisherInstallFiles, q publisherEntryQualification) (*publisherInstallation, error) {
	w := newPublisherInstallation(f)
	// No profile/no effects. Source callers cannot turn fd3 into entry authority.
	if f == nil || q == nil || q.admission() != nil {
		return w, ErrNativeQualification
	}
	if w.open(true) != nil || q.inherited(3, w.facts[4]) != nil || f.installCloexec(3) != nil || w.check() != nil {
		w.uncertain = true
		return w, ErrNativeQualification
	}
	w.ready = true
	// Intentionally no Close/Unlock/finalizer. Raw FDs (including held ancestry)
	// remain P-owned until kernel exit, including every error after acceptance.
	return w, nil
}

type publisherEntryBinding struct {
	installation *publisherInstallation
	profile      publisherInstalledProfile
	policy       *publisherPolicy
}

func (e *publisherEntryBinding) prepare(s publisherProcessSpec) ([]string, error) {
	if e == nil || e.installation == nil || !e.installation.ready || e.installation.check() != nil || e.profile == nil || e.policy == nil || !e.policy.validate() || e.profile.admission(e.policy) != nil {
		return nil, ErrNativeQualification
	}
	role := publisherEntryRole(e.policy, s)
	if role == "" {
		return nil, ErrInput
	}
	hash, err := e.profile.executableDigest(publisherEntryPath)
	if err != nil {
		return nil, ErrNativeQualification
	}
	unknown, err := publisherExecutable(e.installation.files, publisherEntryPath, hash)
	if unknown {
		e.installation.uncertain = true
	}
	if err != nil || e.installation.check() != nil {
		return nil, ErrNativeQualification
	}
	return append([]string{role}, s.arguments...), nil
}

func publisherEntryRole(p *publisherPolicy, s publisherProcessSpec) string {
	if p == nil {
		return ""
	}
	role := ""
	if s.management {
		if s.executable == p.ManagementExecutable && s.uid == p.UID && s.gid == p.GID && len(s.arguments) == 0 && s.input != nil && s.output == nil {
			role = "management"
		}
	} else if s.uid == 0 && s.gid == 0 && s.input == nil {
		if s.executable == "/usr/local/sbin/nsd-checkzone" && slices.Equal(s.arguments, []string{p.Zone, p.ZoneFile + ".next"}) {
			role = "checkzone"
		}
		if s.executable == "/usr/local/sbin/unbound-control" && slices.Equal(s.arguments, []string{"-c", p.ResolverConfig, "flush_zone", p.Zone}) {
			role = "unbound-control"
		}
		// Actual pending attempt/serial/digest are bound by runCommand's caller.
		if s.executable == "/usr/local/sbin/nsd-control" && publisherEntryNSD(p, s.arguments) {
			role = "nsd-control"
		}
	}
	return role
}

func publisherEntryNSD(p *publisherPolicy, a []string) bool {
	if len(a) < 4 || a[0] != "-c" || a[1] != p.NSDConfig {
		return false
	}
	if len(a) == 4 {
		return a[2] == "nomvium_status" && digestText(a[3])
	}
	if len(a) != 7 || a[2] != "nomvium_begin" || a[3] != p.Zone || !digestText(a[5]) || !digestText(a[6]) {
		return false
	}
	n, err := strconv.ParseUint(a[4], 10, 32)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == a[4]
}

// This gate deliberately does not define an installer/release format or mint an
// external owner's wait proof. Only an actual qualified owner may issue the
// one-use capability, bound to this inode, closure and invocation lifetime.
type publisherUpdateIdentity struct {
	generation, invocation string
}
type publisherUpdateProof interface {
	admission(publisherUpdateIdentity) error
	consume(publisherUpdateIdentity, verifierFacts) error
}
type publisherUpdateAction interface {
	// Binds the ordinary replacement closure and excludes the stable entry.
	admission(publisherUpdateIdentity) error
	replace() error
}
type publisherUpdater struct {
	mu       sync.Mutex
	used     bool
	window   *publisherInstallation
	identity publisherUpdateIdentity
	proof    publisherUpdateProof
	action   publisherUpdateAction
}

func (u *publisherUpdater) activate() error {
	if u == nil {
		return ErrNativeQualification
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.used {
		return ErrUnavailable
	}
	u.used = true // Any uncertain attempt permanently consumes this updater.
	w := u.window
	if w == nil || w.files == nil || u.proof == nil || u.action == nil || !digestText(u.identity.generation) || !digestText(u.identity.invocation) || u.proof.admission(u.identity) != nil || u.action.admission(u.identity) != nil {
		return ErrNativeQualification
	}
	// Open a separate file description; never upgrade/unlock P's SH description.
	if w.open(false) != nil || w.files.installLock(w.held[4], true) != nil || w.check() != nil || u.proof.admission(u.identity) != nil || u.action.admission(u.identity) != nil || u.proof.consume(u.identity, w.facts[4]) != nil || w.check() != nil {
		w.uncertain = true
		return ErrUnavailable
	}
	// EX remains retained through the cooperating updater's complete activation.
	// Failure has no success/rollback claim and never makes this permit reusable.
	if u.action.replace() != nil || w.check() != nil {
		w.uncertain = true
		return ErrUnavailable
	}
	// An ordinary success also requires known descriptor cleanup. Any ancestor
	// close error retains EX; the lock's own uncertain close never reports success.
	for i := range w.held {
		fd := w.held[i]
		w.held[i] = -1
		if w.files.close(fd) != nil {
			w.uncertain = true
			return ErrUnavailable
		}
	}
	return nil
}

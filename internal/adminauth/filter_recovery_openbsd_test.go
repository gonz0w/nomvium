// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && nomvium_recovery_lab

package adminauth

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Each test runs alone in a new test process, never in the installed commands.
// The lab creates an empty private directory on its disposable clone. Keep every
// product path inside that synthetic root, even on failure.
const interruptedRoot = "/root/nomvium-recovery-lab"
const cleanRoot = "/root/nomvium-clean-lab"

func enterLabRoot(t *testing.T, root string) {
	t.Helper()
	info, err := os.Lstat(root)
	if err != nil || info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != 0 || os.Geteuid() != 0 || syscall.Chroot(root) != nil || os.Chdir("/") != nil {
		t.Fatal("private lab root")
	}
	current, err := os.Stat("/")
	if err != nil || !os.SameFile(info, current) {
		t.Fatal("lab root changed")
	}
}

func prepareLabSeed(t *testing.T, root string) *resolverStartupStore {
	p, pp, owner, network := stockConfigFixture(t)
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	netData := encode(network)
	p.Sources[0].Source.ID = "local"
	p.Private = append(p.Private, "private.lab.example.")
	p.ClientScope = publisherDigest(netData)
	conf, err := stockFilterConfiguration(p, pp, owner, network)
	if err != nil {
		t.Fatal(err)
	}
	p.ResolverConfig = publisherDigest(conf)
	policy := encode(p)
	compiler, err := p.compilerPolicy()
	if err != nil {
		t.Fatal(err)
	}
	compiler.RPZSlot = "a"
	var run, catalog, rpz bytes.Buffer
	m, err := filtering.Prepare([]filtering.Input{{Source: compiler.Sources[0], Reader: strings.NewReader("ads.lab.example.\nexcept.lab.example.\nprivate.lab.example.\n")}}, [filtering.MaxSources]io.Writer{&run})
	if err != nil {
		t.Fatal(err)
	}
	manual := []byte("except.lab.example.\texcept\n")
	c, err := filtering.Compile(compiler, m, []io.Reader{&run}, bytes.NewReader(manual), &catalog, &rpz, 1)
	if err != nil || c.Records != 1 {
		t.Fatal("fixture compiler", err)
	}
	declaration := encode(filterSeedDeclaration{1, publisherDigest(policy), c.Catalog, publisherDigest(manual), m.Sources})
	raw := []byte("nomvium-owner-policy-v1\nprincipal=admin\nreference=filter-admin\nincarnation=instance-a\nzone=lan\thome.arpa.\tforward\n")
	setup := newFilterSetup()
	enterLabRoot(t, root)
	syscall.Umask(0022)
	for _, name := range []string{"/etc", "/etc/nomvium", "/var", "/var/db", "/var/db/nomvium-filter", "/var/unbound", "/var/unbound/nomvium", "/var/unbound/etc"} {
		mode := os.FileMode(0755)
		if name == filterNames()[6] {
			mode = 0700
		}
		if err := os.Mkdir(name, mode); err != nil {
			t.Fatal(err)
		}
	}
	create := func(name string, b []byte, mode os.FileMode) {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(b); err != nil || f.Sync() != nil || f.Close() != nil {
			t.Fatal("fixture write", name)
		}
	}
	create(filterNames()[3], policy, 0600)
	create(filterNames()[7], nil, 0600)
	for i, b := range [][]byte{netData, declaration, catalog.Bytes(), manual, encode(pp), raw} {
		mode := os.FileMode(0600)
		if i >= 4 {
			mode = 0644
		}
		create(setup.inputs[i].path, b, mode)
	}
	if err := setup.prepare(); err != nil {
		t.Fatal("exclusive seed placement", err)
	}
	if err := enrollProtectedFilter(); err != nil {
		t.Fatal("Prepared", err)
	}
	o := new(resolverOwner)
	opened := o.openStartupStore()
	if opened.err != nil || opened.store.state.Phase != "Prepared" || opened.prepareStartup(nil) != nil || !opened.guarded() {
		t.Fatal("guarded startup inputs", opened.err)
	}
	state := *opened.store.state
	state.Phase = "Loading"
	if err := opened.store.put(state); err != nil || !opened.store.writerCurrent() || !opened.guarded() {
		t.Fatal("durable Loading", err)
	}
	return opened
}

func TestNativeSeedInterruption(t *testing.T) {
	opened := prepareLabSeed(t, interruptedRoot)
	// End this process with no acknowledgement. No daemon or credential is issued.
	if !opened.reject() {
		t.Fatal("retirement")
	}
}

func TestNativeRecoveryRefusal(t *testing.T) {
	enterLabRoot(t, interruptedRoot)
	before, err := os.ReadFile(filterNames()[8])
	if err != nil {
		t.Fatal(err)
	}
	o := new(resolverOwner)
	opened := o.openStartupStore()
	if opened.err != nil {
		t.Fatal("cold ledger parse", opened.err)
	}
	s := opened.store
	if s.state.Phase != "Loading" || s.state.AckGeneration != 0 || s.state.Initial == nil || s.writerCurrent() || !s.ledgerCurrent() || opened.prepareStartup(nil) == nil || opened.guarded() {
		t.Fatal("lost or readmitted interrupted intent")
	}
	i := s.state.Initial
	forged := filterState{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation, Phase: "Clean", Slot: "a", MaxGeneration: 1, AckGeneration: 1, Catalog: i.Candidate.Catalog, RPZ: i.Candidate.RPZ, Sources: i.Sources, AckManual: i.Manual, Settlement: strings.Repeat("1", 64)}
	if !forged.validate(s.policy, s.policyHash) || s.put(forged) != ErrUnavailable || !s.disk.nextAbsent() || !opened.reject() {
		t.Fatal("cold completion or cleanup")
	}
	after, err := os.ReadFile(filterNames()[8])
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("changed uncertain ledger")
	}
}

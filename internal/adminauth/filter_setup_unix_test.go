// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Pure renderer cases. No configuration, account, socket, process,
// protected input, image, credential or native operation is used by these tests.
func stockConfigFixture(t *testing.T) (*filterPolicy, *publisherPolicy, *ownerPolicy, *filterNetwork) {
	t.Helper()
	s, _ := newFilterStoreFixture(t)
	p := s.policy
	p.ResolverMode = filtering.StockResolverMode
	raw := []byte("nomvium-owner-policy-v1\nprincipal=admin\nreference=filter-admin\nincarnation=instance-a\nzone=lan\thome.arpa.\tforward\n")
	owner, err := parseOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	pp := &publisherPolicy{Version: 1, Principal: "admin", Reference: "filter-admin", Incarnation: "instance-a", UID: 1000, GID: 1000,
		ManagementPolicy: publisherDigest(raw), ZoneID: "lan", Zone: "home.arpa.", NS: "ns.home.arpa.", RName: "hostmaster.home.arpa.", NSAddress: "192.0.2.53",
		ZoneFile: "/var/nsd/zones/nomvium.zone", NSDConfig: "/var/nsd/etc/nsd.conf", ResolverConfig: "/var/unbound/etc/unbound.conf", ManagementExecutable: "/usr/local/libexec/nomvium-management", ManagementExecutableSHA256: strings.Repeat("a", 64), Profile: strings.Repeat("b", 64),
		Authority4: "127.0.0.1:5353", Authority6: "[::1]:5353", Resolver4: "127.0.0.1:53", Resolver6: "[::1]:53", TTL: 60, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}
	network := &filterNetwork{Version: 1, Interfaces: []string{"10.2.3.1", "fd00::1"}, Clients: []string{"10.2.3.0/24", "fd00::/64"}}
	return p, pp, owner, network
}

func TestStockCompleteGuardedConfiguration(t *testing.T) {
	p, authority, owner, network := stockConfigFixture(t)
	b, err := stockFilterConfiguration(p, authority, owner, network)
	if err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		Literals []string `json:"config_literals"`
	}
	f, err := os.ReadFile("../../docs/milestones/M3/stock-setup-expectations.json")
	if err != nil || json.Unmarshal(f, &frozen) != nil {
		t.Fatal("frozen source literals", err)
	}
	for _, literal := range frozen.Literals {
		if !strings.Contains(string(b), literal+"\n") {
			t.Fatal("missing closed config literal", literal)
		}
	}
	for _, literal := range []string{"interface: 10.2.3.1\n", "access-control: 10.2.3.0/24 allow\n", "local-zone: \"lan.\" refuse\n", "local-zone: \"home.arpa.\" nodefault\n", "domain-insecure: \"home.arpa.\"\n", "stub-addr: 127.0.0.1@5353\n", "stub-addr: ::1@5353\n"} {
		if !strings.Contains(string(b), literal) {
			t.Fatal("missing binding", literal)
		}
	}
	if strings.Count(string(b), "domain-insecure:") != 1 || strings.Contains(string(b), "forward-zone:") || strings.Contains(string(b), "include:") || strings.Contains(string(b), "domain-insecure: \".\"") {
		t.Fatal("extra authority or bypass")
	}
	authority.Resolver4 = "127.0.0.53:53"
	b, err = stockFilterConfiguration(p, authority, owner, network)
	if err != nil || !strings.Contains(string(b), "interface: 127.0.0.53\n") {
		t.Fatal("ignored actual enrolled resolver endpoint", err)
	}
	if initialFilterNativeQualified || RunInitialFilterSeedPreparation() != ErrNativeQualification || filterSetupRetained != nil {
		t.Fatal("seed selector produced effects")
	}
}

func TestStockConfigurationRejectsBroadOrMixedSiteScope(t *testing.T) {
	for _, bad := range []string{"public", "wildcard", "uncovered", "mapped", "link-local", "broad-prefix", "unmasked", "duplicate", "wrong-zone", "wrong-owner", "wrong-reference", "legacy", "port", "overlap", "self-stub4", "self-stub6"} {
		t.Run(bad, func(t *testing.T) {
			p, authority, owner, network := stockConfigFixture(t)
			switch bad {
			case "public":
				network.Interfaces = []string{"8.8.8.8"}
			case "wildcard":
				network.Interfaces = []string{"0.0.0.0"}
			case "uncovered":
				network.Interfaces = []string{"10.4.5.1"}
			case "mapped":
				network.Interfaces = []string{"::ffff:10.2.3.1"}
			case "link-local":
				network.Interfaces = []string{"fe80::1%em0"}
			case "broad-prefix":
				network.Clients = []string{"172.0.0.0/8"}
				network.Interfaces = []string{"172.16.0.1"}
			case "unmasked":
				network.Clients = []string{"10.2.3.1/24"}
			case "duplicate":
				network.Interfaces = []string{"10.2.3.1", "10.2.3.1"}
			case "wrong-zone":
				authority.Zone = "other.lan."
			case "wrong-owner":
				authority.ManagementPolicy = strings.Repeat("7", 64)
			case "wrong-reference":
				p.Reference = "someone-else"
			case "legacy":
				p.ResolverMode = ""
			case "port":
				authority.Resolver6 = "[::1]:5353"
			case "overlap":
				p.Private = append(p.Private, "arpa.")
			case "self-stub4":
				authority.Authority4 = authority.Resolver4
			case "self-stub6":
				authority.Authority6 = authority.Resolver6
			}
			if _, err := stockFilterConfiguration(p, authority, owner, network); err == nil {
				t.Fatal("unsupported scope accepted", bad)
			}
		})
	}
	for _, prefix := range []string{"0.0.0.0/0", "fc00::/6", "192.0.0.0/8", "10.2.3.1/24"} {
		_, _, _, network := stockConfigFixture(t)
		network.Clients = []string{prefix}
		if network.valid() {
			t.Fatal("nonprivate/broad/unmasked prefix", prefix)
		}
	}
}

func TestStockSeedDeclarationDoesNotAdmitRuntime(t *testing.T) {
	s, _, initial, _, _ := stockSeedFixture(t)
	d := filterSeedDeclaration{Version: 1, Policy: s.policyHash, Catalog: initial.Candidate.Catalog, Manual: initial.Manual, Sources: initial.Sources}
	if !d.valid(s.policy, s.policyHash) {
		t.Fatal("bounded canonical seed data")
	}
	d.Policy = strings.Repeat("f", 64)
	if d.valid(s.policy, s.policyHash) {
		t.Fatal("wrong seed policy")
	}
	if _, err := newStockFilterControl(s, nil, nil, time.Time{}); err == nil {
		t.Fatal("seed data manufactured installed profile")
	}
}

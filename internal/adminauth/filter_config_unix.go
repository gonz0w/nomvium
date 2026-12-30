// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Product setup data, never listener/startup/current-namespace authority.
type filterNetwork struct {
	Version    uint8    `json:"v"`
	Interfaces []string `json:"interfaces"`
	Clients    []string `json:"clients"`
}

func stockPrivatePrefix(p netip.Prefix) bool {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return false
	}
	for _, allowed := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		a := netip.MustParsePrefix(allowed)
		if p.Addr().BitLen() == a.Addr().BitLen() && p.Bits() >= a.Bits() && a.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
func (n *filterNetwork) valid() bool {
	if n == nil || n.Version != 1 || len(n.Interfaces) < 1 || len(n.Interfaces) > 128 || len(n.Clients) < 1 || len(n.Clients) > 128 || !slices.IsSorted(n.Interfaces) || !slices.IsSorted(n.Clients) {
		return false
	}
	prefixes := make([]netip.Prefix, 0, len(n.Clients))
	for i, raw := range n.Clients {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p.String() != raw || !stockPrivatePrefix(p) || i > 0 && n.Clients[i-1] == raw {
			return false
		}
		prefixes = append(prefixes, p)
	}
	for i, raw := range n.Interfaces {
		a, err := netip.ParseAddr(raw)
		if err != nil || a.String() != raw || a.Is4In6() || a.Zone() != "" || !a.IsPrivate() || a.IsLoopback() || a.IsMulticast() || i > 0 && n.Interfaces[i-1] == raw {
			return false
		}
		covered := false
		for _, p := range prefixes {
			covered = covered || p.Contains(a)
		}
		if !covered {
			return false
		}
	}
	return true
}

// Reuse only the adopted exact unsigned private authority and management scope.
// Matching these immutable data does not authorize any NSD/native operation.
func stockPrivateZone(p *filterPolicy, authority *publisherPolicy, owner *ownerPolicy) bool {
	if p == nil || authority == nil || !authority.validate() || owner == nil || authority.ManagementPolicy != publisherDigestPolicy(owner) ||
		authority.Principal != owner.principal || authority.Reference != owner.reference || authority.Incarnation != owner.incarnation ||
		p.Reference != owner.reference || p.Principal != "" && p.Principal != owner.principal || !slices.Contains(p.Private, authority.Zone) {
		return false
	}
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if json.Unmarshal(owner.zones, &zones) != nil {
		return false
	}
	found := false
	for _, z := range zones {
		if z.ID == authority.ZoneID {
			found = z.Name == authority.Zone && z.Kind == "forward"
		}
	}
	if !found {
		return false
	}
	for _, private := range p.Private {
		if private != authority.Zone && (strings.HasSuffix(private, "."+authority.Zone) || strings.HasSuffix(authority.Zone, "."+private)) {
			return false
		}
	}
	return true
}

// stockFilterConfiguration renders a closed complete source config. It neither
// writes a file nor proves actual guard/default-zone or daemon/index behavior.
func stockFilterConfiguration(p *filterPolicy, authority *publisherPolicy, owner *ownerPolicy, network *filterNetwork) ([]byte, error) {
	if p == nil || p.ResolverMode != filtering.StockResolverMode || !stockPrivateZone(p, authority, owner) || !network.valid() {
		return nil, ErrConfiguration
	}
	if _, err := p.compilerPolicy(); err != nil {
		return nil, err
	}
	for _, endpoint := range []string{authority.Resolver4, authority.Resolver6} {
		a, err := netip.ParseAddrPort(endpoint)
		if err != nil || a.Port() != 53 {
			return nil, ErrConfiguration
		}
	}
	resolver4, _ := netip.ParseAddrPort(authority.Resolver4)
	resolver6, _ := netip.ParseAddrPort(authority.Resolver6)
	for _, endpoint := range []string{authority.Authority4, authority.Authority6} {
		a, err := netip.ParseAddrPort(endpoint)
		if err != nil || a == resolver4 || a == resolver6 {
			return nil, ErrConfiguration
		}
	}
	head, rpz, ok := strings.Cut(filtering.StockResolverFragment, "rpz:\n")
	if !ok {
		return nil, ErrConfiguration
	}
	var out strings.Builder
	out.WriteString(head)
	out.WriteString("    chroot: \"/var/unbound\"\n    directory: \"/var/unbound\"\n    username: \"_unbound\"\n    do-daemonize: no\n    pidfile: \"\"\n    auto-trust-anchor-file: \"/var/unbound/db/root.key\"\n    do-ip4: yes\n    do-ip6: yes\n    do-udp: yes\n    do-tcp: yes\n    port: 53\n")
	fmt.Fprintf(&out, "    interface: %s\n    interface: %s\n", resolver4.Addr(), resolver6.Addr())
	out.WriteString("    access-control: 0.0.0.0/0 refuse\n    access-control: ::/0 refuse\n    access-control: 127.0.0.0/8 allow\n    access-control: ::1/128 allow\n    do-not-query-localhost: no\n    val-permissive-mode: no\n    harden-dnssec-stripped: yes\n    hide-identity: yes\n    hide-version: yes\n    use-syslog: yes\n    verbosity: 1\n    log-queries: no\n    log-replies: no\n    log-servfail: no\n")
	for _, address := range network.Interfaces {
		fmt.Fprintf(&out, "    interface: %s\n", address)
	}
	for _, prefix := range network.Clients {
		fmt.Fprintf(&out, "    access-control: %s allow\n", prefix)
	}
	private := append([]string(nil), p.Private...)
	slices.Sort(private)
	private = slices.Compact(private)
	for _, name := range private {
		if name == authority.Zone {
			// nodefault removes only a stock built-in for this exact namespace;
			// it does not create a more-specific transparent guard bypass.
			fmt.Fprintf(&out, "    local-zone: \"%s\" nodefault\n", name)
		} else {
			fmt.Fprintf(&out, "    local-zone: \"%s\" refuse\n", name)
		}
	}
	fmt.Fprintf(&out, "    domain-insecure: \"%s\"\n", authority.Zone)
	out.WriteString("rpz:\n" + rpz)
	out.WriteString(filtering.StockControlFragment)
	fmt.Fprintf(&out, "stub-zone:\n    name: \"%s\"\n    stub-first: no\n    stub-prime: no\n", authority.Zone)
	for _, endpoint := range []string{authority.Authority4, authority.Authority6} {
		a, err := netip.ParseAddrPort(endpoint)
		if err != nil {
			return nil, ErrConfiguration
		}
		fmt.Fprintf(&out, "    stub-addr: %s@%d\n", a.Addr(), a.Port())
	}
	if out.Len() > 8192 {
		return nil, ErrConfiguration
	}
	return []byte(out.String()), nil
}

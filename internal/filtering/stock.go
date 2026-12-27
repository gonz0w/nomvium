// SPDX-License-Identifier: BSD-3-Clause

package filtering

// StockResolverMode selects the explicitly adopted OpenBSD single-worker,
// two-slot semantics. This identifier and parsed slot data issue no authority.
const StockResolverMode = "stock-unbound-two-slot-v1"

// StockSlot returns only the two fixed product zone/file names. Neither a path
// nor a slot is an installed resolver owner or evidence of an active policy.
func StockSlot(slot string) (zone, file string, ok bool) {
	switch slot {
	case "a":
		return "nomvium-rpz-a.", "filter-a.rpz", true
	case "b":
		return "nomvium-rpz-b.", "filter-b.rpz", true
	}
	return "", "", false
}

func OtherStockSlot(slot string) (string, bool) {
	switch slot {
	case "a":
		return "b", true
	case "b":
		return "a", true
	}
	return "", false
}

// StockResolverFragment is source configuration, not complete enrollment,
// startup, effective malloc options, guard coverage or native readiness. Runtime
// rpz_disable is distinct from action-override:disabled: rpz_enable cannot undo
// that override. Both declared zones may load at startup, under root refusal;
// qualified startup must disable both, explicitly reload/enable the selected
// slot and only then remove the guard. No command executes here.
const StockResolverFragment = "server:\n    num-threads: 1\n    module-config: \"respip validator iterator\"\n    serve-expired: no\n    local-zone: \".\" refuse\nrpz:\n    name: \"nomvium-rpz-a.\"\n    zonefile: \"/var/unbound/nomvium/filter-a.rpz\"\n    rpz-log: no\nrpz:\n    name: \"nomvium-rpz-b.\"\n    zonefile: \"/var/unbound/nomvium/filter-b.rpz\"\n    rpz-log: no\n"

// Existing root resolver role only, with a protected local Unix endpoint. This
// source fragment creates no socket or credential. Its namespace/access and the
// complete actual config must qualify before any fixed control child is allowed.
// Stock remote.c creates this socket0660 and chowns to configured _unbound UID/
// GID. Root-protected parent and dedicated account/group isolation (not sharing
// access with F/M) must qualify; the renderer does not make the socket root-only.
const StockControlFragment = "remote-control:\n    control-enable: yes\n    control-interface: \"/var/run/unbound.sock\"\n    control-use-cert: no\n"

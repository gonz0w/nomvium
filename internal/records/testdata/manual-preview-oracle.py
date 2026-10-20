# SPDX-License-Identifier: BSD-3-Clause
"""Independent, inert R-M02/1 literal-fixture authoring oracle.

Only Python standard-library synthetic data is used. No Go product, existing
fixture, subprocess, network, clock, DNS, credentials or live state is consulted.
Acceptance/refusal decisions below are explicit reviewer-authored cases, not
outputs of the product or a call to CheckManualChange. The small independent
catalog assertions catch malformed authoring inputs; they are not a production
validator. Expected bytes use ASCII-only restricted JCS and the adopted R-M01
domain-separated revision. A fixture SHA is evidence, not a new product identity.

Run --write once to create the neighboring JSON, or --check to compare it without
changing files. Product tests must consume retained JSON literals directly and
must not invoke this script to calculate their expected result.
"""

import argparse
from copy import deepcopy
import hashlib
import ipaddress
import json
from pathlib import Path
import re


PREFIX = b"nomvium-record-draft-v1\n"
INPUT_CAP = 64 * 1024
OUTPUT_CAP = 256 * 1024
IDENTIFIER = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def compact(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def draft_bytes(value):
    value = deepcopy(value)
    value["zones"].sort(key=lambda row: row["id"])
    value["records"].sort(key=lambda row: row["id"])
    return compact(value)


def revision(value):
    return "sha256:" + hashlib.sha256(PREFIX + draft_bytes(value)).hexdigest()


def inside(name, zone):
    return name == zone or name.endswith("." + zone)


def assert_dns(name):
    assert isinstance(name, str) and 2 <= len(name) <= 253 and name.endswith(".")
    assert all(LABEL.fullmatch(label) for label in name[:-1].split("."))


def assert_reverse(name, ipv6, complete=False):
    suffix, limit = ("ip6.arpa.", 32) if ipv6 else ("in-addr.arpa.", 4)
    assert name.endswith("." + suffix)
    labels = name[:-(len(suffix) + 1)].split(".")
    assert 1 <= len(labels) <= limit
    if complete:
        assert len(labels) == limit
    for label in labels:
        if ipv6:
            assert len(label) == 1 and label in "0123456789abcdef"
        else:
            assert label.isdecimal() and str(int(label)) == label and 0 <= int(label) <= 255


def assert_catalog(value):
    """Authoring sanity checks for these explicit, already structured catalogs."""
    assert set(value) == {"version", "zones", "records"} and value["version"] == 1
    assert len(compact(value)) <= INPUT_CAP
    assert 1 <= len(value["zones"]) <= 8 and len(value["records"]) <= 256
    zones, records, owners, ttls, data = {}, set(), {}, {}, set()
    for zone in value["zones"]:
        assert set(zone) == {"id", "name", "kind"}
        assert IDENTIFIER.fullmatch(zone["id"]) and zone["id"] not in zones
        assert_dns(zone["name"])
        if zone["kind"] == "forward":
            assert not inside(zone["name"], "ip6.arpa.")
            assert not inside(zone["name"], "in-addr.arpa.")
        else:
            assert zone["kind"] in {"reverse-ipv4", "reverse-ipv6"}
            assert_reverse(zone["name"], zone["kind"] == "reverse-ipv6")
        for old in zones.values():
            assert not inside(zone["name"], old["name"])
            assert not inside(old["name"], zone["name"])
        zones[zone["id"]] = zone
    for row in value["records"]:
        assert set(row) == {"id", "zone_id", "name", "type", "value", "ttl", "owner"}
        assert IDENTIFIER.fullmatch(row["id"]) and row["id"] not in records
        records.add(row["id"])
        assert_dns(row["name"])
        zone = zones[row["zone_id"]]
        assert inside(row["name"], zone["name"])
        assert type(row["ttl"]) is int and 1 <= row["ttl"] <= 86400
        owner = row["owner"]
        assert set(owner) == {"kind", "source"}
        assert (owner["kind"] == "manual" and owner["source"] == "" or
                owner["kind"] == "external" and IDENTIFIER.fullmatch(owner["source"]))
        if row["type"] in {"A", "AAAA"}:
            assert zone["kind"] == "forward" and "%" not in row["value"]
            addr = ipaddress.ip_address(row["value"])
            assert str(addr) == row["value"]
            assert addr.version == (6 if row["type"] == "AAAA" else 4)
            assert not addr.is_unspecified and not addr.is_multicast
            assert row["value"] != "255.255.255.255"
            if addr.version == 6:
                assert addr.ipv4_mapped is None
        else:
            assert row["type"] == "PTR" and zone["kind"] != "forward"
            assert_reverse(row["name"], zone["kind"] == "reverse-ipv6", True)
            assert_dns(row["value"])
        name = (row["zone_id"], row["name"])
        ownership = (owner["kind"], owner["source"])
        assert owners.setdefault(name, ownership) == ownership
        rrset = name + (row["type"],)
        assert ttls.setdefault(rrset, row["ttl"]) == row["ttl"]
        datum = rrset + (row["value"],)
        assert datum not in data
        data.add(datum)


def record(rid, zone, name, kind, value, ttl=300, source=None):
    return {"id": rid, "zone_id": zone, "name": name, "type": kind,
            "value": value, "ttl": ttl,
            "owner": {"kind": "manual" if source is None else "external",
                      "source": "" if source is None else source}}


def ptr6(address):
    return ipaddress.IPv6Address(address).reverse_pointer + "."


def mixed():
    return {"version": 1, "zones": [
        {"id": "lan", "name": "home.arpa.", "kind": "forward"},
        {"id": "lab", "name": "lab.arpa.", "kind": "forward"},
        {"id": "v4", "name": "2.0.192.in-addr.arpa.", "kind": "reverse-ipv4"},
        {"id": "v6", "name": "8.b.d.0.1.0.0.2.ip6.arpa.", "kind": "reverse-ipv6"},
        {"id": "spare", "name": "spare.arpa.", "kind": "forward"}],
        "records": [
            record("manual-a", "lan", "desk.home.arpa.", "A", "192.0.2.20"),
            record("manual-aaaa", "lan", "desk.home.arpa.", "AAAA", "2001:db8::20"),
            record("manual-ptr4", "v4", "20.2.0.192.in-addr.arpa.", "PTR", "desk.home.arpa."),
            record("manual-ptr6", "v6", ptr6("2001:db8::20"), "PTR", "desk.home.arpa."),
            record("manual-unchanged", "lab", "unchanged.lab.arpa.", "A", "198.51.100.4", 86400),
            record("protected-a", "lan", "leased.home.arpa.", "A", "192.0.2.7", 1, "lease-feed-07"),
            record("protected-aaaa", "lan", "leased.home.arpa.", "AAAA", "2001:db8::7", 86400, "lease-feed-07"),
            record("protected-ptr4", "v4", "7.2.0.192.in-addr.arpa.", "PTR", "leased.home.arpa.", 1, "lease-feed-07"),
            record("protected-ptr6", "v6", ptr6("2001:db8::7"), "PTR", "leased.home.arpa.", 86400, "lease-feed-07"),
            record("protected-source", "lab", "opaque.lab.arpa.", "A", "198.51.100.8", 777, "provider-9-a0")]}


def row(value, rid):
    return next(record for record in value["records"] if record["id"] == rid)


def drop(value, ids):
    value["records"] = [record for record in value["records"] if record["id"] not in ids]


def permuted(value):
    def keys(v):
        if isinstance(v, dict):
            return {key: keys(v[key]) for key in reversed(list(v))}
        if isinstance(v, list):
            return [keys(item) for item in v]
        return v
    result = keys(deepcopy(value))
    result["zones"].reverse()
    result["records"].reverse()
    return result


def expected_review(base, candidate):
    """Independent ID-union comparison for explicitly accepted cases only."""
    old = {record["id"]: record for record in base["records"]}
    new = {record["id"]: record for record in candidate["records"]}
    assert sorted(base["zones"], key=lambda z: z["id"]) == sorted(candidate["zones"], key=lambda z: z["id"])
    # Assertions check authoring mistakes; they do not assign case decisions.
    for rid, item in old.items():
        if item["owner"]["kind"] == "external":
            assert new.get(rid) == item
        if rid in new:
            assert item["owner"] == new[rid]["owner"]
    for rid, item in new.items():
        if item["owner"]["kind"] == "external":
            assert old.get(rid) == item
    changes = [{"id": rid, "before": deepcopy(old.get(rid)), "after": deepcopy(new.get(rid))}
               for rid in sorted(old.keys() | new.keys()) if old.get(rid) != new.get(rid)]
    protected = [deepcopy(old[rid]) for rid in sorted(old) if old[rid]["owner"]["kind"] == "external"]
    assert len(old.keys() | new.keys()) <= 512 and len(protected) <= 256
    result = {"version": 1, "base_revision": revision(base),
              "candidate_revision": revision(candidate), "changes": changes,
              "protected_records": protected}
    raw = compact(result)
    bound = 256 + len(draft_bytes(base)) + len(draft_bytes(candidate))
    bound += sum(40 + len(change["id"]) for change in changes)
    assert len(raw) <= bound <= OUTPUT_CAP
    return raw, len(changes), len(protected), bound


def build():
    accepted, rejected = [], []
    base = mixed()

    def add(cid, candidate, reason, before=None):
        before = deepcopy(base if before is None else before)
        assert_catalog(before)
        assert_catalog(candidate)
        raw, changes, protected, bound = expected_review(before, candidate)
        # Inputs intentionally retain submitted member/array order.
        raw_before = json.dumps(before, separators=(",", ":"), ensure_ascii=False)
        raw_after = json.dumps(candidate, separators=(",", ":"), ensure_ascii=False)
        assert len(raw_before.encode("ascii")) <= INPUT_CAP and len(raw_after.encode("ascii")) <= INPUT_CAP
        accepted.append({"id": cid, "reason": reason, "base_input_json": raw_before,
            "candidate_input_json": raw_after, "base_revision": revision(before),
            "candidate_revision": revision(candidate), "expected_export_json": raw.decode("ascii"),
            "expected_export_sha256": hashlib.sha256(raw).hexdigest(),
            "expected_export_byte_length": len(raw), "expected_change_count": changes,
            "expected_protected_count": protected, "expected_conservative_bound": bound})

    def mutate(cid, rid, fields, reason):
        candidate = deepcopy(base)
        row(candidate, rid).update(fields)
        add(cid, candidate, reason)

    def refuse(cid, candidate, reason):
        assert_catalog(base)
        assert_catalog(candidate)
        rejected.append({"id": cid, "reason": reason,
            "base_input_json": json.dumps(base, separators=(",", ":")),
            "candidate_input_json": json.dumps(candidate, separators=(",", ":")),
            "base_revision": revision(base), "candidate_revision": revision(candidate),
            "expected_error": "ErrOwnership", "expected_preview": None})

    add("mixed-no-op", deepcopy(base), "Omit five unchanged manual records; retain all five exact external records, including IPv4/IPv6 PTR and opaque sources.")
    add("mixed-no-op-permuted", permuted(base), "Input member/zone/record permutations leave both revisions and review bytes identical.", permuted(base))
    candidate = deepcopy(base)
    candidate["records"].append(record("added-a", "lab", "new.lab.arpa.", "A", "203.0.113.9", 1))
    add("manual-add-a", candidate, "Complete after snapshot; before is trusted JSON null, TTL minimum retained.")
    add("manual-add-a-permuted", permuted(candidate), "A changed preview also ignores submitted member/array order.", permuted(base))
    candidate = deepcopy(base)
    drop(candidate, {"manual-ptr4"})
    add("manual-delete-ptr4", candidate, "Complete before snapshot; after null; forward A and IPv6/PTR remain untouched.")
    mutate("manual-id-replacement", "manual-a", {"id": "renamed-a"}, "ID change is one removal and one addition, never inferred logical continuity.")
    mutate("manual-name-replacement", "manual-a", {"name": "renamed.home.arpa."}, "Same-ID name change cannot disappear; no automatic PTR update.")
    mutate("manual-zone-and-name-replacement", "manual-a", {"zone_id": "lab", "name": "desk.lab.arpa."}, "Move to an existing nonoverlapping forward zone with its corresponding canonical owner.")
    mutate("manual-type-and-value-replacement", "manual-a", {"type": "AAAA", "value": "2001:db8::21"}, "A-to-AAAA replacement preserves full old/new family/value; existing AAAA RRset TTL stays consistent.")
    mutate("manual-rdata-replacement", "manual-a", {"value": "192.0.2.21"}, "Same-ID RDATA-only update is visible; no reverse synthesis.")
    mutate("manual-ttl-replacement", "manual-a", {"ttl": 86400}, "Same-ID TTL maximum; no lease deadline is inferred and other RRsets keep their TTLs.")
    mutate("manual-aaaa-replacement", "manual-aaaa", {"value": "2001:db8::21", "ttl": 1}, "Full IPv6 before/after snapshots and TTL minimum; IPv4 is independent.")
    mutate("manual-ptr4-target-replacement", "manual-ptr4", {"value": "outside.example.test."}, "PTR target need not exist in either draft; no A/AAAA creation.")
    mutate("manual-ptr6-owner-replacement", "manual-ptr6", {"name": ptr6("2001:db8::21"), "value": "outside.example.test."}, "Complete 32-nibble reverse owner and absolute PTR target remain literal.")
    mutate("manual-complete-replacement", "manual-a", {"zone_id": "lab", "name": "moved.lab.arpa.", "type": "AAAA", "value": "2001:db8::22", "ttl": 123}, "Every changed field is present in one complete same-ID before/after pair.")
    candidate = deepcopy(base)
    candidate["records"] = [item for item in candidate["records"] if item["owner"]["kind"] == "external"]
    add("remove-all-manual-retain-protected", candidate, "All manual removals are visible; unchanged external context is complete.")
    empty = {"version": 1, "zones": [{"id": "lan", "name": "home.arpa.", "kind": "forward"}], "records": []}
    add("empty-records-no-op", deepcopy(empty), "Both arrays are [] rather than null; valid nonempty zones still identify supplied intent.", empty)
    manual_only = deepcopy(base)
    manual_only["records"] = [item for item in manual_only["records"] if item["owner"]["kind"] == "manual"]
    add("manual-only-no-op", deepcopy(manual_only), "Unchanged manual catalog emits no changes and no protected records.", manual_only)
    maximum_base, maximum_next = deepcopy(empty), deepcopy(empty)
    maximum_base["records"] = [record(f"old-{i:03}", "lan", f"old{i:03}.home.arpa.", "A", "192.0.2.1") for i in range(256)]
    maximum_next["records"] = [record(f"new-{i:03}", "lan", f"new{i:03}.home.arpa.", "A", "198.51.100.1") for i in range(256)]
    add("maximum-256-plus-256-disjoint", maximum_next, "Two independently valid <=64-KiB catalogs yield exactly 512 sorted changes without truncation; not every nested string is maximal.", maximum_base)
    maximum_protected = deepcopy(empty)
    maximum_protected["records"] = [record(f"external-{i:03}", "lan", f"external{i:03}.home.arpa.", "A", "192.0.2.1", 300, f"source-{i % 7:02}") for i in range(256)]
    add("maximum-256-protected-no-op", permuted(maximum_protected), "All 256 unchanged external records and exact opaque source IDs survive a no-op with empty changes.", maximum_protected)

    candidate = deepcopy(base)
    candidate["zones"].append({"id": "extra", "name": "extra.arpa.", "kind": "forward"})
    refuse("zone-add", candidate, "An individually valid extra zone violates identical-zone manual-change constraints.")
    candidate = deepcopy(base)
    next(zone for zone in candidate["zones"] if zone["id"] == "spare")["name"] = "renamed.arpa."
    refuse("zone-name-change", candidate, "An unused zone still has protected identity/name; no record change is needed for refusal.")
    candidate = deepcopy(base)
    candidate["zones"] = [zone for zone in candidate["zones"] if zone["id"] != "spare"]
    refuse("zone-delete", candidate, "Removing an unused zone is outside this manual-record slice.")
    candidate = deepcopy(base)
    next(zone for zone in candidate["zones"] if zone["id"] == "spare").update(kind="reverse-ipv4", name="100.51.198.in-addr.arpa.")
    refuse("zone-kind-replacement", candidate, "Changing a valid empty zone's kind/name is still a zone change.")
    for cid, rid, fields, reason in [
        ("external-value-change", "protected-a", {"value": "192.0.2.8"}, "External RDATA is immutable under its original ID."),
        ("external-ttl-change", "protected-a", {"ttl": 2}, "TTL is retained external data, not permission to update a lease."),
        ("external-name-change", "protected-a", {"name": "renamed.home.arpa."}, "An individually valid external rename is not a manual operation."),
        ("external-zone-change", "protected-source", {"zone_id": "lan", "name": "opaque.home.arpa."}, "External zone/name cannot move even between existing valid zones."),
        ("external-type-change", "protected-a", {"type": "AAAA", "value": "2001:db8::8", "ttl": 86400}, "A structurally valid external type/family/RDATA replacement must be refused."),
        ("external-re-id", "protected-a", {"id": "renamed-protected"}, "The same external data under a new ID is not preservation.")]:
        candidate = deepcopy(base)
        row(candidate, rid).update(fields)
        refuse(cid, candidate, reason)
    candidate = deepcopy(base)
    drop(candidate, {"protected-a"})
    refuse("external-delete", candidate, "Deleting even one external record refuses the whole preview.")
    candidate = deepcopy(base)
    candidate["records"].append(record("new-external", "lab", "new-external.lab.arpa.", "A", "203.0.113.9", 300, "new-source"))
    refuse("new-external", candidate, "Syntactically valid opaque provenance does not authorize adding an external record.")
    candidate = deepcopy(base)
    for item in candidate["records"]:
        if item["owner"]["source"] == "lease-feed-07":
            item["owner"]["source"] = "lease-feed-08"
    refuse("external-source-relabel", candidate, "All records at a name share the new valid source, but relabeling protected provenance is forbidden.")
    candidate = deepcopy(base)
    for item in candidate["records"]:
        if item["name"] == "leased.home.arpa.":
            item["owner"] = {"kind": "manual", "source": ""}
    refuse("external-owner-takeover", candidate, "Converting the entire protected name to manual is structurally valid but cannot erase ownership.")
    candidate = deepcopy(base)
    row(candidate, "manual-unchanged")["owner"] = {"kind": "external", "source": "new-source"}
    refuse("manual-owner-to-external", candidate, "Existing manual ID cannot become a claimed external owner through this preview.")
    candidate = deepcopy(base)
    drop(candidate, {"protected-a", "protected-aaaa"})
    candidate["records"].append(record("takeover", "lan", "leased.home.arpa.", "A", "192.0.2.9"))
    refuse("external-name-delete-and-manual-recreate", candidate, "A new manual ID cannot replace deleted external records at a protected name.")

    assert len(compact({"version": 1, "base_revision": "x" * 71,
        "candidate_revision": "x" * 71, "changes": [], "protected_records": []})) == 234
    assert len(compact({"id": "", "before": None, "after": None})) == 36
    assert accepted[0]["expected_export_json"] == accepted[1]["expected_export_json"]
    assert accepted[2]["expected_export_json"] == accepted[3]["expected_export_json"]
    assert next(case for case in accepted if case["id"] == "maximum-256-plus-256-disjoint")["expected_change_count"] == 512
    assert next(case for case in accepted if case["id"] == "maximum-256-protected-no-op")["expected_protected_count"] == 256
    ids = [case["id"] for case in accepted + rejected]
    assert len(set(ids)) == len(ids)
    return {"format": "independent-manual-preview-goldens-v1", "model": "R-M02/1",
        "source_model": "R-M01/1", "oracle_file": "manual-preview-oracle.py",
        "oracle_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "authority": "Supplied synthetic drafts and structural constraints only; no authenticated, current, published, serving or lease authority.",
        "expected_bytes": "expected_export_json is literal ASCII canonical JSON with no trailing newline; SHA-256 is artifact evidence, not a new product revision.",
        "decision_provenance": "Reviewer-authored literal transition decisions; expected canonical bytes and draft revisions independently computed with Python standard library, never Go product code.",
        "accepted": accepted, "rejected": rejected}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="create neighboring fixture; refuse replacement")
    mode.add_argument("--check", action="store_true", help="compare retained fixture without mutation")
    args = parser.parse_args()
    fixture = build()
    raw = (json.dumps(fixture, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("ascii")
    target = Path(__file__).with_name("manual-preview-independent.json")
    if args.write:
        with target.open("xb") as stream:
            stream.write(raw)
    elif args.check:
        assert target.read_bytes() == raw, "retained independent fixture differs"
    else:
        print(raw.decode("ascii"), end="")
        return
    print(json.dumps({"accepted": len(fixture["accepted"]), "rejected": len(fixture["rejected"]),
        "bytes": len(raw), "fixture_sha256": hashlib.sha256(raw).hexdigest(),
        "oracle_sha256": fixture["oracle_sha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()

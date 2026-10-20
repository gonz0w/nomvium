# SPDX-License-Identifier: BSD-3-Clause
"""Independent inert R-M03/1 admission-policy fixture authoring oracle.

Expected outcomes are explicit reviewer-authored decisions. This script imports
only the earlier independent R-M02 Python oracle read-only for catalog sanity,
restricted JCS, draft revisions, and complete review-byte construction. It never
imports or invokes Go, production helpers, processes, network, clocks, credentials
or live state. The Python decision audit only checks the authored expectations.
Tests consume the retained JSON literals directly, never this generator.

Run --write once (replacement refused), or --check to reproduce exact bytes.
Nil/zero Go values are explicit fixture kinds, not malformed parser inputs.
All apparent identities are inert synthetic identifiers, never credentials.
"""

import argparse
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("independent_manual_preview",
                                             HERE / "manual-preview-oracle.py")
OLD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OLD)
MAX_GENERATION = 18446744073709551615
ADMIN = "administrator"
INCARNATION = "owner-a"


def raw(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def authority(current, assigned=None, administrator=ADMIN,
              incarnation=INCARNATION, generation=7, current_kind="parsed"):
    if current_kind == "parsed":
        OLD.assert_catalog(current)
    return {"current_kind": current_kind,
            "current_input_json": raw(current) if current_kind == "parsed" else "",
            "administrator": administrator,
            "assigned_zones": ([zone["id"] for zone in current["zones"]]
                               if assigned is None else deepcopy(assigned)),
            "incarnation": incarnation, "generation": generation}


def stamp(setup):
    return {"incarnation": setup["incarnation"], "generation": setup["generation"],
            "revision": OLD.revision(json.loads(setup["current_input_json"]))}


EMPTY_STAMP = {"incarnation": "", "generation": 0, "revision": ""}


def setup_error(setup):
    if setup["current_kind"] != "parsed":
        return "ErrAdmissionInput"
    if not OLD.IDENTIFIER.fullmatch(setup["administrator"]):
        return "ErrAdmissionInput"
    if not OLD.IDENTIFIER.fullmatch(setup["incarnation"]):
        return "ErrAdmissionInput"
    if not 1 <= setup["generation"] <= MAX_GENERATION:
        return "ErrAdmissionInput"
    assigned = setup["assigned_zones"]
    assigned = [] if assigned is None else assigned
    zones = {item["id"] for item in json.loads(setup["current_input_json"])["zones"]}
    if not 1 <= len(assigned) <= 8 or len(set(assigned)) != len(assigned):
        return "ErrAdmissionInput"
    if any(item not in zones for item in assigned):
        return "ErrAdmissionInput"
    return ""


def policy_error(case):
    """Independent spec audit of literal decisions, not the result generator."""
    if case["authority_kind"] != "constructed":
        return "ErrAdmissionInput"
    setup = case["authority"]
    assert setup_error(setup) == ""
    if case["authenticated_principal"] != setup["administrator"]:
        return "ErrUnauthorized"
    if case["expected_stamp"] != stamp(setup):
        return "ErrStaleAuthority"
    if case["candidate_kind"] != "parsed":
        return "ErrAdmissionInput"
    current = json.loads(setup["current_input_json"])
    candidate = json.loads(case["candidate_input_json"])
    if case["candidate_revision"] != OLD.revision(candidate):
        return "ErrAdmissionInput"
    if sorted(current["zones"], key=lambda z: z["id"]) != sorted(candidate["zones"], key=lambda z: z["id"]):
        return "ErrOwnership"
    old = {item["id"]: item for item in current["records"]}
    new = {item["id"]: item for item in candidate["records"]}
    for rid, before in old.items():
        after = new.get(rid)
        if before["owner"]["kind"] == "external" and after != before:
            return "ErrOwnership"
        if after is not None and before["owner"] != after["owner"]:
            return "ErrOwnership"
    for rid, after in new.items():
        if after["owner"]["kind"] == "external" and old.get(rid) != after:
            return "ErrOwnership"
    assigned = set(setup["assigned_zones"])
    for rid in old.keys() | new.keys():
        before, after = old.get(rid), new.get(rid)
        if before != after:
            if any(item is not None and item["zone_id"] not in assigned
                   for item in (before, after)):
                return "ErrUnauthorized"
    return ""


def build():
    construction, accepted, rejected = [], [], []
    mixed = OLD.mixed()
    one = {"version": 1, "zones": [
        {"id": "lan", "name": "home.arpa.", "kind": "forward"}],
        "records": [OLD.record("desk", "lan", "desk.home.arpa.", "A", "192.0.2.20"),
                    OLD.record("protected", "lan", "leased.home.arpa.", "A",
                               "192.0.2.7", 300, "lease-source")]}

    def construct(cid, setup, error, reason):
        assert setup_error(setup) == error, cid
        construction.append({"id": cid, "reason": reason, "authority": setup,
            "expected_error": error, "expected_authority_nil": bool(error),
            "expected_stamp": deepcopy(EMPTY_STAMP) if error else stamp(setup)})

    def review(cid, setup, candidate, error="", reason="", principal=None,
               expected=None, candidate_revision=None, authority_kind="constructed",
               candidate_kind="parsed"):
        if candidate_kind == "parsed":
            OLD.assert_catalog(candidate)
        item = {"id": cid, "reason": reason, "authority_kind": authority_kind,
                "authority": deepcopy(setup),
                "authenticated_principal": setup["administrator"] if principal is None else principal,
                "expected_stamp": stamp(setup) if expected is None else deepcopy(expected),
                "candidate_kind": candidate_kind,
                "candidate_input_json": raw(candidate) if candidate_kind == "parsed" else "",
                "candidate_revision": (OLD.revision(candidate) if candidate_kind == "parsed" else "")
                                      if candidate_revision is None else candidate_revision,
                "expected_error": error}
        assert policy_error(item) == error, cid
        if error:
            item["expected_preview"] = None
            rejected.append(item)
        else:
            base = json.loads(setup["current_input_json"])
            data, changes, protected, bound = OLD.expected_review(base, candidate)
            item.update(base_revision=OLD.revision(base),
                        expected_candidate_revision=OLD.revision(candidate),
                        expected_export_json=data.decode("ascii"),
                        expected_export_sha256=hashlib.sha256(data).hexdigest(),
                        expected_export_byte_length=len(data),
                        expected_change_count=changes, expected_protected_count=protected,
                        expected_conservative_bound=bound)
            accepted.append(item)

    # Constructor outcomes are authored independently of the production object.
    construct("one-zone", authority(one), "", "One configured administrator and existing zone.")
    construct("subset-assignment", authority(mixed, ["lan"]), "", "Other zones remain unchanged context.")
    construct("permuted-assignment", authority(mixed, ["spare", "v6", "lab", "v4", "lan"]), "", "Assignments are a set, not an ordered priority list.")
    construct("identity-minimum", authority(one, administrator="a", incarnation="b"), "", "Minimum one-byte identifier in both fields.")
    construct("identity-maximum", authority(one, administrator="a" * 32, incarnation="b" * 32), "", "Exact 32-byte identifiers.")
    construct("identifier-digits-hyphens", authority(one, administrator="admin-0", incarnation="owner-7-a0"), "", "Opaque lowercase identifier syntax, no credential semantics.")
    construct("maximum-generation", authority(one, generation=MAX_GENERATION), "", "uint64 maximum is compared exactly, never incremented.")
    construct("nil-current", authority(one, current_kind="nil"), "ErrAdmissionInput", "No retained current catalog.")
    construct("zero-current", authority(one, current_kind="zero"), "ErrAdmissionInput", "Unconstructed Draft zero value is unavailable.")
    construct("zero-generation", authority(one, generation=0), "ErrAdmissionInput", "Generation zero is absent.")
    for field in ("administrator", "incarnation"):
        for suffix, value in [("empty", ""), ("uppercase", "Administrator"),
                              ("digit-first", "7owner"), ("unicode", "caf\u00e9"),
                              ("newline", "owner\n"), ("oversize", "a" * 33)]:
            args = {field: value}
            construct(field + "-" + suffix, authority(one, **args),
                      "ErrAdmissionInput", "Exact opaque identifier grammar and byte cap.")
    for cid, assignments, reason in [
        ("assignments-empty", [], "No authority can be constructed without an assigned zone."),
        ("assignments-nil", None, "A nil Go slice is also zero assignments."),
        ("assignments-duplicate", ["lan", "lan"], "Duplicate assignment refuses rather than coalescing."),
        ("assignments-unknown", ["unknown"], "No absent zone can be granted."),
        ("assignments-empty-id", [""], "Empty identifier is absent from current zones."),
        ("assignments-wildcard", ["*"], "No wildcard or implicit full authority."),
        ("assignments-zone-name", ["home.arpa."], "Zone names cannot stand in for explicit IDs."),
        ("assignments-oversize", ["lan"] * 9, "Count cap applies before set retention.")]:
        setup = authority(one, [])
        setup["assigned_zones"] = assignments
        construct(cid, setup, "ErrAdmissionInput", reason)

    # Replay every pre-existing reviewer-authored transition. Their literal
    # expected reviews/ownership refusals must survive all-zone policy admission.
    prior = OLD.build()
    for case in prior["accepted"]:
        base, candidate = json.loads(case["base_input_json"]), json.loads(case["candidate_input_json"])
        review("r-m02-" + case["id"], authority(base), candidate,
               reason="All-zone replay: " + case["reason"])
        assert accepted[-1]["expected_export_json"] == case["expected_export_json"]
    for case in prior["rejected"]:
        base, candidate = json.loads(case["base_input_json"]), json.loads(case["candidate_input_json"])
        review("r-m02-" + case["id"], authority(base), candidate,
               "ErrOwnership", "All-zone replay: " + case["reason"])

    for suffix, mutate in [
        ("add", lambda d: d["records"].append(OLD.record("new", "lan", "new.home.arpa.", "AAAA", "2001:db8::4"))),
        ("change", lambda d: OLD.row(d, "desk").update(value="192.0.2.21")),
        ("remove", lambda d: OLD.drop(d, {"desk"})),
        ("no-op", lambda d: None)]:
        candidate = deepcopy(one)
        mutate(candidate)
        review("one-zone-" + suffix, authority(one), candidate,
               reason="One-zone manual operation retains exact protected external record.")

    review("subset-no-op", authority(mixed, ["lan"]), deepcopy(mixed),
           reason="Unchanged manual and protected records outside assignments remain context.")
    changed = deepcopy(mixed)
    OLD.row(changed, "manual-a")["value"] = "192.0.2.21"
    review("subset-change-lan", authority(mixed, ["lan"]), changed,
           reason="Only the changed lan record needs assignment.")
    review("subset-change-permuted", authority(OLD.permuted(mixed), ["lan"]), OLD.permuted(changed),
           reason="Catalog member/array permutations preserve exact stamp and review bytes.")
    v4 = deepcopy(mixed)
    OLD.row(v4, "manual-ptr4")["value"] = "new.home.arpa."
    review("subset-change-ptr4", authority(mixed, ["v4"]), v4,
           reason="PTR permission attaches to the reverse owner zone, not its target name.")
    v6 = deepcopy(mixed)
    OLD.row(v6, "manual-ptr6")["value"] = "outside.example.test."
    review("subset-change-ptr6", authority(mixed, ["v6"]), v6,
           reason="IPv6 PTR target creates no implicit forward-zone requirement or mutation.")
    aaaa = deepcopy(mixed)
    OLD.row(aaaa, "manual-aaaa")["value"] = "2001:db8::21"
    review("subset-change-aaaa", authority(mixed, ["lan"]), aaaa,
           reason="AAAA is checked under its explicit forward-zone assignment.")
    moved = deepcopy(mixed)
    OLD.row(moved, "manual-a").update(zone_id="lab", name="moved.lab.arpa.")
    review("move-both-assigned", authority(mixed, ["lan", "lab"]), moved,
           reason="A same-ID move needs both old and new zone permission.")
    review("move-both-assigned-permuted", authority(mixed, ["lab", "lan"]), moved,
           reason="Assignment order does not change the accepted review.")
    review("move-target-unassigned", authority(mixed, ["lan"]), moved,
           "ErrUnauthorized", "Checking only the old zone would wrongly admit this move.")
    review("move-source-unassigned", authority(mixed, ["lab"]), moved,
           "ErrUnauthorized", "Checking only the new zone would wrongly admit this move.")
    replaced = deepcopy(mixed)
    OLD.drop(replaced, {"manual-a"})
    replaced["records"].append(OLD.record("replacement", "lab", "replacement.lab.arpa.", "A", "198.51.100.9"))
    review("id-replacement-both-assigned", authority(mixed, ["lan", "lab"]), replaced,
           reason="Different IDs remain explicit removal plus addition with both zone permissions.")
    review("id-replacement-removal-unassigned", authority(mixed, ["lab"]), replaced,
           "ErrUnauthorized", "An allowed addition cannot conceal an unauthorized deletion.")
    review("id-replacement-addition-unassigned", authority(mixed, ["lan"]), replaced,
           "ErrUnauthorized", "An allowed deletion cannot conceal an unauthorized addition.")
    deleted = deepcopy(mixed)
    OLD.drop(deleted, {"manual-unchanged"})
    review("remove-unassigned", authority(mixed, ["lan"]), deleted,
           "ErrUnauthorized", "Deletion checks the before zone.")
    added = deepcopy(mixed)
    added["records"].append(OLD.record("new-spare", "spare", "new.spare.arpa.", "A", "198.51.100.9"))
    review("add-unassigned", authority(mixed, ["lan"]), added,
           "ErrUnauthorized", "Addition checks the after zone.")
    changed_unassigned = deepcopy(mixed)
    OLD.row(changed_unassigned, "manual-unchanged")["ttl"] = 1
    review("change-unassigned", authority(mixed, ["lan"]), changed_unassigned,
           "ErrUnauthorized", "Even a TTL-only change in lab requires lab assignment.")
    external = deepcopy(mixed)
    OLD.row(external, "protected-source")["ttl"] = 778
    review("ownership-before-zone-refusal", authority(mixed, ["lan"]), external,
           "ErrOwnership", "Changed external record is structural refusal before missing zone authority.")

    # Explicit precedence cases intentionally combine several invalid inputs.
    setup = authority(one)
    changed_one = deepcopy(one)
    OLD.row(changed_one, "desk")["ttl"] = 777
    for cid, principal in [("wrong-principal", "other"), ("empty-principal", ""),
                           ("principal-case-sensitive", "Administrator"),
                           ("oversized-principal", "a" * 33)]:
        review(cid, setup, deepcopy(one), "ErrUnauthorized",
               "Identity comparison precedes no-op admission.", principal=principal)
    for field, values in [("incarnation", ["", "owner-b", "Owner-a"]),
                          ("generation", [0, 8, MAX_GENERATION]),
                          ("revision", ["", "sha256:" + "0" * 64, "malformed"])]:
        for i, value in enumerate(values):
            expected = stamp(setup)
            expected[field] = value
            review("stale-" + field + "-" + str(i), setup, deepcopy(one),
                   "ErrStaleAuthority", "Every stamp field must compare exactly, including no-op.", expected=expected)
    old_expected = stamp(setup)
    review("aba-same-bytes-new-generation", authority(one, generation=8), deepcopy(one),
           "ErrStaleAuthority", "Content revision is unchanged but the retained generation differs.", expected=old_expected)
    review("replacement-owner-same-bytes", authority(one, incarnation="owner-b"), deepcopy(one),
           "ErrStaleAuthority", "Content revision is unchanged but the retained owner incarnation differs.", expected=old_expected)
    review("maximum-generation-exact", authority(one, generation=MAX_GENERATION), changed_one,
           reason="No float conversion, wrap, increment or decrement of maximum uint64 generation.")
    expected = stamp(authority(one, generation=MAX_GENERATION))
    expected["generation"] -= 1
    review("maximum-generation-one-less", authority(one, generation=MAX_GENERATION), deepcopy(one),
           "ErrStaleAuthority", "Adjacent values near maximum uint64 stay distinct.", expected=expected)
    for kind in ("nil", "zero"):
        review(kind + "-candidate", setup, None, "ErrAdmissionInput",
               "Absent candidate cannot yield a review.", candidate_kind=kind)
        review(kind + "-authority-first", setup, None, "ErrAdmissionInput",
               "Unavailable authority wins over identity/stamp/candidate errors.",
               principal="other", expected=EMPTY_STAMP,
               authority_kind=kind, candidate_kind="nil")
    for cid, rev in [("candidate-revision-empty", ""),
                     ("candidate-revision-malformed", "malformed"),
                     ("candidate-revision-old", OLD.revision(one)),
                     ("candidate-revision-other-valid", "sha256:" + "1" * 64)]:
        review(cid, setup, changed_one, "ErrAdmissionInput",
               "Exact parsed candidate revision is mandatory.", candidate_revision=rev)
    review("identity-before-stale-and-candidate", setup, None, "ErrUnauthorized",
           "Configured identity comparison wins over stale stamp and absent candidate.",
           principal="other", expected=EMPTY_STAMP, candidate_kind="nil")
    review("stale-before-candidate", setup, None, "ErrStaleAuthority",
           "Stamp refusal wins over absent candidate.", expected=EMPTY_STAMP, candidate_kind="nil")
    review("candidate-before-ownership", authority(mixed), external, "ErrAdmissionInput",
           "Candidate identity refusal wins over external modification.", candidate_revision="")
    review("candidate-before-zone", authority(mixed, ["lan"]), changed_unassigned,
           "ErrAdmissionInput", "Candidate identity refusal wins over unauthorized changed zone.", candidate_revision="")

    # Fully valid maximum-count catalogs, eight explicit nonoverlapping zones.
    maximum = {"version": 1, "zones": [
        {"id": f"zone-{i}", "name": f"z{i}.arpa.", "kind": "forward"} for i in range(8)],
        "records": [OLD.record(f"old-{i:03}", f"zone-{i % 8}", f"old{i:03}.z{i % 8}.arpa.",
                               "A", "192.0.2.1") for i in range(256)]}
    maximum_next = deepcopy(maximum)
    maximum_next["records"] = [OLD.record(f"new-{i:03}", f"zone-{i % 8}", f"new{i:03}.z{i % 8}.arpa.",
                                          "AAAA", "2001:db8::1") for i in range(256)]
    construct("eight-assigned-zones", authority(maximum), "", "All eight current zones assigned without extending any bound.")
    review("eight-zone-256-plus-256", authority(maximum), maximum_next,
           reason="Both actual valid 256-record inputs yield all 512 changes over eight assigned zones.")
    review("eight-zone-unassigned-eighth", authority(maximum, [f"zone-{i}" for i in range(7)]), maximum_next,
           "ErrUnauthorized", "Seven assignments cannot authorize the eighth zone's changes.")
    protected = deepcopy(maximum)
    for item in protected["records"]:
        item["owner"] = {"kind": "external", "source": "external-source"}
    review("eight-zone-256-protected-subset-no-op", authority(protected, ["zone-0"]),
           OLD.permuted(protected), reason="All 256 protected records remain exact out-of-scope context on no-op.")

    ids = [case["id"] for case in construction + accepted + rejected]
    assert len(ids) == len(set(ids))
    assert len(prior["accepted"]) == sum(case["id"].startswith("r-m02-") for case in accepted)
    assert len(prior["rejected"]) == sum(case["id"].startswith("r-m02-") for case in rejected)
    assert next(case for case in accepted if case["id"] == "eight-zone-256-plus-256")["expected_change_count"] == 512
    dependencies = {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                    for name in ("manual-preview-oracle.py", "manual-preview-independent.json")}
    return {"format": "independent-manual-admission-goldens-v1", "model": "R-M03/1",
            "source_models": ["R-M01/1", "R-M02/1"],
            "oracle_file": Path(__file__).name,
            "oracle_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "read_only_dependency_sha256": dependencies,
            "authority": "Trusted fixed synthetic policy snapshot and principal input only; no authentication, active-owner freshness, persistence, serving or publication proof.",
            "decision_provenance": "Explicit reviewer-authored outcomes audited against the source design using Python only. Complete canonical review bytes/revisions reuse the read-only independent R-M02 oracle, never Go code.",
            "kinds": {"current_kind": "parsed, nil or zero Draft",
                      "authority_kind": "constructed, nil or zero ManualAuthority",
                      "candidate_kind": "parsed, nil or zero Draft"},
            "construction": construction, "accepted": accepted, "rejected": rejected}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    value = build()
    data = (json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    target = Path(__file__).with_name("manual-admission-independent.json")
    if args.write:
        with target.open("xb") as stream:
            stream.write(data)
    elif args.check:
        assert target.read_bytes() == data, "retained admission fixture differs"
    else:
        print(data.decode("utf-8"), end="")
        return
    print(json.dumps({"construction": len(value["construction"]),
                      "accepted": len(value["accepted"]), "rejected": len(value["rejected"]),
                      "bytes": len(data), "fixture_sha256": hashlib.sha256(data).hexdigest(),
                      "oracle_sha256": value["oracle_sha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()

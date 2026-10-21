#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent public-pattern O-CP/1 encoder and literal fixture author.

Root transcription of reviewer-supplied code, with whitespace/comments compacted.
Expected values and cases are authored independently before product Go.
No product imports, decoder, randomness, subprocesses, network or credentials.
Default creates adjacent independent.json; --check compares without modifying it.
Differing existing evidence is never overwritten.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

MAGIC = b"nomvium-owner-checkpoint-v1\n"
CHECKSUM_DOMAIN = b"nomvium-owner-checkpoint-checksum-v1\n"
DRAFT_DOMAIN = b"nomvium-record-draft-v1\n"
FILE_LIMIT = 196608
JSON_LIMIT = 4 * 1024 * 1024
MAX_U64 = (1 << 64) - 1
ZERO = bytes(32)
ASCENDING = bytes(range(32))
ALL_FF = bytes([255]) * 32

def u8(value):
    return struct.pack(">B", value)

def u32(value):
    return struct.pack(">I", value)

def u64(value):
    return struct.pack(">Q", value)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

def catalog(zone_pairs):
    return canonical({"version": 1, "zones": [{"id": identifier, "name": name, "kind": "forward"} for identifier, name in zone_pairs], "records": []})

CATALOG = catalog([("lan", "home.arpa.")])
OLD_CATALOG = catalog([("lan", "previous.home.arpa.")])
TWO_ZONE_CATALOG = catalog([("lab", "lab.other.arpa."), ("lan", "home.arpa.")])
EIGHT_IDS = tuple("z" + str(index) for index in range(8))
EIGHT_ZONE_CATALOG = catalog([(identifier, identifier + ".home.arpa.") for identifier in EIGHT_IDS])

def draft_digest(catalog_bytes):
    return hashlib.sha256(DRAFT_DOMAIN + catalog_bytes).digest()

def revision(digest):
    return "sha256:" + digest.hex()

def acknowledgement(generation, catalog_bytes, receipt=ZERO):
    return {"generation": generation, "receipt": receipt, "catalog": catalog_bytes}

def pending_attempt(generation, intended, zones=("lan",), ack_catalog=None):
    return {"generation": generation, "intended_digest": draft_digest(intended), "base_digest": ZERO if ack_catalog is None else draft_digest(ack_catalog), "operation": 1, "zones": tuple(zones)}

def state(generation, phase=1, incarnation="owner-a", policy=ZERO, intended=CATALOG, ack=None, pending=None):
    return {"incarnation": incarnation, "generation": generation, "policy": policy, "phase": phase, "intended": intended, "ack": ack, "pending": pending}

def payload_for(spec):
    chunks, spans, position = [], {}, 0
    def field(name, data):
        nonlocal position
        assert name not in spans
        spans[name] = (position, position + len(data))
        chunks.append(data)
        position += len(data)
    incarnation = spec["incarnation"].encode("ascii")
    field("incarnation_length", u8(len(incarnation)))
    field("incarnation", incarnation)
    field("generation", u64(spec["generation"]))
    field("policy_digest", spec["policy"])
    field("phase", u8(spec["phase"]))
    field("intended_length", u32(len(spec["intended"])))
    field("intended", spec["intended"])
    ack = spec["ack"]
    field("ack_present", u8(int(ack is not None)))
    if ack is not None:
        field("ack_generation", u64(ack["generation"]))
        field("ack_receipt_digest", ack["receipt"])
        field("ack_catalog_length", u32(len(ack["catalog"])))
        field("ack_catalog", ack["catalog"])
    pending = spec["pending"]
    field("pending_present", u8(int(pending is not None)))
    if pending is not None:
        field("pending_generation", u64(pending["generation"]))
        field("pending_intended_digest", pending["intended_digest"])
        field("pending_base_digest", pending["base_digest"])
        field("operation", u8(pending["operation"]))
        field("zone_count", u8(len(pending["zones"])))
        for index, identifier in enumerate(pending["zones"]):
            encoded = identifier.encode("ascii")
            field("zone_" + str(index) + "_length", u8(len(encoded)))
            field("zone_" + str(index), encoded)
    payload = b"".join(chunks)
    assert len(payload) == position
    return payload, spans

def seal(payload, magic=MAGIC, declared_length=None):
    if declared_length is None:
        declared_length = len(payload)
    framed = magic + u32(declared_length) + payload
    return framed + hashlib.sha256(CHECKSUM_DOMAIN + framed).digest()

def encoding(spec):
    payload, spans = payload_for(spec)
    return seal(payload), payload, spans

def changed(spec, replacements):
    payload, spans = payload_for(spec)
    mutable = bytearray(payload)
    for field, replacement in replacements:
        begin, end = spans[field]
        assert len(replacement) == end - begin
        mutable[begin:end] = replacement
    return seal(bytes(mutable))

def changed_one(spec, field, replacement):
    return changed(spec, [(field, replacement)])

def different_digest(digest):
    assert len(digest) == 32
    return bytes([digest[0] ^ 1]) + digest[1:]

def zero_summary():
    return {"Incarnation": "", "Generation": 0, "PolicyDigest": ZERO.hex(), "Phase": 0, "IntendedRevision": "", "HasAck": False, "AckGeneration": 0, "AckRevision": "", "AckReceiptDigest": ZERO.hex(), "HasPending": False, "PendingGeneration": 0, "PendingIntendedRevision": "", "PendingBaseRevision": "", "PendingZones": None}

def summary(spec):
    result = zero_summary()
    result.update({"Incarnation": spec["incarnation"], "Generation": spec["generation"], "PolicyDigest": spec["policy"].hex(), "Phase": spec["phase"], "IntendedRevision": revision(draft_digest(spec["intended"]))})
    ack = spec["ack"]
    if ack is not None:
        result.update({"HasAck": True, "AckGeneration": ack["generation"], "AckRevision": revision(draft_digest(ack["catalog"])), "AckReceiptDigest": ack["receipt"].hex()})
    pending = spec["pending"]
    if pending is not None:
        result.update({"HasPending": True, "PendingGeneration": pending["generation"], "PendingIntendedRevision": revision(pending["intended_digest"]), "PendingBaseRevision": "" if ack is None else revision(pending["base_digest"]), "PendingZones": list(pending["zones"])})
    return result

def build():
    cases = []
    def valid(name, spec):
        raw, _, _ = encoding(spec)
        if spec["generation"] == MAX_U64:
            startup = {"error": "exhausted", "export_hex": None, "summary": None}
        else:
            candidate = dict(spec)
            candidate["generation"] += 1
            if candidate["phase"] == 2:
                candidate["phase"] = 3
            candidate_raw, _, _ = encoding(candidate)
            startup = {"error": "", "export_hex": candidate_raw.hex(), "summary": summary(candidate)}
        cases.append({"name": name, "input_hex": raw.hex(), "error": "", "summary": summary(spec), "export_hex": raw.hex(), "startup": startup})
    def refused(name, raw, error="input"):
        assert error in ("input", "limit")
        assert len(raw) <= FILE_LIMIT + 1
        cases.append({"name": name, "input_hex": raw.hex(), "error": error, "summary": None, "export_hex": None, "startup": None})
    valid("ready_no_ack_minimum_incarnation", state(1, incarnation="a"))
    valid("ready_historical_ack_zero_receipt", state(7, ack=acknowledgement(4, OLD_CATALOG, ZERO)))
    no_ack_pending = state(9, phase=2, policy=ALL_FF, pending=pending_attempt(9, CATALOG))
    valid("pending_no_ack", no_ack_pending)
    valid("recovery_no_ack_maximum_incarnation", state(10, phase=3, incarnation="a" + "b" * 31, policy=ASCENDING, pending=pending_attempt(9, CATALOG)))
    valid("pending_ack_same_catalog_newer_attempt", state(12, phase=2, ack=acknowledgement(4, CATALOG, ALL_FF), pending=pending_attempt(10, CATALOG, ack_catalog=CATALOG)))
    all_fields = state(17, phase=3, policy=ASCENDING, ack=acknowledgement(5, OLD_CATALOG, ASCENDING), pending=pending_attempt(12, CATALOG, ack_catalog=OLD_CATALOG))
    valid("recovery_ack_distinct_catalog", all_fields)
    valid("ready_generation_maximum_exhausted", state(MAX_U64, ack=acknowledgement(MAX_U64, CATALOG, ASCENDING)))
    valid("pending_generation_maximum_exhausted", state(MAX_U64, phase=2, pending=pending_attempt(MAX_U64, CATALOG)))
    valid("eight_zones_startup_reaches_maximum", state(MAX_U64 - 1, phase=2, incarnation="a" + "b" * 31, policy=ASCENDING, intended=EIGHT_ZONE_CATALOG, ack=acknowledgement(1, EIGHT_ZONE_CATALOG, ALL_FF), pending=pending_attempt(MAX_U64 - 1, EIGHT_ZONE_CATALOG, zones=EIGHT_IDS, ack_catalog=EIGHT_ZONE_CATALOG)))
    raw, payload, spans = encoding(all_fields)
    assert len(spans) == 20
    refused("empty_input", b"")
    refused("whole_cap_exact_malformed", bytes(FILE_LIMIT))
    refused("whole_cap_plus_one", bytes(FILE_LIMIT + 1), "limit")
    refused("wrong_magic_with_matching_checksum", seal(payload, magic=b"N" + MAGIC[1:]))
    refused("missing_length_frame", MAGIC + bytes(3))
    refused("declared_payload_length_mismatch", seal(payload, declared_length=len(payload) + 1))
    refused("missing_checksum_byte", raw[:-1])
    refused("incorrect_checksum", raw[:-1] + bytes([raw[-1] ^ 1]))
    refused("trailing_whole_file_byte", raw + b"\x00")
    refused("trailing_payload_byte_resealed", seal(payload + b"\x00"))
    refused("incarnation_length_zero", changed_one(all_fields, "incarnation_length", u8(0)))
    refused("incarnation_length_33", changed_one(all_fields, "incarnation_length", u8(33)))
    refused("incarnation_uppercase", changed_one(all_fields, "incarnation", b"Owner-a"))
    refused("bad_incarnation_precedes_later_catalog_limit", changed(all_fields, [("incarnation", b"1wner-a"), ("intended_length", u32(65537))]))
    refused("generation_zero", changed_one(all_fields, "generation", u64(0)))
    refused("unknown_phase", changed_one(all_fields, "phase", u8(4)))
    refused("intended_length_zero", changed_one(all_fields, "intended_length", u32(0)))
    refused("intended_length_cap_plus_one", changed_one(all_fields, "intended_length", u32(65537)), "limit")
    refused("intended_length_huge_u32", changed_one(all_fields, "intended_length", u32((1 << 32) - 1)), "limit")
    refused("intended_length_exact_cap_malformed", encoding(dict(all_fields, intended=b"x" * 65536))[0])
    malformed_intended = dict(all_fields, intended=b"{")
    refused("malformed_intended_precedes_later_ack_limit", changed_one(malformed_intended, "ack_catalog_length", u32(65537)))
    noncanonical = json.dumps(json.loads(CATALOG), sort_keys=True, indent=1).encode("ascii")
    refused("noncanonical_intended", encoding(dict(all_fields, intended=noncanonical))[0])
    wrong_version = json.loads(CATALOG)
    wrong_version["version"] = 2
    refused("invalid_record_draft_version", encoding(dict(all_fields, intended=canonical(wrong_version)))[0])
    refused("invalid_ack_presence_flag", changed_one(all_fields, "ack_present", u8(2)))
    refused("ack_generation_zero", changed_one(all_fields, "ack_generation", u64(0)))
    refused("ack_generation_future", changed_one(all_fields, "ack_generation", u64(18)))
    refused("ack_catalog_length_zero", changed_one(all_fields, "ack_catalog_length", u32(0)))
    refused("ack_catalog_length_cap_plus_one", changed_one(all_fields, "ack_catalog_length", u32(65537)), "limit")
    refused("ack_catalog_length_huge_u32", changed_one(all_fields, "ack_catalog_length", u32((1 << 32) - 1)), "limit")
    refused("ack_catalog_length_exact_cap_malformed", encoding(dict(all_fields, ack=acknowledgement(5, b"x" * 65536, ASCENDING)))[0])
    noncanonical_ack = json.dumps(json.loads(OLD_CATALOG), sort_keys=True, indent=1).encode("ascii")
    bad_ack_spec = dict(all_fields, ack=acknowledgement(5, noncanonical_ack, ASCENDING))
    refused("noncanonical_ack_precedes_later_zone_limit", changed_one(bad_ack_spec, "zone_count", u8(9)))
    refused("invalid_pending_presence_flag", changed_one(all_fields, "pending_present", u8(2)))
    refused("pending_generation_zero", changed_one(all_fields, "pending_generation", u64(0)))
    refused("pending_generation_future", changed_one(all_fields, "pending_generation", u64(18)))
    refused("pending_intended_digest_mismatch", changed_one(all_fields, "pending_intended_digest", different_digest(draft_digest(CATALOG))))
    refused("no_ack_requires_zero_base_sentinel", changed_one(no_ack_pending, "pending_base_digest", ASCENDING))
    refused("ack_base_revision_mismatch", changed_one(all_fields, "pending_base_digest", different_digest(draft_digest(OLD_CATALOG))))
    refused("pending_attempt_not_newer_than_ack", changed_one(all_fields, "pending_generation", u64(5)))
    refused("unknown_operation", changed_one(all_fields, "operation", u8(0)))
    refused("zone_count_zero", changed_one(all_fields, "zone_count", u8(0)))
    refused("zone_limit_precedes_deferred_future_ack", changed(all_fields, [("ack_generation", u64(18)), ("zone_count", u8(9))]), "limit")
    refused("zone_identifier_length_zero", changed_one(all_fields, "zone_0_length", u8(0)))
    refused("zone_identifier_length_33", changed_one(all_fields, "zone_0_length", u8(33)))
    refused("zone_identifier_uppercase", changed_one(all_fields, "zone_0", b"Lan"))
    def two_zone_pending(zones):
        return state(17, phase=2, intended=TWO_ZONE_CATALOG, ack=acknowledgement(5, OLD_CATALOG, ASCENDING), pending=pending_attempt(12, TWO_ZONE_CATALOG, zones=zones, ack_catalog=OLD_CATALOG))
    refused("duplicate_pending_zone", encoding(two_zone_pending(("lab", "lab")))[0])
    refused("pending_zones_not_strictly_sorted", encoding(two_zone_pending(("lan", "lab")))[0])
    refused("pending_zone_not_in_intended_catalog", changed_one(all_fields, "zone_0", b"wan"))
    refused("ready_with_pending", changed_one(all_fields, "phase", u8(1)))
    refused("pending_phase_without_pending", encoding(state(17, phase=2))[0])
    refused("recovery_phase_without_pending", encoding(state(17, phase=3))[0])
    for field, (_, end) in spans.items():
        assert end > 0
        refused("truncated_field_" + field, seal(payload[:end - 1]))
    over_limit_payload = changed_one(all_fields, "intended_length", u32(65537))
    refused("bad_checksum_precedes_payload_limit", over_limit_payload[:-1] + bytes([over_limit_payload[-1] ^ 1]))
    assert len(cases) == 80
    assert sum(case["error"] == "" for case in cases) == 9
    assert len({case["name"] for case in cases}) == len(cases)
    assert all(len(bytes.fromhex(case["input_hex"])) <= FILE_LIMIT + 1 for case in cases)
    invalid_receiver = {"export_hex": None, "summary": zero_summary(), "startup_error": "input"}
    return {
        "schema": "nomvium-owner-checkpoint-independent-v1",
        "provenance": {
            "basis": "Parent-supplied O-CP/1 contract, including empty absent-base Summary revision and deferred inter-field generation ordering",
            "role": "Independent public-pattern expectations authored before product Go; signed freeze chronology is recorded separately",
            "expected_errors": "Explicit contract classifications; no decoder or product implementation was invoked to obtain them",
            "authority": "Unbound asserted data and startup candidates only; no generation allocation, consumption, reservation, issuance, current-owner proof or native publication authority",
        },
        "limits": {"case_count": 80, "valid_case_count": 9, "invalid_case_count": 71, "maximum_case_binary_bytes": FILE_LIMIT + 1, "maximum_fixture_json_bytes": JSON_LIMIT},
        "receiver_expectations": {"nil_checkpoint": invalid_receiver, "zero_checkpoint": invalid_receiver},
        "required_wrapper_checks": [
            "For each valid case, Parse then Export equals export_hex exactly.",
            "For every refusal, Parse returns nil and the fixed expected error.",
            "Summary equals every supplied field, including null absent zones.",
            "StageStartup matches exact candidate bytes and complete Summary.",
            "Repeated staging of the same original matches the same candidate.",
            "Staging leaves the original Export and Summary unchanged.",
            "Max-generation staging returns nil/exhausted and leaves original unchanged.",
            "Mutating the Parse input cannot change the parsed value.",
            "Mutating an Export result cannot change later Export or Summary.",
            "Mutating Summary arrays or PendingZones cannot change the original.",
            "Copying/reassigning a Checkpoint wrapper cannot change its original.",
            "Nil/zero receivers match receiver_expectations without panic.",
        ],
        "cases": cases,
    }

def read_bounded(path):
    try:
        with path.open("rb") as handle:
            existing = handle.read(JSON_LIMIT + 1)
    except OSError:
        raise SystemExit("fixture read failed") from None
    if len(existing) > JSON_LIMIT:
        raise SystemExit("existing fixture exceeds the fixed JSON cap")
    return existing

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check adjacent independent.json without modifying it")
    args = parser.parse_args()
    packet = build()
    encoded = (json.dumps(packet, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    if len(encoded) > JSON_LIMIT:
        raise SystemExit("generated fixture exceeds the fixed JSON cap")
    destination = Path(__file__).resolve().with_name("independent.json")
    if args.check:
        if read_bounded(destination) != encoded:
            raise SystemExit("fixture differs from deterministic expectations")
        status = "checked"
    else:
        try:
            with destination.open("xb") as handle:
                written = handle.write(encoded)
                if written != len(encoded):
                    raise OSError("short fixture write")
            status = "created"
        except FileExistsError:
            if read_bounded(destination) != encoded:
                raise SystemExit("existing fixture differs; preserve it before any revision")
            status = "unchanged"
        except OSError:
            raise SystemExit("fixture write failed; inspect retained file") from None
    print("cases=80 valid=9 invalid=71 json_bytes=" + str(len(encoded)) + " status=" + status)

if __name__ == "__main__":
    main()

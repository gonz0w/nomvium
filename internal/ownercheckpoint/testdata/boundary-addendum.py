#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent POSTIMPLEMENTATION maximum-identifier regression.

Root transcription of independently supplied code, whitespace/comments compacted.
Reads adjacent frozen oracle.py helpers without executing its main function.
No product imports, Go invocation, randomness, network or native operations.
Creates only adjacent boundary-addendum.json; never overwrites differing bytes.
"""
import argparse
import json
from pathlib import Path
import runpy

JSON_LIMIT = 65536

def build():
    directory = Path(__file__).resolve().parent
    independent = runpy.run_path(str(directory / "oracle.py"), run_name="ownercheckpoint_independent_helpers")
    identifiers = tuple("a" + format(index, "02d") + "b" * 29 for index in range(8))
    assert len(identifiers) == 8
    assert all(len(identifier) == 32 for identifier in identifiers)
    assert tuple(sorted(identifiers)) == identifiers
    draft = independent["catalog"]([(identifier, "n" + str(index) + ".boundary.arpa.") for index, identifier in enumerate(identifiers)])
    maximum = (1 << 64) - 1
    original = independent["state"](maximum - 1, phase=2, incarnation="a" + "b" * 31, policy=bytes(range(32)), intended=draft, ack=independent["acknowledgement"](1, draft, bytes([255]) * 32), pending=independent["pending_attempt"](maximum - 1, draft, zones=identifiers, ack_catalog=draft))
    candidate = dict(original)
    candidate["generation"] = maximum
    candidate["phase"] = 3
    raw, _, _ = independent["encoding"](original)
    next_raw, _, _ = independent["encoding"](candidate)
    assert len(raw) - 2 * len(draft) == 526
    assert len(next_raw) == len(raw)
    assert len(raw) < 196608
    return {
        "schema": "nomvium-owner-checkpoint-postimplementation-v1",
        "packet_role": "postimplementation_regression",
        "provenance": {
            "basis": "Independent review identified missing valid maximum-length pending-zone identifier coverage after product implementation",
            "derivation": "Fixed public patterns and the frozen independent Python encoder only; no product implementation or output",
            "original_packet": "Original 80-case preimplementation packet is unchanged",
        },
        "expected_layout": {"incarnation_bytes": 32, "pending_zone_count": 8, "each_pending_zone_identifier_bytes": 32, "framing_and_metadata_bytes": 526},
        "cases": [{"name": "maximum_identifier_metadata_startup_to_maximum", "input_hex": raw.hex(), "error": "", "summary": independent["summary"](original), "export_hex": raw.hex(), "startup": {"error": "", "export_hex": next_raw.hex(), "summary": independent["summary"](candidate)}}],
    }

def read_bounded(path):
    try:
        with path.open("rb") as handle:
            data = handle.read(JSON_LIMIT + 1)
    except OSError:
        raise SystemExit("addendum read failed") from None
    if len(data) > JSON_LIMIT:
        raise SystemExit("existing addendum exceeds fixed cap")
    return data

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    encoded = (json.dumps(build(), sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    if len(encoded) > JSON_LIMIT:
        raise SystemExit("generated addendum exceeds fixed cap")
    destination = Path(__file__).resolve().with_name("boundary-addendum.json")
    if args.check:
        if read_bounded(destination) != encoded:
            raise SystemExit("addendum differs from independent expectations")
        status = "checked"
    else:
        try:
            with destination.open("xb") as handle:
                if handle.write(encoded) != len(encoded):
                    raise OSError("short write")
            status = "created"
        except FileExistsError:
            if read_bounded(destination) != encoded:
                raise SystemExit("existing addendum differs; preserve it before revision")
            status = "unchanged"
        except OSError:
            raise SystemExit("addendum write failed; inspect retained file") from None
    print("postimplementation_cases=1 overhead_bytes=526 json_bytes=" + str(len(encoded)) + " status=" + status)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Independent A-BOOT/1 oracle over public bytes and synthetic facts only.

Never provision any value here. No credential path is opened, UID queried,
randomness used, or Go imported/invoked. Private fake-operation labels and
begin/finish/copy/poison actions are controlled test arrangements, not APIs.
All successful future Go fixtures must use private deterministic factories.
--check compares the neighboring frozen JSON without writing it.
"""

import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path


CONFIG_ERROR = "ErrConfiguration"
UNAVAILABLE = "ErrUnavailable"
PUBLIC_UID = 10001
DIR = 0o040000
REG = 0o100000
LINK = 0o120000
NAMES = ["/", "/var", "/var/db", "/var/db/nomvium-management",
         "/var/db/nomvium-management/admin.verifier"]
PUBLIC_DIGEST = "dd71ad913172606bd805aa4c4b55ee8e268dcce4ed47b6624be7e5ce938d9666"
FACT_FIELDS = ["device", "inode", "uid", "gid", "mode", "links", "size",
               "mtime_s", "mtime_ns", "ctime_s", "ctime_ns", "flags", "generation"]


class Refusal(Exception):
    pass


def identifier(value):
    return (1 <= len(value) <= 32 and 97 <= value[0] <= 122
            and all(97 <= c <= 122 or 48 <= c <= 57 or c == 45 for c in value))


def config(principal="admin", verifier=PUBLIC_DIGEST, policy="private-1"):
    return ("nomvium-admin-verifier-v1\nprincipal=" + principal + "\nverifier="
            + verifier + "\npolicy=" + policy + "\n").encode("utf-8")


def parse(raw):
    if not 1 <= len(raw) <= 4096:
        raise Refusal(CONFIG_ERROR)
    lines = raw.split(b"\n")
    if len(lines) != 5 or lines[0] != b"nomvium-admin-verifier-v1" or lines[4] != b"":
        raise Refusal(CONFIG_ERROR)
    if not lines[1].startswith(b"principal=") or not lines[2].startswith(b"verifier=") or not lines[3].startswith(b"policy="):
        raise Refusal(CONFIG_ERROR)
    principal, encoded, policy = lines[1][10:], lines[2][9:], lines[3][7:]
    if not identifier(principal) or not identifier(policy):
        raise Refusal(CONFIG_ERROR)
    if len(encoded) != 64 or any(c not in b"0123456789abcdef" for c in encoded):
        raise Refusal(CONFIG_ERROR)
    verifier = bytes.fromhex(encoded.decode("ascii"))
    if verifier == bytes(32):
        raise Refusal(CONFIG_ERROR)
    return {"principal": principal.decode("ascii"), "verifier_bytes": list(verifier),
            "policy_reference": policy.decode("ascii")}


def base_facts(length, uid=PUBLIC_UID):
    result = []
    for node in range(5):
        result.append({"device": 1, "inode": 100 + node,
                       "uid": 0 if node < 3 else uid, "gid": 0 if node < 3 else uid,
                       "mode": (DIR | (0o700 if node == 3 else 0o755)) if node < 4 else REG | 0o600,
                       "links": 2 + node if node < 3 else (2 if node == 3 else 1),
                       "size": 512 if node < 4 else length,
                       "mtime_s": 1000, "mtime_ns": node,
                       "ctime_s": 2000, "ctime_ns": node,
                       "flags": 0, "generation": 7 + node,
                       "atime_s": 3000, "atime_ns": node})
    return result


def role(node, facts, uid):
    mode = facts["mode"]
    if mode & 0o7000:
        return False
    if node < 4:
        if mode & 0o170000 != DIR or facts["links"] <= 0:
            return False
        if node < 3:
            return facts["uid"] == 0 and mode & 0o022 == 0
        return facts["uid"] == uid and mode & 0o777 == 0o700
    return (mode & 0o170000 == REG and facts["uid"] == uid
            and mode & 0o777 == 0o600 and facts["links"] == 1 and 1 <= facts["size"] <= 4096)


def equal(left, right):
    return all(left[key] == right[key] for key in FACT_FIELDS)


def load(spec, configs):
    trace, held, original, uncertain = [], [], {}, []
    raw = bytes(configs[spec.get("config", "valid")]["bytes"])
    uid = spec.get("uid", PUBLIC_UID)
    facts = base_facts(len(raw), uid)
    for change in spec.get("facts", []):
        facts[change["node"]][change["field"]] = change["value"]

    def operation(op, node=None, phase=None, **fields):
        call = {"op": op, **fields}
        if node is not None:
            call["node"] = node
        if phase is not None:
            call["phase"] = phase
        trace.append(call)
        failure = spec.get("fail")
        if failure and all(call.get(k) == v for k, v in failure.items()):
            raise Refusal(CONFIG_ERROR)

    def observed(node, phase):
        result = dict(facts[node])
        for change in spec.get("observations", []):
            if change["node"] == node and change["phase"] == phase:
                result[change["field"]] = change["value"]
        return result

    error, parsed, factory_calls = "", None, 0
    if spec.get("target", "openbsd") != "openbsd":
        return {"error": UNAVAILABLE, "bootstrap_is_nil": True, "factory_calls": 0,
                "trace": [], "call_counts": {}, "close_unproven_nodes": []}
    try:
        operation("geteuid")
        if uid == 0:
            raise Refusal(CONFIG_ERROR)
        for node in range(5):
            operation("lstat", node, "before")
            initial = observed(node, "before")
            if not role(node, initial, uid):
                raise Refusal(CONFIG_ERROR)
            original[node] = initial
            flags = ["RDONLY", "CLOEXEC", "NOFOLLOW", "NONBLOCK"]
            if node < 4:
                flags.append("DIRECTORY")
            operation("open", node, flags=flags)
            held.append(node)
            operation("fstat", node, "after-open")
            current = observed(node, "after-open")
            if not role(node, current, uid) or not equal(initial, current):
                raise Refusal(CONFIG_ERROR)
        reads = []
        for pass_index in range(2):
            operation("pread", 4, pass_index=pass_index, offset=0, buffer_bytes=4097)
            setting = spec.get("reads", {}).get(str(pass_index), {})
            material = bytes(configs[setting.get("config", spec.get("config", "valid"))]["bytes"])
            count = setting.get("count", len(material))
            if setting.get("error") or count != original[4]["size"] or not 0 <= count <= 4096:
                raise Refusal(CONFIG_ERROR)
            if len(material) < count:
                raise ValueError("fixture must supply every returned byte")
            reads.append(material[:count])
            if pass_index == 1 and reads[0] != reads[1]:
                raise Refusal(CONFIG_ERROR)
        for node in reversed(held):
            operation("fstat", node, "final")
            current = observed(node, "final-fstat")
            if not role(node, current, uid) or not equal(original[node], current):
                raise Refusal(CONFIG_ERROR)
            operation("lstat", node, "final")
            current = observed(node, "final-lstat")
            if not role(node, current, uid) or not equal(original[node], current):
                raise Refusal(CONFIG_ERROR)
    except Refusal as failure:
        error = str(failure)
    finally:
        for node in reversed(held):
            try:
                operation("close", node)
                if node in spec.get("close_errors", []):
                    raise Refusal(CONFIG_ERROR)
            except Refusal:
                uncertain.append(node)
                error = CONFIG_ERROR
    if not error:
        try:
            parsed = parse(reads[0])
        except Refusal as failure:
            error = str(failure)
    if not error:
        factory_calls = 1
        trace.append({"op": "factory", "principal": parsed["principal"],
                      "verifier_bytes": parsed["verifier_bytes"]})
        if spec.get("factory", "valid") != "valid":
            error = UNAVAILABLE
    result = {"error": error, "bootstrap_is_nil": bool(error), "factory_calls": factory_calls,
              "trace": trace, "call_counts": dict(Counter(item["op"] for item in trace)),
              "close_unproven_nodes": uncertain}
    if not error:
        result.update(parsed=parsed, manager_identity="manager-1")
    return result


def bootstrap_script(case_id, actions, loaders):
    phase, storage, wrappers = "empty", None, {}
    configured_loader = "valid"
    calls, factory_count = [], 0
    outputs = []
    for action in actions:
        op = action["op"]
        result = {"error": "", "bootstrap_is_nil": True, "trace": []}

        def publish_wrapper(key):
            wrappers[key] = storage
            result.update(bootstrap_is_nil=False, manager_identity=storage["manager_identity"],
                          policy_reference=storage["policy_reference"], manager_poisoned=storage["poisoned"])

        if op == "arrange_loader":
            configured_loader = action["loader"]
        elif op in ("start", "begin_start"):
            if phase == "ready":
                result["error"] = "ErrInitialized"
            elif phase == "failed":
                result["error"] = UNAVAILABLE
            elif phase == "starting":
                result["error"] = "ErrBusy"
            else:
                phase = "starting"
                if op == "begin_start":
                    result["private_call_pending"] = True
        elif op == "current":
            if phase == "ready":
                publish_wrapper(action["id"])
            else:
                result["error"] = "ErrBusy" if phase == "starting" else UNAVAILABLE
        elif op == "copy_handle":
            wrappers[action["id"]] = wrappers.get(action["source"])
        elif op == "zero_handle":
            wrappers[action["id"]] = None
        elif op == "poison_manager":
            assert storage is not None
            storage["poisoned"] = True
        elif op == "getters":
            handle = wrappers.get(action["id"])
            result.update(manager_identity=handle["manager_identity"] if handle else "",
                          policy_reference=handle["policy_reference"] if handle else "",
                          manager_poisoned=handle["poisoned"] if handle else False)
        elif op != "finish_start":
            raise ValueError("unknown private fixture action")
        if (op == "start" and phase == "starting" and not result["error"]) or op == "finish_start":
            assert phase == "starting"
            completed = copy.deepcopy(loaders[configured_loader]["want"])
            calls.extend(completed["trace"])
            result["trace"] = completed["trace"]
            factory_count += completed["factory_calls"]
            result["error"] = completed["error"]
            if completed["error"]:
                phase = "failed"
            else:
                phase = "ready"
                storage = {"manager_identity": completed["manager_identity"],
                           "policy_reference": completed["parsed"]["policy_reference"], "poisoned": False}
                publish_wrapper(action["id"])
        result.update(phase=phase, total_factory_calls=factory_count, total_calls=len(calls))
        outputs.append({**action, "want": result})
    return {"id": case_id, "steps": outputs}


def build():
    configs = {}

    def add_config(name, raw):
        result = {"error": ""}
        try:
            result["parsed"] = parse(raw)
        except Refusal as failure:
            result["error"] = str(failure)
        configs[name] = {"bytes": list(raw), "length": len(raw), "want": result}

    valid = config()
    add_config("valid", valid)
    add_config("valid-minimum-identifiers", config("a", policy="p"))
    add_config("valid-maximum-identifiers", config("a" + "z9-" * 10 + "z", policy="p" + "z9-" * 10 + "z"))
    add_config("valid-opaque-ascending-verifier", config(verifier=bytes(range(32)).hex()))
    add_config("valid-opaque-all255-verifier", config(verifier="ff" * 32))
    add_config("valid-alternate-policy", config(policy="other-policy"))
    add_config("same-length-changed-principal", config("other"))
    malformed = {"empty": b"", "missing-final-LF": valid[:-1], "CRLF": valid.replace(b"\n", b"\r\n"),
                 "NUL": valid.replace(b"admin\n", b"ad\x00in\n"), "BOM": b"\xef\xbb\xbf" + valid,
                 "extra-blank-line": valid + b"\n", "extra-field": valid + b"extra=x\n",
                 "duplicate-field": valid + b"principal=admin\n", "wrong-magic": b"x" + valid[1:],
                 "reordered-fields": b"\n".join([valid.split(b"\n")[0], valid.split(b"\n")[2], valid.split(b"\n")[1], valid.split(b"\n")[3], b""]),
                 "unknown-field": valid.replace(b"policy=", b"scope="),
                 "upper-hex": config(verifier=PUBLIC_DIGEST.upper()), "short-hex": config(verifier=PUBLIC_DIGEST[:-1]),
                 "long-hex": config(verifier=PUBLIC_DIGEST + "0"), "nonhex": config(verifier="g" + PUBLIC_DIGEST[1:]),
                 "zero-unset-verifier": config(verifier="00" * 32), "padded-verifier": config(verifier=PUBLIC_DIGEST + "="),
                 "trailing-byte": valid + b"x", "leading-space": b" " + valid,
                 "comment": b"#public\n" + valid,
                 "size1": b"x", "size4095": valid + b"x" * (4095 - len(valid)),
                 "size4096": valid + b"x" * (4096 - len(valid)),
                 "size4097": valid + b"x" * (4097 - len(valid))}
    for name, raw in malformed.items():
        add_config(name, raw)
    for field in ("principal", "policy"):
        for name, value in (("empty", ""), ("overlong", "a" * 33), ("uppercase", "Admin"),
                            ("digit-first", "1admin"), ("dot", "a.b"), ("underscore", "a_b"),
                            ("path", "a/b"), ("space", "a b"), ("tab", "a\t"), ("unicode", "admín")):
            args = {field: value}
            add_config(field + "-" + name, config(**args))
    loaders = {}

    def add_loader(name, **spec):
        loaders[name] = {"input": spec, "want": load(spec, configs)}

    add_loader("valid")
    for name in configs:
        add_loader("configuration-" + name, config=name)
    add_loader("unsupported-target", target="darwin")
    add_loader("root-EUID", uid=0)
    for node in range(5):
        variants = {"symlink": ("mode", LINK | 0o777), "wrong-type": ("mode", (REG | 0o600) if node < 4 else DIR | 0o700),
                    "setuid": ("mode", base_facts(len(valid))[node]["mode"] | 0o4000),
                    "setgid": ("mode", base_facts(len(valid))[node]["mode"] | 0o2000),
                    "sticky": ("mode", base_facts(len(valid))[node]["mode"] | 0o1000),
                    "wrong-owner": ("uid", 1 if node < 3 else PUBLIC_UID + 1), "zero-links": ("links", 0)}
        if node < 3:
            variants.update(group_write=("mode", DIR | 0o775), world_write=("mode", DIR | 0o757))
        else:
            variants["extra-permission"] = ("mode", (DIR | 0o710) if node == 3 else REG | 0o640)
        if node == 4:
            variants.update(two_links=("links", 2), zero_size=("size", 0), cap_plus_one_size=("size", 4097))
        for name, (field, value) in variants.items():
            add_loader("role-node" + str(node) + "-" + name, facts=[{"node": node, "field": field, "value": value}])
    for phase, op in (("before", "lstat"), ("after-open", "fstat"), ("final-fstat", "fstat"), ("final-lstat", "lstat")):
        call_phase = "final" if phase.startswith("final-") else phase
        for node in range(5):
            add_loader("failure-" + phase + "-node" + str(node), fail={"op": op, "node": node, "phase": call_phase})
    for node in range(5):
        add_loader("failure-open-node" + str(node), fail={"op": "open", "node": node})
        add_loader("failure-close-node" + str(node), close_errors=[node])
    add_loader("all-close-errors-still-attempted-once", close_errors=[0, 1, 2, 3, 4])
    add_loader("earlier-stat-and-close-errors", fail={"op": "fstat", "node": 3, "phase": "after-open"}, close_errors=[0, 2, 3])
    for phase in ("after-open", "final-fstat", "final-lstat"):
        for node in range(5):
            # Every field at each observation stage, plus inode substitution
            # at every ancestor; avoid an unnecessary field/node cross-product.
            for field in FACT_FIELDS if node == 4 else ["inode"]:
                value = base_facts(len(valid))[node][field] + 1
                add_loader("changed-" + phase + "-node" + str(node) + "-" + field,
                           observations=[{"phase": phase, "node": node, "field": field, "value": value}])
    for phase in ("after-open", "final-fstat", "final-lstat"):
        add_loader("atime-excluded-" + phase,
                   observations=[{"phase": phase, "node": node, "field": "atime_s", "value": 9000} for node in range(5)])
    add_loader("valid-positive-directory-links-and-distinct-devices",
               facts=[{"node": node, "field": "links", "value": 9 + node} for node in range(4)] +
                     [{"node": node, "field": "device", "value": 1 + node} for node in range(5)] +
                     [{"node": node, "field": "gid", "value": 123 + node} for node in range(5)])
    for pass_index in range(2):
        for label, read in (("zero", {"count": 0}), ("short", {"count": len(valid) - 1}),
                            ("cap-plus-one", {"count": 4097}), ("EINTR", {"error": "EINTR"}),
                            ("partial-error", {"count": 10, "error": "EIO"})):
            add_loader("read" + str(pass_index) + "-" + label, reads={str(pass_index): read})
        add_loader("failure-pread" + str(pass_index), fail={"op": "pread", "node": 4, "pass_index": pass_index})
    add_loader("read-content-mismatch", reads={"1": {"config": "same-length-changed-principal"}})
    for mode in ("error", "nil-manager", "nil-state", "mismatch-principal", "mismatch-verifier"):
        add_loader("factory-" + mode, factory=mode)
    scripts = []

    def add_script(name, actions):
        scripts.append(bootstrap_script(name, actions, loaders))

    add_script("empty-current-does-no-I-O", [{"op": "current", "id": "empty"}, {"op": "getters", "id": "nil"}])
    add_script("ready-copies-detached-wrappers-shared-manager", [
        {"op": "start", "id": "initial"}, {"op": "current", "id": "next"},
        {"op": "copy_handle", "id": "copy", "source": "initial"}, {"op": "zero_handle", "id": "initial"},
        {"op": "getters", "id": "initial"}, {"op": "getters", "id": "copy"},
        {"op": "arrange_loader", "loader": "configuration-valid-alternate-policy"},
        {"op": "current", "id": "later"}, {"op": "start", "id": "duplicate"}])
    add_script("pending-Start-and-Current-refuse-without-I-O", [
        {"op": "begin_start"}, {"op": "start", "id": "second"}, {"op": "current", "id": "pending"},
        {"op": "finish_start", "id": "ready"}, {"op": "current", "id": "current"}, {"op": "start", "id": "duplicate"}])
    for label, loader in (("configuration", "configuration-wrong-magic"), ("unsupported", "unsupported-target"),
                          ("root", "root-EUID"), ("factory", "factory-error"),
                          ("close-uncertainty", "all-close-errors-still-attempted-once")):
        add_script("sticky-failure-" + label, [{"op": "arrange_loader", "loader": loader},
            {"op": "begin_start"}, {"op": "current", "id": "pending"},
            {"op": "finish_start", "id": "failed"}, {"op": "arrange_loader", "loader": "valid"},
            {"op": "start", "id": "no-retry"}, {"op": "current", "id": "still-failed"}])
    add_script("ready-clock-poison-never-resets-manager", [{"op": "start", "id": "initial"},
        {"op": "poison_manager"}, {"op": "current", "id": "poisoned"},
        {"op": "getters", "id": "poisoned"}, {"op": "start", "id": "no-new-epoch"},
        {"op": "getters", "id": "initial"}])
    return {"schema": "nomvium-admin-bootstrap-independent-v1", "contract": "A-BOOT/1",
            "contract_review_sha256": "2d00d253b1f77563a7f1250ada7b625b1b210078490635b107ff5e67771ae23b",
            "scope": "Public non-authorizing bytes/synthetic UID, metadata, errors and phases only; never provision.",
            "valid_fixtures_private_deterministic_factory_only": True,
            "fixed_names_for_synthetic_trace_only": NAMES, "synthetic_effective_uid": PUBLIC_UID,
            "base_valid_facts": base_facts(len(valid)), "compared_fact_fields": FACT_FIELDS,
            "call_bounds": {"open": 5, "lstat": 10, "fstat": 10, "pread": 2, "close": 5,
                            "maximum_held_descriptors": 5, "fixed_read_buffers": [4097, 4097]},
            "error_classes": {"ErrConfiguration": "administrator configuration unavailable",
                              "ErrInitialized": "administrator bootstrap already initialized",
                              "ErrBusy": "authentication capacity unavailable",
                              "ErrUnavailable": "authentication unavailable"},
            "trace_semantics": {"node": "Fixed-name index, also normalized synthetic descriptor identity; never an actual host descriptor.",
                                "phase": "before=Lstat before open; after-open=initial Fstat; final=reverse validation; observations final-fstat/final-lstat select the two results.",
                                "factory": "Trusted private deterministic factory receives only parsed principal/verifier; opaque policy is not native authority.",
                                "script": "begin/finish, arrange, copy/zero and poison actions are private controlled test arrangements, not product APIs. Identity labels normalize exact pointer equality.",
                                "close": "Each acquired descriptor gets one reverse-order attempt. An injected error is unproven closure, never success or permission to retry.",
                                "limits": "No atomic snapshot, malicious sameUID/root defense, ACL/mount/confinement, completion/RSS/defaultRNG/native or current-owner proof."},
            "configurations": configs, "loader_cases": loaders, "bootstrap_cases": scripts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = build()
    raw = (json.dumps(data, indent=2, ensure_ascii=True) + "\n").encode()
    if args.check:
        if Path(__file__).with_name("bootstrap-independent.json").read_bytes() != raw:
            raise SystemExit("bootstrap-independent.json differs from independent oracle")
        print(json.dumps({"verdict": "MATCH", "configurations": len(data["configurations"]),
                          "loader_cases": len(data["loader_cases"]), "bootstrap_cases": len(data["bootstrap_cases"]),
                          "bootstrap_steps": sum(len(c["steps"]) for c in data["bootstrap_cases"]),
                          "sha256": hashlib.sha256(raw).hexdigest(), "random_or_Go_execution": False}))
    else:
        print(raw.decode(), end="")


if __name__ == "__main__":
    main()

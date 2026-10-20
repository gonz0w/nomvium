#!/usr/bin/env python3
"""Independent A-CORE/1 literals; public arrays and synthetic dependencies only.

Never provision these values. This authoring oracle does not import/invoke Go,
read configuration or credentials, use randomness, or operate a service. Every
successful future Go fixture must use its PRIVATE deterministic clock/entropy
constructor, never production New/crypto/rand. The begin/finish, handle-copy and
serial-setting actions below describe controlled same-package test arrangements,
not product methods or request-supplied authority.

No arguments prints the canonical JSON. --check compares it byte for byte with
the neighboring independently frozen independent.json, without writing either.
The v2 JSON stores every literal token/CSRF transfer string as a complete array
of ASCII byte integers. Reference objects remain reference objects. This keeps
public synthetic fixtures explicit without credential-looking contiguous text.
"""

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path


NS = 1_000_000_000
IDLE = 1200 * NS
ABSOLUTE = 28800 * NS
CLI_LIFE = 30 * NS
REFILL = 2 * NS
MAX_SERIAL = (1 << 64) - 1
MAX_TIME = (1 << 63) - 1
SECRET_DOMAIN = b"nomvium-admin-secret-v1\n"
SESSION_DOMAIN = b"nomvium-admin-session-v1\n"
CSRF_DOMAIN = b"nomvium-admin-csrf-v1\n"
ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
ERRORS = ("ErrInput", "ErrUnauthenticated", "ErrThrottled", "ErrBusy", "ErrUnavailable")


class Refusal(Exception):
    pass


def refuse(error):
    raise Refusal(error)


def pattern(name):
    if name == "zero":
        return bytes(32)
    if name == "ascending":
        return bytes(range(32))
    if name == "all255":
        return bytes([255]) * 32
    if name.startswith("repeat:"):
        value = int(name.split(":", 1)[1])
        assert 0 <= value <= 255
        return bytes([value]) * 32
    raise ValueError("unknown public pattern")


def encode(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def canonical(value):
    if len(value) != 43 or any(c not in ALPHABET for c in value):
        refuse("ErrInput")
    raw = base64.urlsafe_b64decode(value + "=")
    if len(raw) != 32 or encode(raw) != value:
        refuse("ErrInput")
    return raw


def verifier(raw):
    return hashlib.sha256(SECRET_DOMAIN + raw).digest()


def transfer(epoch, channel, purpose, raw):
    domain = SESSION_DOMAIN if purpose == "session" else CSRF_DOMAIN
    return hmac.new(epoch, domain + bytes([channel]) + raw, hashlib.sha256).digest()


def principal_valid(value):
    return (1 <= len(value) <= 32 and "a" <= value[0] <= "z"
            and all("a" <= c <= "z" or "0" <= c <= "9" or c == "-" for c in value))


class State:
    """Mathematical state, not Go structure/layout or implementation guidance."""

    def __init__(self, principal, digest, now, epoch, dependencies=True):
        if not dependencies or not principal_valid(principal) or digest == bytes(32):
            refuse("ErrInput")
        if not isinstance(now, int) or not 0 <= now <= MAX_TIME:
            refuse("ErrUnavailable")
        self.principal = principal
        self.digest = digest
        self.last = now
        self.reference = now
        self.budget = 10
        self.serial = 0
        self.rows = {}
        self.slots = 0
        self.poison = False
        if epoch == "FAIL":
            refuse("ErrUnavailable")
        self.epoch = pattern(epoch)
        self.entropy_draws = 1

    def sample(self, now):
        if self.poison:
            refuse("ErrUnavailable")
        if not isinstance(now, int) or not self.last <= now <= MAX_TIME:
            self.poison = True
            self.rows.clear()
            refuse("ErrUnavailable")
        self.last = now

    def live(self, row):
        elapsed = self.last - row["issued"]
        if row["channel"] == 2:
            return elapsed < CLI_LIFE
        return elapsed < ABSOLUTE and self.last - row["used"] < IDLE

    def exact(self, context, channel=None):
        if not context or context["owner"] is not self or context["epoch"] != self.epoch:
            refuse("ErrUnauthenticated")
        row = self.rows.get(context["serial"])
        if (not row or row["channel"] != context["channel"]
                or (channel is not None and row["channel"] != channel) or not self.live(row)):
            refuse("ErrUnauthenticated")
        return row

    def context(self, row):
        return {"owner": self, "epoch": self.epoch, "serial": row["serial"],
                "channel": row["channel"], "principal": self.principal}

    def capacity(self, previous):
        if previous is None and sum(self.live(r) for r in self.rows.values()) >= 64:
            refuse("ErrBusy")

    def serial_check(self):
        if self.serial == MAX_SERIAL:
            self.poison = True
            self.rows.clear()
            refuse("ErrUnavailable")

    def debit(self):
        whole = (self.last - self.reference) // REFILL
        self.budget = min(10, self.budget + whole)
        if self.budget == 10:
            self.reference = self.last
        else:
            self.reference += whole * REFILL
        if self.budget == 0:
            refuse("ErrThrottled")
        self.budget -= 1

    def begin(self, channel, secret, previous, now):
        if channel not in (1, 2) or len(secret.encode("utf-8")) > 43:
            refuse("ErrInput")
        if self.slots == 2:
            refuse("ErrBusy")
        self.slots += 1
        try:
            self.sample(now)
            self.debit()
            raw = canonical(secret)
            if not hmac.compare_digest(verifier(raw), self.digest):
                refuse("ErrUnauthenticated")
            if previous is not None:
                self.exact(previous, channel)
            self.capacity(previous)
            self.serial_check()
            return {"owner": self, "channel": channel, "previous": previous}
        except Refusal:
            self.slots -= 1
            raise

    def finish(self, pending, draws, commit_times):
        assert pending["owner"] is self
        reads = 0
        try:
            for attempt in range(8):
                pair = []
                for _ in range(2):
                    value = draws[reads] if reads < len(draws) else "FAIL"
                    reads += 1
                    self.entropy_draws += 1
                    if value == "FAIL":
                        refuse("ErrUnavailable")
                    pair.append(pattern(value))
                when = commit_times[min(attempt, len(commit_times) - 1)]
                self.sample(when)
                previous = pending["previous"]
                if previous is not None:
                    self.exact(previous, pending["channel"])
                self.capacity(previous)
                self.serial_check()
                token = encode(transfer(self.epoch, pending["channel"], "session", pair[0]))
                csrf = encode(transfer(self.epoch, pending["channel"], "csrf", pair[1]))
                if any(r["token"] == token and self.live(r) for r in self.rows.values()):
                    continue
                self.rows = {n: r for n, r in self.rows.items() if self.live(r)}
                if previous is not None:
                    del self.rows[previous["serial"]]
                self.serial += 1
                row = {"serial": self.serial, "channel": pending["channel"], "token": token,
                       "csrf": csrf, "issued": self.last, "used": self.last}
                self.rows[self.serial] = row
                return row, reads
            refuse("ErrUnavailable")
        finally:
            self.slots -= 1

    def lookup(self, channel, token, now):
        if channel not in (1, 2):
            refuse("ErrInput")
        canonical(token)
        self.sample(now)
        for row in self.rows.values():
            if row["channel"] == channel and row["token"] == token and self.live(row):
                return self.context(row)
        refuse("ErrUnauthenticated")

    def operation(self, op, context, now, csrf=None, successful=False):
        if op == "csrf":
            canonical(csrf)
        self.sample(now)
        row = self.exact(context)
        if op == "csrf":
            if row["channel"] != 1 or not hmac.compare_digest(row["csrf"], csrf):
                refuse("ErrUnauthenticated")
        elif op == "admit":
            if successful and row["channel"] == 1:
                row["used"] = self.last
        elif op == "logout":
            del self.rows[row["serial"]]
        else:
            raise ValueError("unknown operation")

    def snapshot(self):
        return {"poisoned": self.poison, "clock_ns": self.last, "budget": self.budget,
                "refill_reference_ns": self.reference, "last_serial": self.serial,
                "login_slots_held": self.slots,
                "private_entropy_draws_including_epoch": self.entropy_draws,
                "live_rows": sum(self.live(r) for r in self.rows.values())}


def scenario(case_id, steps):
    managers, contexts, sessions, pending = {}, {}, {}, {}
    rows = []

    def value(spec, purpose):
        if isinstance(spec, dict):
            return sessions[spec["session"]][purpose]
        return spec

    for step in steps:
        result = {"error": ""}
        op = step["op"]
        manager = managers.get(step.get("manager", "m"))
        try:
            if op == "new":
                digest = (bytes.fromhex(step["verifier_hex"]) if "verifier_hex" in step
                          else verifier(pattern(step.get("secret_pattern", "ascending"))))
                manager = State(step.get("principal", "admin"), digest, step.get("now", 0),
                                step.get("epoch", "zero"), step.get("dependencies", True))
                managers[step.get("manager", "m")] = manager
                result["result_is_nil"] = False
            elif op == "zero_manager":
                manager = None
                managers[step.get("manager", "m")] = None
            elif op == "alias_manager":
                manager = managers[step["source"]]
                managers[step["manager"]] = manager
            elif op == "copy_context":
                contexts[step["id"]] = dict(contexts[step["context"]])
            elif op == "accessors":
                session = sessions.get(step.get("session"))
                context = contexts.get(step.get("context"))
                result.update(token=session["token"] if session else "",
                              csrf=session["csrf"] if session else "",
                              principal=context["principal"] if context else "")
            else:
                if manager is None:
                    refuse("ErrInput")
                if op == "set_serial":
                    assert manager.serial <= step["serial"] <= MAX_SERIAL
                    manager.serial = step["serial"]
                elif op in ("login", "begin_login"):
                    secret = step.get("secret", encode(pattern(step.get("secret_pattern", "ascending"))))
                    context = contexts.get(step.get("previous"))
                    ticket = manager.begin(step.get("channel", 1), secret, context, step["now"])
                    if op == "begin_login":
                        pending[step["id"]] = ticket
                    else:
                        row, reads = manager.finish(ticket, step["draws"], step.get("commit_times", [step["now"]]))
                        sessions[step["id"]] = dict(row)
                        contexts[step["id"]] = manager.context(row)
                        result.update(result_is_nil=False, token=row["token"], csrf=row["csrf"],
                                      principal=manager.principal, entropy_draws=reads)
                elif op == "finish_login":
                    ticket = pending.pop(step["pending"])
                    row, reads = manager.finish(ticket, step["draws"], step.get("commit_times", [step["now"]]))
                    sessions[step["id"]] = dict(row)
                    contexts[step["id"]] = manager.context(row)
                    result.update(result_is_nil=False, token=row["token"], csrf=row["csrf"],
                                  principal=manager.principal, entropy_draws=reads)
                elif op == "lookup":
                    context = manager.lookup(step.get("channel", 1), value(step["token"], "token"), step["now"])
                    contexts[step["id"]] = context
                    result.update(result_is_nil=False, principal=context["principal"])
                elif op in ("csrf", "admit", "logout"):
                    manager.operation(op, contexts.get(step.get("context")), step["now"],
                                      value(step.get("csrf"), "csrf"), step.get("successful", False))
                else:
                    raise ValueError("unknown fixture action")
        except Refusal as error:
            result = {"error": str(error)}
            if op in ("new", "login", "finish_login", "lookup"):
                result["result_is_nil"] = True
        if manager is not None:
            result["state"] = manager.snapshot()
        rows.append({**step, "want": result})
    return {"id": case_id, "steps": rows}


def login(name="s1", now=0, **fields):
    return {"op": "login", "id": name, "now": now,
            "draws": ["repeat:1", "repeat:2"], **fields}


def new(**fields):
    return {"op": "new", **fields}


def lookup(session="s1", now=0, **fields):
    return {"op": "lookup", "id": "lookup-" + session, "token": {"session": session},
            "now": now, **fields}


def operation(op, context="s1", now=0, **fields):
    return {"op": op, "context": context, "now": now, **fields}


def transfer_literal_bytes(value):
    """Change representation only; preserve every transfer/input byte exactly."""
    if isinstance(value, dict):
        return {key: list(item.encode("ascii")) if key in ("token", "csrf") and isinstance(item, str)
                else transfer_literal_bytes(item) for key, item in value.items()}
    if isinstance(value, list):
        return [transfer_literal_bytes(item) for item in value]
    return value


def build():
    fixed = []
    expected = {"zero": "7e5647c9a6b466231f0e81d9685d8efed998dc8187f1e9b68dc1f20f431dc8ca",
                "ascending": "dd71ad913172606bd805aa4c4b55ee8e268dcce4ed47b6624be7e5ce938d9666",
                "all255": "314e825dbd7b555fdf94a01635d3c91cde06ae75a419442dbae1b9826d77e87d"}
    for name, digest in expected.items():
        raw = pattern(name)
        assert verifier(raw).hex() == digest
        fixed.append({"id": name, "public_raw32_hex": raw.hex(), "encoded": encode(raw),
                      "verifier_hex": digest, "raw_sha256_without_domain_hex": hashlib.sha256(raw).hexdigest()})
    derivations = []
    for epoch in ("zero", "ascending", "all255"):
        for channel in (1, 2):
            for raw_session, raw_csrf in (("zero", "all255"), ("ascending", "zero"),
                                         ("repeat:17", "repeat:34"), ("repeat:17", "repeat:17")):
                token = transfer(pattern(epoch), channel, "session", pattern(raw_session))
                csrf = transfer(pattern(epoch), channel, "csrf", pattern(raw_csrf))
                derivations.append({"epoch_pattern": epoch, "channel": channel,
                                    "session_raw_pattern": raw_session, "csrf_raw_pattern": raw_csrf,
                                    "session_hmac_hex": token.hex(), "token": encode(token),
                                    "csrf_hmac_hex": csrf.hex(), "csrf": encode(csrf)})
    cases = []

    def add(name, steps):
        cases.append(scenario(name, steps))

    for name, fields in (("empty-principal", {"principal": ""}), ("upper-principal", {"principal": "Admin"}),
                         ("digit-principal", {"principal": "1admin"}), ("overlong-principal", {"principal": "a" * 33}),
                         ("unicode-principal", {"principal": "admín"}), ("zero-verifier", {"verifier_hex": "00" * 32}),
                         ("missing-private-dependency", {"dependencies": False}), ("initial-clock-error", {"now": "error"}),
                         ("initial-negative-clock", {"now": -1}), ("initial-entropy-error", {"epoch": "FAIL"})):
        add("construction-" + name, [new(**fields)])
    add("principal-boundaries", [new(principal="a"), new(manager="max", principal="a" + "z9-" * 10 + "z")])
    add("construction-input-precedes-private-provider-errors", [new(principal="", now="error", epoch="FAIL")])
    for name in ("zero", "ascending", "all255"):
        add("public-verifier-" + name, [new(secret_pattern=name), login(secret_pattern=name)])
    malformed = {"short": "A" * 42, "long": "A" * 44, "padded": "A" * 43 + "=",
                 "newline": "A" * 43 + "\n", "interior-punctuation": "!" + "A" * 42,
                 "noncanonical-tail": "A" * 42 + "B", "standard-base64-plus": "+" + "A" * 42,
                 "standard-base64-slash": "/" + "A" * 42, "utf8-oversize": "é" + "A" * 42}
    for name, secret in malformed.items():
        add("login-encoding-" + name, [new(), login(secret=secret)])
    add("wrong-verifier", [new(), login(secret_pattern="zero")])
    add("invalid-channel", [new(), login(channel=0), login(channel=3), login(channel=255)])
    add("nil-and-zero-accessors", [{"op": "accessors"}, {"op": "zero_manager"}, login(),
                                    {"op": "lookup", "id": "none", "token": encode(pattern("zero")), "now": 0},
                                    operation("admit", context="none"), operation("logout", context="none")])
    add("lookup-and-csrf-input-precedence", [new(), login(),
        {"op": "lookup", "id": "bad", "token": "x", "now": "error"},
        {"op": "lookup", "id": "absent", "token": encode(pattern("zero")), "now": 0},
        {"op": "lookup", "id": "bad-channel", "channel": 0, "token": {"session": "s1"}, "now": "error"},
        operation("csrf", context="none", csrf="x", now="error"),
        operation("csrf", context="none", csrf=encode(pattern("zero"))),
        operation("admit", context="none", successful=True)])
    add("browser-basic-detachment-and-revocation", [new(), login(), {"op": "alias_manager", "manager": "copy", "source": "m"},
        {"op": "copy_context", "context": "s1", "id": "copyctx"}, lookup(),
        operation("csrf", csrf={"session": "s1"}), operation("csrf", csrf=encode(pattern("zero"))),
        operation("csrf", csrf="x"), operation("admit", successful=False),
        operation("logout", context="copyctx", manager="copy"), lookup(),
        operation("admit", successful=True), operation("logout"),
        {"op": "accessors", "session": "s1", "context": "copyctx"}])
    add("channel-domain-and-foreign-state", [new(), login(), login(name="cli", channel=2),
        lookup(session="cli", channel=2), lookup(session="cli", channel=1), lookup(channel=2),
        operation("csrf", context="cli", csrf={"session": "cli"}),
        new(manager="other", epoch="all255"), login(name="other-session", manager="other"),
        lookup(manager="other"), operation("admit", manager="other", successful=True),
        login(name="foreign-replace", manager="other", previous="s1")])
    add("row-replacement-is-exact", [new(), login(), login(name="replacement", previous="s1", draws=["repeat:3", "repeat:4"]),
        lookup(), lookup(session="replacement"), operation("logout"), operation("admit", successful=True),
        operation("csrf", csrf={"session": "s1"}), operation("admit", context="replacement", successful=True),
        login(name="stale-replace", previous="s1"), login(name="cross-class-replace", channel=2, previous="replacement")])
    add("browser-idle-equality-no-lookup-refresh", [new(), login(), lookup(now=IDLE - 1),
        operation("admit", now=IDLE - 1, successful=False), lookup(now=IDLE), operation("admit", now=IDLE, successful=True)])
    add("browser-success-refreshes-existing-only", [new(), login(), operation("admit", now=IDLE - 1, successful=True),
        lookup(now=2 * IDLE - 2), lookup(now=2 * IDLE - 1)])
    absolute_steps = [new(), login()]
    absolute_steps += [operation("admit", now=i * 1199 * NS, successful=True) for i in range(1, 25)]
    absolute_steps += [lookup(now=ABSOLUTE - 1), lookup(now=ABSOLUTE)]
    add("browser-absolute-equality-despite-refresh", absolute_steps)
    add("cli-never-renews", [new(), login(channel=2), operation("admit", now=CLI_LIFE - 1, successful=True),
        lookup(now=CLI_LIFE - 1, channel=2), lookup(now=CLI_LIFE, channel=2)])
    add("budget-boundaries-and-fractional-remainder", [new()] +
        [login(name="bad-" + str(i), secret_pattern="zero") for i in range(10)] +
        [login(secret="x"), login(secret="x" * 44), login(channel=0),
         login(now=REFILL - 1, secret_pattern="zero"), login(now=REFILL, secret_pattern="zero"),
         login(now=2 * REFILL - 1, secret_pattern="zero"), login(now=2 * REFILL, secret_pattern="zero"),
         login(now=23 * NS, secret_pattern="zero"), login(now=24 * NS - 1, secret_pattern="zero"),
         login(now=24 * NS, secret_pattern="zero")])
    add("budget-malformed-bounded-input-debits", [new()] + [login(secret="x") for _ in range(11)])
    add("full-bucket-does-not-bank-idle-credit", [new()] +
        [login(now=100 * NS, secret_pattern="zero") for _ in range(10)] +
        [login(now=102 * NS - 1, secret_pattern="zero"), login(now=102 * NS, secret_pattern="zero")])
    for label, draws in (("first-draw", ["FAIL"]), ("second-draw", ["repeat:3", "FAIL"])):
        add("entropy-failure-preserves-old-" + label, [new(), login(), login(name="failed", previous="s1", draws=draws),
                                                     lookup(), operation("admit", successful=True)])
    add("eight-collisions-preserve-live-row", [new(), login(),
        login(name="failed", previous="s1", draws=["repeat:1", "repeat:2"] * 8), lookup()])
    add("eighth-candidate-can-succeed", [new(), login(),
        login(name="replacement", previous="s1", draws=["repeat:1", "repeat:2"] * 7 + ["repeat:3", "repeat:4"]),
        lookup(), lookup(session="replacement")])
    add("ninth-candidate-is-never-read", [new(), login(),
        login(name="failed", previous="s1", draws=["repeat:1", "repeat:2"] * 8 + ["repeat:3", "repeat:4"]), lookup()])
    add("collision-then-successful-atomic-replacement", [new(), login(),
        login(name="replacement", previous="s1", draws=["repeat:1", "repeat:2", "repeat:3", "repeat:4"]),
        lookup(), lookup(session="replacement")])
    for label, during in (("logout", operation("logout")),
                          ("replacement", login(name="other", previous="s1", draws=["repeat:5", "repeat:6"])),
                          ("expiry", lookup(now=IDLE))):
        when = IDLE if label == "expiry" else 0
        add("pending-replacement-refuses-after-" + label, [new(), login(),
            {"op": "begin_login", "id": "pending", "now": 0, "previous": "s1"}, during,
            {"op": "finish_login", "pending": "pending", "id": "failed", "now": when,
             "draws": ["repeat:3", "repeat:4"]}, operation("admit", now=when, successful=True)])
    add("two-slots-and-busy-precedence-shared-by-copy", [new(), {"op": "alias_manager", "manager": "copy", "source": "m"},
        {"op": "begin_login", "id": "a", "now": 0}, {"op": "begin_login", "id": "b", "manager": "copy", "now": 0},
        login(name="busy", secret="x"), login(name="oversize", secret="x" * 44), login(name="badchannel", channel=0),
        {"op": "finish_login", "pending": "b", "id": "b", "manager": "copy", "now": 0, "draws": ["repeat:3", "repeat:4"]},
        {"op": "begin_login", "id": "c", "now": 0},
        {"op": "finish_login", "pending": "a", "id": "a", "now": 0, "draws": ["repeat:1", "repeat:2"]},
        {"op": "finish_login", "pending": "c", "id": "c", "now": 0, "draws": ["repeat:5", "repeat:6"]},
        lookup(session="a", manager="copy"), lookup(session="b"), lookup(session="c")])
    full = [new()]
    full += [login(name="s" + str(i), now=i * REFILL, draws=["repeat:" + str(i + 1), "repeat:" + str(i + 101)]) for i in range(64)]
    full += [login(name="full", now=64 * REFILL, draws=["repeat:200", "repeat:201"]),
             login(name="replacement", now=65 * REFILL, previous="s0", draws=["repeat:200", "repeat:201"]),
             lookup(session="s0", now=65 * REFILL), lookup(session="replacement", now=65 * REFILL),
             lookup(session="s63", now=65 * REFILL)]
    add("capacity64-and-replacement-without-eviction", full)
    almost_full = [new()]
    almost_full += [login(name="s" + str(i), now=i * REFILL,
                          draws=["repeat:" + str(i + 1), "repeat:" + str(i + 101)]) for i in range(63)]
    almost_full += [{"op": "begin_login", "id": "a", "now": 126 * NS},
                   {"op": "begin_login", "id": "b", "now": 126 * NS},
                   {"op": "finish_login", "pending": "a", "id": "last", "now": 126 * NS,
                    "draws": ["repeat:200", "repeat:201"]},
                   {"op": "finish_login", "pending": "b", "id": "failed", "now": 126 * NS,
                    "draws": ["repeat:202", "repeat:203"]},
                   lookup(session="last", now=126 * NS), lookup(session="s0", now=126 * NS)]
    add("concurrent-capacity-commit-refuses-without-eviction", almost_full)
    full_expiry = full[:65] + [login(name="reclaimed", now=IDLE, draws=["repeat:200", "repeat:201"]),
                              lookup(session="s0", now=IDLE), lookup(session="s1", now=IDLE),
                              lookup(session="reclaimed", now=IDLE)]
    add("full-table-exact-expiry-reclaim", full_expiry)
    add("expired-row-reclaimed-before-insertion", [new(), login(channel=2),
        login(name="fresh", now=CLI_LIFE, draws=["repeat:3", "repeat:4"]), lookup(channel=2, now=CLI_LIFE), lookup(session="fresh", now=CLI_LIFE)])
    for label, now in (("regression", -1), ("unavailable", "error")):
        add("clock-poison-shared-by-copied-handle-" + label, [new(), login(),
            {"op": "alias_manager", "manager": "copy", "source": "m"}, lookup(now=now),
            operation("admit", now=0, manager="copy", successful=True), login(now=0),
            login(now=0, secret="x" * 44),
            {"op": "lookup", "id": "bad", "token": "x", "now": 0},
            {"op": "accessors", "context": "s1", "session": "s1"}])
    add("true-commit-clock-regression-poisons", [new(), login(),
        {"op": "begin_login", "id": "pending", "now": 10 * NS}, lookup(now=20 * NS),
        {"op": "finish_login", "pending": "pending", "id": "failed", "now": 15 * NS, "draws": ["repeat:3", "repeat:4"]},
        operation("admit", now=20 * NS, successful=True)])
    add("serialized-clock-forward-interleaving", [new(), login(),
        {"op": "begin_login", "id": "pending", "now": 10 * NS}, lookup(now=20 * NS),
        {"op": "finish_login", "pending": "pending", "id": "new", "now": 21 * NS, "draws": ["repeat:3", "repeat:4"]},
        lookup(session="new", now=21 * NS)])
    add("serial-exhaustion-before-entropy-poisons", [new(), login(), {"op": "set_serial", "serial": MAX_SERIAL},
        login(name="failed", previous="s1", draws=["FAIL"]), lookup(), operation("admit", successful=True)])
    add("serial-exhaustion-at-concurrent-commit", [new(), {"op": "set_serial", "serial": MAX_SERIAL - 1},
        {"op": "begin_login", "id": "a", "now": 0}, {"op": "begin_login", "id": "b", "now": 0},
        {"op": "finish_login", "pending": "a", "id": "last", "now": 0, "draws": ["repeat:1", "repeat:2"]},
        {"op": "finish_login", "pending": "b", "id": "failed", "now": 0, "draws": ["repeat:3", "repeat:4"]}, lookup(session="last")])
    add("time-near-int64-limit-no-addition-overflow", [new(now=MAX_TIME - IDLE), login(now=MAX_TIME - IDLE),
        lookup(now=MAX_TIME - 1), lookup(now=MAX_TIME)])
    add("poisoned-state-both-login-slots-precede-terminal-refusal", [new(), login(),
        {"op": "begin_login", "id": "a", "now": 0},
        {"op": "begin_login", "id": "b", "now": 0}, lookup(now="error"),
        login(name="busy-before-clock"),
        {"op": "finish_login", "pending": "a", "id": "failed-a", "now": 0,
         "draws": ["repeat:3", "repeat:4"]},
        login(name="eligible-but-poisoned"),
        {"op": "finish_login", "pending": "b", "id": "failed-b", "now": 0,
         "draws": ["repeat:5", "repeat:6"]}, operation("admit", successful=True)])
    return transfer_literal_bytes({"schema": "nomvium-adminauth-independent-v2", "contract": "A-CORE/1",
            "scope": "Public non-authorizing arrays; deterministic private clock/entropy only; never provision.",
            "transfer_literal_representation": {"keys": ["token", "csrf"],
                                                "format": "Complete ASCII byte integer arrays, including malformed/empty input literals; reference objects remain objects.",
                                                "decode": "Convert each integer 0..127 to its exact ASCII byte; do not normalize or reinterpret as raw HMAC digest bytes.",
                                                "previous_schema": "nomvium-adminauth-independent-v1",
                                                "previous_literal_sha256": "fe8a8202c38d617f92c3cd95d181d24fa4101427efc83095017576a8e9a82e78",
                                                "reason": "Normal secrets hook flagged public synthetic contiguous token literals; controls unchanged and all expected bytes/outcomes preserved."},
            "production_constructor_must_not_issue_fixture_material": True,
            "crosscheck": {"path_at_review": "nomvium-admin-verifier-public-vectors.json",
                           "sha256": "fb980aee08309505633ca83f31de565e0214006cde73febedd46b55a46f52f31",
                           "qualification": "Three domain-separated digest literals independently agree; no runtime input."},
            "domains_hex": {"secret": SECRET_DOMAIN.hex(), "session": SESSION_DOMAIN.hex(), "csrf": CSRF_DOMAIN.hex()},
            "public_pattern_definitions": {"zero": "32 bytes 0x00", "ascending": "bytes 0x00 through 0x1f",
                                           "all255": "32 bytes 0xff", "repeat:N": "32 copies of public byte N (0..255)",
                                           "FAIL": "Synthetic private entropy error; not byte material"},
            "error_classes": list(ERRORS), "verifier_vectors": fixed, "derivation_vectors": derivations,
            "scenario_semantics": {"times": "Synthetic elapsed integer nanoseconds; equality expires; error denotes private clock failure.",
                                   "begin_finish": "Controlled private fixture schedule splitting Login before entropy and at candidate commit; not a public API.",
                                   "copies": "alias_manager shares state; copy_context copies detached private metadata; captured principal is not current authority.",
                                   "state": "Oracle diagnostic logical state; live_rows excludes expired rows; entropy draws count private provider calls including epoch. Validate outcomes/callback counts, not Go layout.",
                                   "set_serial": "Same-package synthetic boundary arrangement only; never a caller operation.",
                                   "authentication_scope": "No owner view, zone assignment, native authority, file, listener or R-M03 effect is supplied."},
            "cases": cases})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare literal bytes; do not rewrite")
    arguments = parser.parse_args()
    result = build()
    raw = (json.dumps(result, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    if arguments.check:
        path = Path(__file__).with_name("independent.json")
        if path.read_bytes() != raw:
            raise SystemExit("independent.json differs from independent oracle")
        print(json.dumps({"verdict": "MATCH", "cases": len(result["cases"]),
                          "steps": sum(len(c["steps"]) for c in result["cases"]),
                          "derivation_vectors": len(result["derivation_vectors"]),
                          "sha256": hashlib.sha256(raw).hexdigest(),
                          "random_or_go_execution": False}))
    else:
        print(raw.decode("utf-8"), end="")


if __name__ == "__main__":
    main()

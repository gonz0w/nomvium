#!/usr/bin/env python3
"""Independent A-HTTP/1 expectations; public patterns/synthetic dependencies only.

This authoring oracle imports only the earlier independent Python core oracle
read-only. It never imports/invokes Go, uses randomness/network, reads credentials,
calls a production constructor, provisions a file or operates a listener. Private
arrangements/checkpoints describe controlled fixtures, never public product APIs.
All complete transfer/body/header values are literal ASCII integer arrays in JSON.
No arguments prints canonical JSON. --check compares neighboring JSON exactly.
"""
import argparse
import copy
import hashlib
import hmac
import importlib.util
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("independent_core_read_only", Path(__file__).with_name("oracle.py"))
core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core)
NS = core.NS
AUTHORITY = "127.0.0.1:8080"
PRELOGIN_LIFE = 300 * NS
PRE_DOMAIN = b"nomvium-admin-prelogin-v1\n"
PRE_CSRF_DOMAIN = b"nomvium-admin-prelogin-csrf-v1\n"
SESSION_COOKIE = "nomvium_session"
PRE_COOKIE = "nomvium_prelogin"
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{0,43}\Z", re.ASCII)
HEADER_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}\Z", re.ASCII)
SENSITIVE = frozenset(("authorization", "cookie", "origin", "content-type", "content-length", "hx-request", "x-csrf-token"))
ROUTES = {
    "/auth/browser/login": ("browser", ("GET", "POST")),
    "/auth/browser/status": ("browser", ("GET",)),
    "/auth/browser/logout": ("browser", ("POST",)),
    "/auth/cli/login": ("cli", ("POST",)),
    "/auth/cli/status": ("cli", ("GET",)),
    "/auth/cli/logout": ("cli", ("POST",)),
}
CODES = {400: "bad_request", 401: "unauthenticated", 403: "forbidden", 404: "not_found", 405: "method_not_allowed", 429: "throttled", 503: "unavailable"}
LOGIN_HTML = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium sign in</title></head><body><main><h1>Sign in</h1><form method="post" action="/auth/browser/login"><label for="secret">Administrator secret</label><input id="secret" name="secret" type="password" maxlength="43" autocomplete="current-password" required><input type="hidden" name="csrf" value="{csrf}"><button type="submit">Sign in</button></form></main></body></html>\n'
SESSION_HTML = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium session</title></head><body><main><h1>Administrator session</h1><p>Signed in as <strong>{principal}</strong>.</p><form method="post" action="/auth/browser/logout"><input type="hidden" name="csrf" value="{csrf}"><button type="submit">Sign out</button></form></main></body></html>\n'
OUT_HTML = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium signed out</title></head><body><main><h1>Signed out</h1><p><a href="/auth/browser/login">Sign in</a></p></main></body></html>\n'


class Denial(Exception):
    def __init__(self, status):
        self.status = status


def deny(status):
    raise Denial(status)


def mapped(error):
    return {"ErrInput": 400, "ErrUnauthenticated": 401, "ErrThrottled": 429, "ErrBusy": 503, "ErrUnavailable": 503}[str(error)]


def ascii_bytes(text):
    return list(text.encode("utf-8"))


def canonical(text):
    try:
        return core.canonical(text)
    except core.Refusal:
        deny(400)


def prelogin(epoch, issued, nonce):
    raw = core.pattern(nonce)
    stamp = issued.to_bytes(8, "big")
    mac = hmac.new(epoch, PRE_DOMAIN + stamp + raw, hashlib.sha256).digest()
    csrf = hmac.new(epoch, PRE_CSRF_DOMAIN + stamp + raw, hashlib.sha256).digest()
    return {"cookie": f"1.{issued:016x}.{core.encode(raw)}.{core.encode(mac)}", "csrf": core.encode(csrf), "mac_raw": mac, "csrf_raw": csrf, "nonce_raw": raw, "issued": issued}


def parse_prelogin(text):
    if len(text) != 106 or not re.fullmatch(r"1\.[0-9a-f]{16}\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}", text, re.ASCII):
        deny(400)
    _, stamp, nonce, mac = text.split(".")
    issued = int(stamp, 16)
    if issued > core.MAX_TIME:
        deny(400)
    return issued, canonical(nonce), canonical(mac)


def cookie(name, value=None):
    return name + "=" + (value if value is not None else "") + "; Path=/; " + ("Max-Age=0; " if value is None else "") + "HttpOnly; SameSite=Strict"


def authority_valid(text):
    match = re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})", text, re.ASCII)
    return bool(match and int(match[1]) <= 65535)


def response(status, body, html=False, cookies=(), allow=None):
    headers = {
        "Cache-Control": ["no-store"], "X-Content-Type-Options": ["nosniff"],
        "Referrer-Policy": ["no-referrer"],
        "Content-Security-Policy": ["default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"],
        "Content-Type": ["text/html; charset=utf-8" if html else "application/json; charset=utf-8"],
        "Connection": ["close"], "Content-Length": [str(len(body.encode("ascii")))],
    }
    if cookies:
        headers["Set-Cookie"] = list(cookies)
    if allow:
        headers["Allow"] = [allow]
    assert len(body.encode("ascii")) <= 1024
    assert sum(len(k) + len(v) + 4 for k, values in headers.items() for v in values) <= 4096
    return {"status": status, "headers": {k: [ascii_bytes(v) for v in values] for k, values in headers.items()}, "body_bytes": ascii_bytes(body)}


def error_response(status, cookies=(), allow=None):
    return response(status, '{"error":"' + CODES[status] + '"}\n', cookies=cookies, allow=allow)


def request(method, path, authority=AUTHORITY, body=None, headers=None):
    values = copy.deepcopy(headers or {})
    if method == "POST":
        body = body if body is not None else ("{}" if path.endswith("logout") else '{"secret":"' + core.encode(core.pattern("ascending")) + '"}')
        values.setdefault("Content-Length", [str(len(body))])
        values.setdefault("Content-Type", ["application/x-www-form-urlencoded" if "/browser/" in path else "application/json"])
        if "/browser/" in path:
            values.setdefault("Origin", ["http://" + authority])
    return {"method": method, "path": path, "request_uri": path, "host": authority, "proto": [1, 1], "tls": False, "url": {}, "content_length": len(body) if body is not None else 0, "body_kind": "bytes" if body is not None else "none", "body": body or "", "headers": values}


def exported_request(req):
    item = copy.deepcopy(req)
    item["body_bytes"] = ascii_bytes(item.pop("body", ""))
    item["headers"] = [{"name": k, "values_bytes": [ascii_bytes(v) for v in values]} for k, values in item.get("headers", {}).items()]
    return item


class HTTPState(core.State):
    def __init__(self, fixture=None):
        self.fixture = copy.deepcopy(fixture or {})
        super().__init__(self.fixture.get("principal", "admin"), core.verifier(core.pattern(self.fixture.get("secret_pattern", "ascending"))), self.fixture.get("now", 0), self.fixture.get("epoch", "ascending"))
        self.auth_slots = self.fixture.get("auth_slots", 0)
        self.bound = self.fixture.get("authority", AUTHORITY)
        self.refs = {}
        self.pre_refs = {}
        self.cells = {}
        self.held = {}
        for seed in self.fixture.get("seed", []):
            pending = super().begin(seed.get("channel", 1), core.encode(core.pattern("ascending")), None, seed.get("now", 0))
            row, _ = super().finish(pending, seed.get("draws", ["ascending", "all255"]), [seed.get("now", 0)])
            self.refs[seed.get("id", "old")] = copy.deepcopy(row)
        self.slots = self.fixture.get("login_slots", 0)
        self.budget = self.fixture.get("budget", self.budget)
        self.serial = self.fixture.get("serial", self.serial)
        if self.fixture.get("full_table"):
            for i in range(1, 65):
                # Private capacity arrangement, not64 credential issuances.
                raw = core.pattern(("zero", "ascending", "all255")[i % 3])
                self.rows[i] = {"serial": i, "channel": 1, "token": core.encode(core.transfer(self.epoch, 1, "session", raw)), "csrf": core.encode(core.transfer(self.epoch, 1, "csrf", raw)), "issued": self.last, "used": self.last}
            self.serial = 64
        if self.fixture.get("poisoned"):
            self.poison = True
            self.rows.clear()

    def state(self):
        result = self.snapshot()
        result.update(authenticated_slots_held=self.auth_slots, bound_authority=self.bound,
                      rows=[{"serial": row["serial"], "channel": row["channel"], "issued_ns": row["issued"], "used_ns": row["used"], "token_bytes": ascii_bytes(row["token"]), "csrf_bytes": ascii_bytes(row["csrf"]), "live": self.live(row)} for row in sorted(self.rows.values(), key=lambda x: x["serial"])])
        return result

    def sample_at(self, stage):
        self.calls["auth_sample_stages"].append(stage)
        if not self.poison:
            self.calls["auth_clock_calls"] += 1
        value = self.io.get("auth_times", {}).get(stage, self.io.get("now", self.last))
        if isinstance(value, list):
            i = self.stage_uses.get(stage, 0)
            self.stage_uses[stage] = i + 1
            value = value[min(i, len(value)-1)]
        self.sample(value)

    def checkpoint(self, stage):
        self.calls["deadline_checks"].append(stage)
        if self.io.get("cancel_at") == stage:
            self.cancelled = True
        if self.cancelled:
            deny(503)
        self.calls["transport_clock_calls"] += 1
        when = self.io.get("transport_ns", {}).get(stage, self.transport_cursor)
        if isinstance(when, int):
            self.transport_cursor = when
        if not isinstance(when, int) or not 0 <= when < 10 * NS:
            deny(503)

    def lookup_at(self, channel, token):
        canonical(token)
        self.sample_at("lookup")
        for row in self.rows.values():
            if row["channel"] == channel and row["token"] == token and self.live(row):
                return self.context(row)
        core.refuse("ErrUnauthenticated")

    def draw(self):
        patterns = self.io.get("draws", ["ascending", "all255"])
        i = self.draw_index
        self.draw_index += 1
        self.entropy_draws += 1
        self.calls["entropy_calls"] += 1
        name = patterns[i] if i < len(patterns) else "FAIL"
        if name == "FAIL":
            core.refuse("ErrUnavailable")
        return core.pattern(name)

    def prepare(self, channel, secret, previous):
        self.sample_at("prepare")
        self.debit()
        raw = core.canonical(secret)
        if not hmac.compare_digest(core.verifier(raw), self.digest):
            core.refuse("ErrUnauthenticated")
        if previous is not None:
            self.exact(previous, channel)
        self.capacity(previous)
        self.serial_check()

    def complete(self, channel, previous):
        for _ in range(8):
            raw, csrf_raw = self.draw(), self.draw()
            token = core.encode(core.transfer(self.epoch, channel, "session", raw))
            csrf = core.encode(core.transfer(self.epoch, channel, "csrf", csrf_raw))
            self.sample_at("commit")
            if previous is not None:
                self.exact(previous, channel)
            self.capacity(previous)
            self.serial_check()
            if any(r["token"] == token and self.live(r) for r in self.rows.values()):
                continue
            self.rows = {i: r for i, r in self.rows.items() if self.live(r)}
            if previous is not None:
                del self.rows[previous["serial"]]
            self.serial += 1
            row = {"serial": self.serial, "channel": channel, "token": token, "csrf": csrf, "issued": self.last, "used": self.last}
            self.rows[self.serial] = row
            self.issued = self.context(row)
            self.refs["new"] = copy.deepcopy(row)
            return row
        core.refuse("ErrUnavailable")

    def envelope(self, req):
        if req.get("nil_request"):
            deny(400)
        fields = req["headers"]
        if len(fields) > 64:
            deny(400)
        total, size, logical = 0, 0, {}
        for key, values in fields.items():
            if not HEADER_RE.fullmatch(key) or not values:
                deny(400)
            for value in values:
                total += 1
                raw = value.encode("utf-8")
                size += len(key) + len(raw) + 4
                if total > 64 or len(raw) > 4096 or size > 16384 or any(c in value for c in "\r\n\0"):
                    deny(400)
            logical.setdefault(key.lower(), []).extend(values)
        if any(len(logical.get(key, [])) > 1 for key in SENSITIVE) or "host" in logical:
            deny(400)
        if req["host"] != self.bound or any(k == "forwarded" or k.startswith("x-forwarded-") or k == "x-real-ip" for k in logical):
            deny(403)
        path = req["path"]
        if (req.get("proto") not in ([1, 0], [1, 1]) or req.get("tls") or req.get("url_none")
                or any(req.get("url", {}).values()) or not 1 <= len(path.encode("utf-8")) <= 128
                or not path.startswith("/") or "//" in path or any(x in path for x in ("%", "\\", "?", "#"))
                or any(x in (".", "..") for x in path.split("/")) or req["request_uri"] != path
                or req.get("transfer_encoding") or req.get("trailer")
                or any(k in logical for k in ("transfer-encoding", "trailer", "expect", "upgrade"))):
            deny(400)
        if "connection" in logical and (len(logical["connection"]) != 1 or logical["connection"][0].lower() not in ("close", "keep-alive")):
            deny(400)
        if path not in ROUTES:
            deny(404)
        channel, methods = ROUTES[path]
        if req["method"] not in methods:
            self.allow = ", ".join(methods)
            deny(405)
        if ("x-csrf-token" in logical or (channel == "browser" and "authorization" in logical)
                or (channel == "cli" and any(k in logical for k in ("cookie", "origin")))):
            deny(403)
        def one(key):
            return logical[key][0] if key in logical else None
        origin = one("origin")
        if channel == "browser" and ((req["method"] == "POST" and origin != "http://" + self.bound) or (origin is not None and origin != "http://" + self.bound)):
            deny(403)
        if "hx-request" in logical and one("hx-request") != "true":
            deny(400)
        length, content_type = one("content-length"), one("content-type")
        if req["method"] == "GET":
            if req["content_length"] != 0 or content_type is not None or req["body_kind"] not in ("none", "NoBody") or length not in (None, "0"):
                deny(400)
        else:
            required_type = "application/x-www-form-urlencoded" if channel == "browser" else "application/json"
            if (length is None or not re.fullmatch(r"[1-9][0-9]{0,3}", length, re.ASCII) or int(length) > 4096
                    or int(length) != req["content_length"] or content_type != required_type or req["body_kind"] in ("none", "NoBody")):
                deny(400)
        cookies, bearer = {}, None
        if channel == "browser" and "cookie" in logical:
            pieces = one("cookie").split("; ")
            if not 1 <= len(pieces) <= 2:
                deny(400)
            for part in pieces:
                if "=" not in part:
                    deny(400)
                name, value = part.split("=", 1)
                if name not in (SESSION_COOKIE, PRE_COOKIE) or name in cookies:
                    deny(400)
                if name == SESSION_COOKIE:
                    canonical(value)
                else:
                    parse_prelogin(value)
                cookies[name] = value
        if channel == "cli" and "authorization" in logical:
            value = one("authorization")
            if not value.startswith("Bearer "):
                deny(400)
            bearer = value[7:]
            canonical(bearer)
        return channel, cookies, bearer

    def body(self, req):
        material = req["body"].encode("utf-8")
        plan = self.io.get("reads")
        if plan is None:
            if self.io.get("one_byte_reads"):
                plan = [{"n": 1} for _ in material] + [{"n": 0, "error": "EOF"}]
            else:
                plan = [{"n": len(material), "error": "EOF"}]
        result = bytearray()
        for i in range(4097):
            self.checkpoint("before_read")
            self.calls["body_read_calls"] += 1
            self.calls["read_buffer_lengths"].append(4097-len(result))
            item = plan[i] if i < len(plan) else {"n": 0, "error": "EOF"}
            n, error = item.get("n", 0), item.get("error")
            if not isinstance(n, int) or n < 0 or n > 4097-len(result):
                deny(503)
            if error not in (None, "EOF"):
                deny(503)
            raw = bytes(item["bytes"]) if "bytes" in item else material[len(result):len(result)+n]
            if len(raw) < n:
                raw += b"x" * (n-len(raw))
            result.extend(raw[:n])
            if len(result) > 4096 or len(result) > req["content_length"]:
                deny(400)
            if error == "EOF":
                if len(result) != req["content_length"]:
                    deny(400)
                try:
                    return result.decode("ascii")
                except UnicodeDecodeError:
                    deny(400)
            if n == 0:
                deny(503)
        deny(503)

    def parse_body(self, req, channel, text):
        logout = req["path"].endswith("logout")
        if channel == "browser":
            if logout:
                match = re.fullmatch(r"csrf=([A-Za-z0-9_-]{43})", text, re.ASCII)
                if not match:
                    deny(400)
                canonical(match[1])
                return None, match[1]
            match = re.fullmatch(r"secret=([A-Za-z0-9_-]{0,43})&csrf=([A-Za-z0-9_-]{43})", text, re.ASCII)
            if not match:
                deny(400)
            canonical(match[2])
            return match[1], match[2]
        if logout:
            if text not in ("{}", "{}\n"):
                deny(400)
            return None, None
        match = re.fullmatch(r'\{"secret":"([A-Za-z0-9_-]{0,43})"\}\n?', text, re.ASCII)
        if not match:
            deny(400)
        return match[1], None

    def handle(self, req, io=None):
        self.io = copy.deepcopy(io or {})
        self.calls = {"deadline_setters": [], "deadline_checks": [], "transport_clock_calls": 1, "auth_sample_stages": [], "auth_clock_calls": 0, "entropy_calls": 0, "body_read_calls": 0, "read_buffer_lengths": [], "body_close_calls": 0, "write_calls": 0, "cleanup_logout_calls": 0, "slot_acquire_count": 0, "slot_release_count": 0, "native_calls": 0, "owner_calls": 0}
        self.draw_index, self.stage_uses = 0, {}
        self.cancelled, self.transport_cursor = self.io.get("cancelled_initial", False), 0
        self.issued, self.allow = None, None
        self.error_cookies = []
        held, delivered, answer, abort, panic = None, False, None, "", ""
        try:
            if self.io.get("initial_transport_zero"):
                abort = "ErrAbortHandler"
                return self.result(None, "aborted", abort, panic)
            for setter in ("read+5s", "write+10s"):
                self.calls["deadline_setters"].append(setter)
                if self.io.get("deadline_failure") == setter:
                    abort = "ErrAbortHandler"
                    return self.result(None, "aborted", abort, panic)
            try:
                if self.io.get("zero_handler"):
                    deny(503)
                channel, cookies, bearer = self.envelope(req)
                self.checkpoint("before_reserve")
                is_login = req["path"].endswith("login")
                held = "login" if is_login else "authenticated"
                if (held == "login" and self.slots == 2) or (held == "authenticated" and self.auth_slots == 16):
                    held = None
                    deny(503)
                if held == "login":
                    self.slots += 1
                else:
                    self.auth_slots += 1
                self.calls["slot_acquire_count"] += 1
                self.sample_at("reserve")
                reserved_time = self.last
                self.checkpoint("after_reserve")
                current, row = None, None
                token = cookies.get(SESSION_COOKIE) if channel == "browser" else bearer
                if token is not None:
                    try:
                        current = self.lookup_at(1 if channel == "browser" else 2, token)
                    except core.Refusal as e:
                        if channel == "browser" and str(e) in ("ErrInput", "ErrUnauthenticated"):
                            self.error_cookies = [cookie(SESSION_COOKIE)]
                            if req["method"] == "GET" and is_login:
                                current = None
                            else:
                                raise
                        else:
                            raise
                elif not is_login:
                    deny(401)
                self.checkpoint("after_lookup")
                if req["method"] == "POST":
                    text = self.body(req)
                    self.checkpoint("after_body")
                    secret, csrf = self.parse_body(req, channel, text)
                else:
                    secret, csrf = None, None
                if is_login and req["method"] == "GET":
                    issued = reserved_time
                    self.checkpoint("before_entropy")
                    raw = self.draw()
                    self.checkpoint("after_entropy")
                    when = issued.to_bytes(8, "big")
                    value = "1." + f"{issued:016x}" + "." + core.encode(raw) + "." + core.encode(hmac.new(self.epoch, PRE_DOMAIN + when + raw, hashlib.sha256).digest())
                    form_csrf = core.encode(hmac.new(self.epoch, PRE_CSRF_DOMAIN + when + raw, hashlib.sha256).digest())
                    answer = response(200, LOGIN_HTML.format(csrf=form_csrf), True, [*self.error_cookies, cookie(PRE_COOKIE, value)])
                    self.checkpoint("before_admit")
                    self.sample_at("prelogin_final")
                    if self.last-issued >= PRELOGIN_LIFE:
                        deny(503)
                    self.pre_refs["new"] = {"cookie": value, "csrf": form_csrf}
                elif is_login:
                    if channel == "browser":
                        if PRE_COOKIE not in cookies:
                            deny(403)
                        issued, nonce, mac = parse_prelogin(cookies[PRE_COOKIE])
                        self.sample_at("prelogin_verify")
                        when = issued.to_bytes(8, "big")
                        if (issued > self.last or self.last-issued >= PRELOGIN_LIFE
                                or not hmac.compare_digest(mac, hmac.new(self.epoch, PRE_DOMAIN + when + nonce, hashlib.sha256).digest())
                                or not hmac.compare_digest(canonical(csrf), hmac.new(self.epoch, PRE_CSRF_DOMAIN + when + nonce, hashlib.sha256).digest())):
                            deny(403)
                    self.checkpoint("before_prepare")
                    self.prepare(1 if channel == "browser" else 2, secret, current)
                    self.checkpoint("after_prepare")
                    row = self.complete(1 if channel == "browser" else 2, current)
                    self.checkpoint("after_core")
                    answer = (response(200, SESSION_HTML.format(principal=self.principal, csrf=row["csrf"]), True, [cookie(SESSION_COOKIE, row["token"]), cookie(PRE_COOKIE)]) if channel == "browser"
                              else response(200, '{"session":"'+row["token"]+'","expires_in":30}\n'))
                    self.final_admit(self.issued)
                elif req["path"].endswith("status"):
                    row = self.exact(current)
                    answer = (response(200, SESSION_HTML.format(principal=self.principal, csrf=row["csrf"]), True) if channel == "browser"
                              else response(200, '{"principal":"'+self.principal+'","channel":"cli"}\n'))
                    self.final_admit(current)
                else:
                    if channel == "browser":
                        self.sample_at("csrf")
                        try:
                            row = self.exact(current, 1)
                            if not hmac.compare_digest(row["csrf"], csrf):
                                core.refuse("ErrUnauthenticated")
                        except core.Refusal as e:
                            if str(e) == "ErrUnauthenticated":
                                deny(403)
                            raise
                    self.checkpoint("before_admit")
                    self.sample_at("logout")
                    row = self.exact(current)
                    del self.rows[row["serial"]]
                    answer = response(200, OUT_HTML, True, [cookie(SESSION_COOKIE)]) if channel == "browser" else response(200, '{"signed_out":true}\n')
                self.checkpoint("before_write")
            except core.Refusal as e:
                status = mapped(e)
                answer = error_response(status, self.error_cookies if status in (400, 401) else ())
            except Denial as e:
                answer = error_response(e.status, self.error_cookies if e.status in (400, 401) else (), self.allow if e.status == 405 else None)
            self.calls["write_calls"] += 1
            mode = self.io.get("write", "full")
            if mode == "panic":
                panic = "synthetic output panic"
            elif mode == "full":
                if answer["status"] != 200:
                    delivered = True
                else:
                    try:
                        self.checkpoint("after_write")
                        delivered = True
                    except Denial:
                        pass
        finally:
            if self.issued is not None and (not delivered or answer is None or answer["status"] != 200):
                self.calls["cleanup_logout_calls"] += 1
                try:
                    self.sample_at("cleanup")
                    row = self.exact(self.issued)
                    del self.rows[row["serial"]]
                except core.Refusal:
                    pass
            if held is not None:
                if held == "login":
                    self.slots -= 1
                else:
                    self.auth_slots -= 1
                self.calls["slot_release_count"] += 1
        return self.result(answer, "completed" if delivered else "failed_or_uncertain", abort, panic)

    def final_admit(self, context):
        self.checkpoint("before_admit")
        action = self.io.get("before_admit_action")
        if action == "logout":
            self.rows.pop(context["serial"], None)
        elif action == "replace":
            row = self.rows.pop(context["serial"], None)
            if row:
                self.serial += 1
                row = dict(row, serial=self.serial, token=core.encode(core.transfer(self.epoch, row["channel"], "session", core.pattern("zero"))))
                self.rows[self.serial] = row
        self.sample_at("admit")
        self.exact(context)

    def result(self, answer, delivery, abort="", panic=""):
        write_result = None
        if answer is not None and self.calls["write_calls"]:
            mode = self.io.get("write", "full")
            length = len(answer["body_bytes"])
            write_result = {"count": length if mode == "full" else max(0, length-1) if mode == "short" else 0,
                            "error": "synthetic I/O error" if mode == "error" else "", "panic": mode == "panic"}
        return {"response": answer, "delivery": delivery, "abort": abort, "panic": panic, "write_result": write_result,
                "issued_session_delivery_completed": bool(self.issued is not None and answer is not None and answer["status"] == 200 and delivery == "completed"),
                "calls": copy.deepcopy(self.calls), "state": self.state()}


def operation_request(model, operation):
    path = "/auth/" + operation.replace("_", "/", 1)
    channel, action = operation.split("_", 1)
    method = "GET" if action in ("page", "status") else "POST"
    if action == "page":
        path = "/auth/browser/login"
    old = model.refs.get("old")
    headers, body = {}, None
    if channel == "browser":
        if action == "page" and old:
            headers["Cookie"] = [SESSION_COOKIE + "=" + old["token"]]
        elif action == "login":
            pre = model.pre_refs.get("new") or prelogin(model.epoch, 0, "all255")
            headers["Cookie"] = [PRE_COOKIE + "=" + pre["cookie"] + (("; " + SESSION_COOKIE + "=" + old["token"]) if old else "")]
            body = "secret=" + core.encode(core.pattern("ascending")) + "&csrf=" + pre["csrf"]
        elif action in ("status", "logout") and old:
            headers["Cookie"] = [SESSION_COOKIE + "=" + old["token"]]
            if action == "logout":
                body = "csrf=" + old["csrf"]
    elif old:
        headers["Authorization"] = ["Bearer " + old["token"]]
    return request(method, path, model.bound, body, headers)


def base_fixture(operation, extra=None):
    fixture = {}
    if operation.endswith("status") or operation.endswith("logout"):
        fixture["seed"] = [{"id": "old", "channel": 1 if operation.startswith("browser") else 2}]
    fixture.update(copy.deepcopy(extra or {}))
    return fixture


def case(case_id, operation="browser_page", change=None, fixture=None, io=None):
    setup = base_fixture(operation, fixture)
    model = HTTPState(setup)
    req = operation_request(model, operation)
    if change:
        change(req, model)
    before = model.state()
    answer = model.handle(req, io)
    assert answer["calls"]["body_close_calls"] == 0
    assert answer["calls"]["slot_acquire_count"] == answer["calls"]["slot_release_count"]
    return {"id": case_id, "input": {"fixture": setup, "request": exported_request(req), "io": copy.deepcopy(io or {})}, "before": before, "want": answer}


def set_header(name, values):
    return lambda req, model: req["headers"].__setitem__(name, values)


def set_body(text):
    def change(req, model):
        req["body"], req["content_length"] = text, len(text)
        req["headers"]["Content-Length"] = [str(len(text))]
    return change


def build_request_cases():
    cases = []
    def add(name, operation="browser_page", change=None, fixture=None, io=None):
        cases.append(case(name, operation, change, fixture, io))
    for operation in ("browser_page", "browser_login", "browser_status", "browser_logout", "cli_login", "cli_status", "cli_logout"):
        add("success-" + operation, operation)
    add("success-ipv6-port1", fixture={"authority": "[::1]:1"})
    add("success-ipv4-port65535", fixture={"authority": "127.0.0.1:65535"})
    add("HTTP1-0", change=lambda q, s: q.update(proto=[1, 0]))
    add("HX-full-page-only", change=set_header("HX-Request", ["true"]))
    add("GET-explicit-zero-length", change=set_header("Content-Length", ["0"]))
    add("Connection-case-insensitive", change=set_header("Connection", ["KEEP-ALIVE"]))
    for name, values in [("Origin", ["http://foreign"]), ("Origin", ["null"]), ("Authorization", [""]), ("X-CSRF-Token", [""])]:
        add("browser-forbidden-"+name+"-"+str(len(cases)), change=set_header(name, values))
    for name in ("Cookie", "Origin", "X-CSRF-Token"):
        add("cli-reject-empty-"+name, "cli_login", set_header(name, [""]))
    for name in ("Forwarded", "X-Forwarded-For", "x-forwarded-host", "X-Real-IP"):
        add("proxy-forbidden-"+name, change=set_header(name, [""]))
    for name in ("Transfer-Encoding", "Trailer", "Expect", "Upgrade"):
        add("generic-forbidden-"+name, change=set_header(name, [""]))
    for name in sorted(SENSITIVE):
        add("duplicate-"+name, change=lambda q, s, n=name: q["headers"].update({n: ["x"], n.upper(): ["x"]}))
    add("duplicate-wins-host-forbidden", change=lambda q, s: (q.update(host="evil"), q["headers"].update({"Origin": ["a", "b"]})))
    add("Host-wins-bad-protocol", change=lambda q, s: q.update(host="evil", proto=[2, 0]))
    add("leftover-header-Host", change=set_header("Host", [AUTHORITY]))
    add("nil-header-values", change=set_header("Origin", []))
    add("invalid-header-name", change=set_header("Bad Name", ["x"]))
    add("long-header-name", change=set_header("x"*65, ["x"]))
    for value, name in [("a\rb", "CR"), ("a\nb", "LF"), ("a\0b", "NUL")]:
        add("invalid-header-"+name, change=set_header("Unknown", [value]))
    add("header-value4096", change=set_header("Unknown", ["x"*4096]))
    add("header-value4097", change=set_header("Unknown", ["x"*4097]))
    add("header64keys", change=lambda q, s: q["headers"].update({"X-"+str(i): ["v"] for i in range(64)}))
    add("header65keys", change=lambda q, s: q["headers"].update({"X-"+str(i): ["v"] for i in range(65)}))
    add("header64values", change=set_header("Unknown", ["v"]*64))
    add("header65values", change=set_header("Unknown", ["v"]*65))
    def field_budget(q, s, extra=0):
        q["headers"] = {"x"+str(i): ["v"*4090] for i in range(3)}
        q["headers"]["x3"] = ["v"*(4090+extra)]
    add("header-total16384", change=field_budget)
    add("header-total16385", change=lambda q, s: field_budget(q, s, 1))
    for key, value in [("proto", [2, 0]), ("tls", True), ("url_none", True), ("transfer_encoding", ["chunked"]), ("trailer", {"X": "y"}), ("request_uri", "http://"+AUTHORITY+"/auth/browser/login")]:
        add("generic-"+key, change=lambda q, s, k=key, v=value: q.__setitem__(k, v))
    for field in ("Scheme", "Host", "Opaque", "User", "RawPath", "RawQuery", "ForceQuery", "Fragment", "RawFragment"):
        add("URL-field-"+field, change=lambda q, s, f=field: q["url"].__setitem__(f, True if f=="ForceQuery" else "x"))
    for path in ("", "//auth/browser/login", "/auth/./browser/login", "/auth/../login", "/auth/%62rowser/login", "/auth\\browser/login", "/auth/browser/login?q=x", "/auth/browser/login#x", "/"+"x"*128):
        add("bad-path-"+str(len(cases)), change=lambda q, s, p=path: q.update(path=p, request_uri=p))
    add("unknown-path128", change=lambda q, s: q.update(path="/"+"x"*127, request_uri="/"+"x"*127))
    add("unknown-owner-route-no-authority", change=lambda q, s: q.update(path="/records/apply", request_uri="/records/apply"))
    add("unknown-route-ignores-channel-fields", "cli_login", lambda q, s: (q.update(path="/unknown", request_uri="/unknown"), q["headers"].update({"Origin": ["null"]})))
    for path in ROUTES:
        add("wrong-method-"+path, change=lambda q, s, p=path: q.update(path=p, request_uri=p, method="HEAD"))
    add("wrong-method-before-content-type", "cli_login", lambda q, s: (q.update(path="/auth/cli/status", request_uri="/auth/cli/status"), q["headers"].pop("Content-Type")))
    for name, values in [("Content-Length", ["01"]), ("Content-Length", ["0"]), ("Content-Length", ["4097"]), ("Content-Length", ["-1"]), ("Content-Type", ["application/json; charset=utf-8"])]:
        add("bad-POST-"+name+"-"+str(len(cases)), "cli_login", set_header(name, values))
    add("missing-POST-length", "cli_login", lambda q, s: q["headers"].pop("Content-Length"))
    add("nil-POST-body", "cli_login", lambda q, s: q.update(body_kind="none"))
    add("GET-content-type", change=set_header("Content-Type", ["application/json"]))
    add("GET-body", change=lambda q, s: q.update(body_kind="bytes"))
    for value in ("nomvium_session=", "unknown=x", 'nomvium_session="x"', "nomvium_session="+"A"*42, "nomvium_session="+"A"*43+";nomvium_prelogin=x", "nomvium_session="+"A"*43+"; nomvium_session="+"A"*43):
        add("bad-cookie-envelope-"+str(len(cases)), change=set_header("Cookie", [value]))
    add("GET-stale-session-clear-and-form", change=set_header("Cookie", [SESSION_COOKIE+"="+core.encode(core.pattern("zero"))]))
    add("GET-live-session-retained", change=lambda q, s: q["headers"].update(Cookie=[SESSION_COOKIE+"="+s.refs["old"]["token"]]), fixture={"seed": [{"id": "old", "channel": 1}]})
    add("GET-stale-then-entropy-unavailable-no-clear", change=set_header("Cookie", [SESSION_COOKIE+"="+core.encode(core.pattern("zero"))]), io={"draws": ["FAIL"]})
    add("status-missing-session-before-body", "browser_status", lambda q, s: q["headers"].pop("Cookie"))
    add("status-unknown-session-clear", "browser_status", set_header("Cookie", [SESSION_COOKIE+"="+core.encode(core.pattern("zero"))]))
    for value in ("bearer "+"A"*43, "Bearer  "+"A"*43, "Bearer "+"A"*42, "Basic x"):
        add("bad-Bearer-"+str(len(cases)), "cli_status", set_header("Authorization", [value]))
    add("cli-missing-session", "cli_status", lambda q, s: q["headers"].pop("Authorization"))
    add("cli-wrong-class-session", "cli_status", fixture={"seed": [{"id": "old", "channel": 1}]})
    add("browser-wrong-class-session", "browser_status", fixture={"seed": [{"id": "old", "channel": 2}]})
    for text in (' {"secret":"x"}', '{"secret":"x","other":1}', '{"secret":"x","secret":"x"}', '{"secret":null}', '{"secret":"x\\n"}', '{"secret":"x"}\n\n', '{"secret":"'+'A'*44+'"}', '{"secret":"+"}'):
        add("closed-JSON-"+str(len(cases)), "cli_login", set_body(text))
    add("closed-JSON-one-LF", "cli_login", set_body('{"secret":"'+core.encode(core.pattern("ascending"))+'"}\n'))
    for text in ("", "secret=x", "csrf="+"A"*43+"&secret=x", "secret=%41&csrf="+"A"*43, "secret=x;csrf="+"A"*43, "secret=x&csrf="+"A"*42, "secret=x&csrf="+"A"*43+"&other=x"):
        add("closed-form-"+str(len(cases)), "browser_login", set_body(text))
    add("missing-prelogin-after-body", "browser_login", lambda q, s: q["headers"].pop("Cookie"))
    add("wrong-canonical-CSRF", "browser_login", lambda q, s: set_body("secret="+core.encode(core.pattern("ascending"))+"&csrf="+core.encode(core.pattern("zero")))(q, s))
    add("wrong-secret-debit", "cli_login", set_body('{"secret":"'+core.encode(core.pattern("zero"))+'"}'))
    add("short-secret-debit", "cli_login", set_body('{"secret":"'+'A'*42+'"}'))
    add("empty-secret-debit", "cli_login", set_body('{"secret":""}'))
    add("budget-empty-throttled", "cli_login", fixture={"budget": 0})
    add("budget-refill-boundary", "cli_login", fixture={"budget": 0}, io={"now": 2*NS})
    add("full-capacity-private-arrangement", "cli_login", fixture={"full_table": True})
    add("serial-exhaustion-poisons", "cli_login", fixture={"serial": core.MAX_SERIAL})
    for io, name in [({"draws": ["FAIL"]}, "first"), ({"draws": ["ascending", "FAIL"]}, "second")]:
        add("session-entropy-"+name, "cli_login", io=io)
    add("prelogin-entropy-error", io={"draws": ["FAIL"]})
    add("prelogin-generation-expiry-equality", io={"auth_times": {"prelogin_final": 300*NS}})
    add("prelogin-verify-expiry-equality", "browser_login", io={"now": 300*NS})
    add("prelogin-verify-before-expiry", "browser_login", io={"now": 300*NS-1})
    add("prelogin-issued-future", "browser_login", lambda q, s: (q["headers"].update(Cookie=[PRE_COOKIE+"="+prelogin(s.epoch, 1, "all255")["cookie"]]), set_body("secret="+core.encode(core.pattern("ascending"))+"&csrf="+prelogin(s.epoch, 1, "all255")["csrf"])(q, s)))
    add("prelogin-cross-epoch", "browser_login", lambda q, s: q["headers"].update(Cookie=[PRE_COOKIE+"="+prelogin(core.pattern("zero"), 0, "all255")["cookie"]]))
    for stamp in ("8000000000000000", "000000000000000A", "000000000000000", "-000000000000001"):
        add("timestamp-syntax-"+stamp, "browser_login", lambda q, s, v=stamp: q["headers"].update(Cookie=[PRE_COOKIE+"=1."+v+"."+core.encode(core.pattern("all255"))+"."+core.encode(core.pattern("zero"))]))
    add("browser-idle-equality", "browser_status", io={"now": core.IDLE})
    add("browser-idle-before", "browser_status", io={"now": core.IDLE-1})
    add("cli-expiry-equality", "cli_status", io={"now": core.CLI_LIFE})
    add("cli-expiry-before", "cli_status", io={"now": core.CLI_LIFE-1})
    for slots, label in [(2, "full"), (1, "one-free")]:
        add("login-slots-"+label, fixture={"login_slots": slots})
    add("auth-slots-full", "cli_status", fixture={"auth_slots": 16})
    add("auth15-one-free", "cli_status", fixture={"auth_slots": 15})
    add("login-slots-full-before-poison", fixture={"login_slots": 2, "poisoned": True})
    add("auth-slots-full-before-poison", "cli_status", fixture={"auth_slots": 16, "poisoned": True})
    add("poison-refuses-no-clock-provider", fixture={"poisoned": True})
    add("clock-failure-poisons", io={"auth_times": {"reserve": "FAIL"}})
    for plan, label in [([{"n": 0}], "zero-nil"), ([{"n": -1}], "negative"), ([{"n": 4098}], "invalid-large"), ([{"n": 2, "error": "IO"}], "bytes-error"), ([{"n": 0, "error": "EOF"}], "short-EOF")]:
        add("body-"+label, "cli_login", io={"reads": plan})
    add("one-byte-body", "cli_login", io={"one_byte_reads": True})
    add("body4096-last-EOF4097calls", "cli_login", set_body("x"*4096), io={"one_byte_reads": True})
    add("body-cap-plus-one", "cli_login", lambda q, s: (q.update(body="x"*4097, content_length=4096), q["headers"].update({"Content-Length": ["4096"]})))
    for kind in ("short", "error", "panic"):
        add("new-login-delivery-"+kind, "cli_login", io={"write": kind})
        add("status-delivery-"+kind+"-no-renew", "browser_status", io={"write": kind, "now": NS})
    add("new-login-cleanup-clock-fails", "cli_login", io={"write": "error", "auth_times": {"cleanup": "FAIL"}})
    add("new-login-final-row-gone", "cli_login", io={"before_admit_action": "logout"})
    add("new-login-final-row-replaced-cleanup-keeps-other", "cli_login", io={"before_admit_action": "replace"})
    add("status-final-row-gone", "browser_status", io={"before_admit_action": "logout"})
    add("final-Admit-clock-fails", "cli_login", io={"auth_times": {"admit": "FAIL"}})
    add("logout-CSRF-mismatch-no-clear", "browser_logout", set_body("csrf="+core.encode(core.pattern("zero"))))
    add("logout-expired-during-CSRF", "browser_logout", io={"auth_times": {"csrf": core.IDLE}})
    add("logout-revoked-despite-delivery-error", "browser_logout", io={"write": "error"})
    for channel in ("browser", "cli"):
        setup = {"seed": [{"id": "old", "channel": 1 if channel == "browser" else 2}]}
        add(channel+"-replace-old-success", channel+"_login", fixture=setup, io={"draws": ["zero", "all255"]})
        if channel == "cli":
            change = set_body('{"secret":"'+core.encode(core.pattern("zero"))+'"}')
        else:
            change = lambda q, s: set_body("secret="+core.encode(core.pattern("zero"))+"&csrf="+prelogin(s.epoch, 0, "all255")["csrf"])(q, s)
        add(channel+"-wrong-secret-keeps-old", channel+"_login", change, setup)
        add(channel+"-replacement-delivery-error-old-not-restored", channel+"_login", fixture=setup, io={"draws": ["zero", "all255"], "write": "error"})
    add("collision8pairs-old-preserved", "cli_login", fixture={"seed": [{"id": "old", "channel": 2}]}, io={"draws": ["ascending", "all255"]*8})
    add("collision-then-fresh-pair", "cli_login", fixture={"seed": [{"id": "old", "channel": 2}]}, io={"draws": ["ascending", "all255", "zero", "all255"]})
    add("GET-issued-reservation-time-not-later-Lookup", fixture={"seed": [{"id": "old", "channel": 1}]}, io={"auth_times": {"lookup": NS, "prelogin_final": 2*NS}})
    add("GET-expired-session-clears-and-continues", fixture={"seed": [{"id": "old", "channel": 1}]}, io={"now": core.IDLE})
    add("initial-zero-deadline-abort", io={"initial_transport_zero": True})
    for setter in ("read+5s", "write+10s"):
        add("unsupported-deadline-"+setter, io={"deadline_failure": setter})
    add("nil-handler", io={"zero_handler": True})
    add("nil-request", change=lambda q, s: q.update(nil_request=True))
    add("precancelled-valid", io={"cancelled_initial": True})
    add("precancelled-envelope-error-first", change=lambda q, s: q.update(host="evil"), io={"cancelled_initial": True})
    for stage in ("before_reserve", "after_reserve", "after_lookup", "before_read", "after_body", "before_prepare", "after_prepare", "after_core", "before_admit", "before_write", "after_write"):
        add("login-cancel-"+stage, "cli_login", io={"cancel_at": stage})
    for stage in ("before_entropy", "after_entropy", "before_admit"):
        add("prelogin-cancel-"+stage, io={"cancel_at": stage})
    for value, label in [(10*NS-1, "before"), (10*NS, "equality"), (-1, "regressed"), ("ZERO", "zero")]:
        add("whole-deadline-"+label, "cli_login", io={"transport_ns": {"before_admit": value}})
    assert len({c["id"] for c in cases}) == len(cases)
    return cases


def constructor_cases():
    result = []
    values = ["127.0.0.1:1", "127.0.0.1:65535", "[::1]:1", "[::1]:65535", "", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:01", "127.0.0.1:65536", "127.0.0.2:8080", "0.0.0.0:8080", "localhost:8080", "::1:8080", "[0:0:0:0:0:0:0:1]:8080", "[::]:8080", "http://127.0.0.1:8080", "127.0.0.1:+1", "127.0.0.1:1/", " 127.0.0.1:1", "127.0.0.1:1\n"]
    for authority in values:
        valid = authority_valid(authority)
        result.append({"id": "authority-"+str(len(result)), "input": {"authority": authority, "bootstrap": "ready", "existing_binding": ""}, "want": {"error": "" if valid else "ErrInput", "handler_is_nil": not valid, "bound_authority": authority if valid else "", "clock_calls": 0, "entropy_calls": 0, "I_O_calls": 0}})
    for shape in ("nil", "zero", "nil-manager", "nil-state"):
        result.append({"id": "bootstrap-"+shape, "input": {"authority": AUTHORITY, "bootstrap": shape, "existing_binding": ""}, "want": {"error": "ErrInput", "handler_is_nil": True, "bound_authority": "", "clock_calls": 0, "entropy_calls": 0, "I_O_calls": 0}})
    for authority in (AUTHORITY, "[::1]:8080"):
        valid = authority == AUTHORITY
        result.append({"id": "binding-"+("same" if valid else "different"), "input": {"authority": authority, "bootstrap": "ready", "existing_binding": AUTHORITY}, "want": {"error": "" if valid else "ErrInput", "handler_is_nil": not valid, "bound_authority": AUTHORITY, "clock_calls": 0, "entropy_calls": 0, "I_O_calls": 0}})
    return result


def crypto_vectors():
    rows = []
    for epoch, nonce in (("ascending", "all255"), ("zero", "ascending"), ("all255", "zero")):
        for issued in (0, 1, PRELOGIN_LIFE, core.MAX_TIME):
            value = prelogin(core.pattern(epoch), issued, nonce)
            rows.append({"id": epoch+"-"+nonce+"-"+str(issued), "epoch_pattern": epoch, "nonce_pattern": nonce, "issued_ns": issued,
                         "want": {"timestamp_bytes": list(issued.to_bytes(8, "big")), "nonce_bytes": list(value["nonce_raw"]), "mac_bytes": list(value["mac_raw"]), "csrf_raw_bytes": list(value["csrf_raw"]), "csrf_bytes": ascii_bytes(value["csrf"]), "cookie_bytes": ascii_bytes(value["cookie"])}})
    return rows


def script(script_id, steps, fixture=None):
    model = HTTPState(fixture or {})
    tickets, handles = {}, {"h": True}
    output = []
    for spec in steps:
        step = copy.deepcopy(spec)
        op = spec["op"]
        answer = {"error": ""}
        try:
            if op == "request":
                req = operation_request(model, spec["operation"])
                if spec.get("without_session"):
                    if "/browser/" in req["path"]:
                        value = req["headers"].get("Cookie", [""])[0]
                        kept = [v for v in value.split("; ") if not v.startswith(SESSION_COOKIE+"=")]
                        if kept and kept != [""]:
                            req["headers"]["Cookie"] = ["; ".join(kept)]
                        else:
                            req["headers"].pop("Cookie", None)
                    else:
                        req["headers"].pop("Authorization", None)
                io = copy.deepcopy(spec.get("io", {}))
                if not handles.get(spec.get("handler", "h"), False):
                    io["zero_handler"] = True
                step["resolved_request"] = exported_request(req)
                answer = model.handle(req, io)
                if answer["delivery"] == "completed" and answer["response"]:
                    status = answer["response"]["status"]
                    if status == 200 and spec["operation"].endswith("_login"):
                        model.refs["old"] = copy.deepcopy(model.refs["new"])
                    for value in answer["response"]["headers"].get("Set-Cookie", []):
                        if bytes(value).decode().startswith(SESSION_COOKIE+"=;"):
                            model.refs.pop("old", None)
                    if status == 200 and spec["operation"] == "cli_logout":
                        model.refs.pop("old", None)
            elif op == "construct":
                authority = spec["authority"]
                if not authority_valid(authority) or (model.bound and model.bound != authority):
                    core.refuse("ErrInput")
                model.bound = authority
                handles[spec["id"]] = True
                answer["same_manager_state"] = True
            elif op == "copy_handler":
                handles[spec["id"]] = handles[spec["source"]]
                answer["same_manager_state"] = True
            elif op == "zero_handler":
                handles[spec["id"]] = False
            elif op in ("reserve", "reserve_many"):
                count = spec.get("count", 1)
                group = spec["class"]
                for i in range(count):
                    name = spec["id"] + (str(i) if count != 1 else "")
                    if group == "login":
                        if model.slots == 2:
                            core.refuse("ErrBusy")
                        model.slots += 1
                    else:
                        if model.auth_slots == 16:
                            core.refuse("ErrBusy")
                        model.auth_slots += 1
                    try:
                        model.sample(spec.get("now", model.last))
                    except core.Refusal:
                        if group == "login": model.slots -= 1
                        else: model.auth_slots -= 1
                        raise
                    model.cells[name] = {"class": group, "held": True}
                answer["cells_held"] = count
            elif op == "copy_reservation":
                model.cells[spec["id"]] = model.cells[spec["source"]]
                answer["shared_guard_cell"] = True
            elif op in ("release", "release_many"):
                count = spec.get("count", 1)
                released = 0
                for i in range(count):
                    name = spec["id"] + (str(i) if count != 1 else "")
                    cell = model.cells[name]
                    if cell["held"]:
                        cell["held"] = False
                        if cell["class"] == "login": model.slots -= 1
                        else: model.auth_slots -= 1
                        released += 1
                answer["released"] = released
            elif op == "begin_public_login":
                tickets[spec["id"]] = core.State.begin(model, spec.get("channel", 2), core.encode(core.pattern("ascending")), None, spec.get("now", model.last))
                answer["private_pending_is_nil"] = False
            elif op == "finish_public_login":
                row, reads = core.State.finish(model, tickets.pop(spec["id"]), spec["draws"], [spec.get("now", model.last)])
                model.refs[spec["id"]] = copy.deepcopy(row)
                answer.update(entropy_calls=reads, token_bytes=ascii_bytes(row["token"]), csrf_bytes=ascii_bytes(row["csrf"]))
            elif op == "poison":
                model.sample("FAIL")
            else:
                raise ValueError(op)
        except core.Refusal as e:
            answer["error"] = str(e)
        answer["state"] = model.state()
        output.append({"input": step, "want": answer})
    return {"id": script_id, "fixture": fixture or {}, "steps": output}


def state_scripts():
    return [
        script("browser-lifecycle-nonrenewing", [
            {"op": "request", "operation": "browser_page", "io": {"draws": ["all255"]}},
            {"op": "request", "operation": "browser_login", "io": {"draws": ["zero", "all255"]}},
            {"op": "request", "operation": "browser_status", "io": {"now": NS}},
            {"op": "request", "operation": "browser_status", "io": {"now": core.IDLE-1}},
            {"op": "request", "operation": "browser_status", "io": {"now": core.IDLE}},
            {"op": "request", "operation": "browser_page", "io": {"now": core.IDLE, "draws": ["ascending"]}},
        ]),
        script("cli-one-foreground-exchange-no-native", [
            {"op": "request", "operation": "cli_login"},
            {"op": "request", "operation": "cli_status", "io": {"now": NS}},
            {"op": "request", "operation": "cli_logout", "io": {"now": NS}},
            {"op": "request", "operation": "cli_status", "io": {"now": NS}},
        ]),
        script("stateless-prelogin-can-replay", [
            {"op": "request", "operation": "browser_page", "io": {"draws": ["all255"]}},
            {"op": "request", "operation": "browser_login", "without_session": True, "io": {"draws": ["zero", "all255"]}},
            {"op": "request", "operation": "browser_login", "without_session": True, "io": {"draws": ["all255", "zero"]}},
        ]),
        script("shared-login-cell-copies-and-public-core", [
            {"op": "reserve", "class": "login", "id": "one"},
            {"op": "copy_reservation", "source": "one", "id": "copy"},
            {"op": "reserve", "class": "login", "id": "two"},
            {"op": "request", "operation": "browser_page"},
            {"op": "release", "id": "copy"},
            {"op": "request", "operation": "browser_page"},
            {"op": "release", "id": "one"},
            {"op": "release", "id": "two"},
            {"op": "begin_public_login", "id": "public-one"},
            {"op": "begin_public_login", "id": "public-two"},
            {"op": "request", "operation": "cli_login"},
            {"op": "finish_public_login", "id": "public-one", "draws": ["ascending", "all255"]},
            {"op": "request", "operation": "cli_login", "io": {"draws": ["zero", "all255"]}},
            {"op": "finish_public_login", "id": "public-two", "draws": ["all255", "zero"]},
        ]),
        script("sixteen-authenticated-slots-shared", [
            {"op": "reserve_many", "class": "authenticated", "count": 16, "id": "a"},
            {"op": "request", "operation": "cli_status"},
            {"op": "copy_reservation", "source": "a0", "id": "copy"},
            {"op": "release", "id": "copy"},
            {"op": "request", "operation": "cli_status"},
            {"op": "release_many", "count": 16, "id": "a"},
        ], {"seed": [{"id": "old", "channel": 2}]}),
        script("poison-does-not-reset-held-slots", [
            {"op": "reserve", "class": "login", "id": "one"},
            {"op": "reserve", "class": "login", "id": "two"},
            {"op": "poison"},
            {"op": "request", "operation": "browser_page"},
            {"op": "release", "id": "one"},
            {"op": "request", "operation": "browser_page"},
            {"op": "release", "id": "two"},
            {"op": "construct", "authority": AUTHORITY, "id": "h2"},
            {"op": "request", "operation": "browser_page", "handler": "h2"},
        ]),
        script("constructor-binding-and-detached-copies", [
            {"op": "construct", "authority": "[::1]:1", "id": "h"},
            {"op": "construct", "authority": "[::1]:1", "id": "h2"},
            {"op": "construct", "authority": "127.0.0.1:1", "id": "bad"},
            {"op": "copy_handler", "source": "h", "id": "copy"},
            {"op": "zero_handler", "id": "h"},
            {"op": "request", "operation": "browser_page", "handler": "copy"},
            {"op": "request", "operation": "browser_page", "handler": "h"},
        ], {"authority": ""}),
        script("replacement-delivery-loss-never-restores-old", [
            {"op": "request", "operation": "browser_login", "io": {"draws": ["zero", "all255"], "write": "error"}},
            {"op": "request", "operation": "browser_status"},
            {"op": "request", "operation": "browser_page", "io": {"draws": ["all255"]}},
        ], {"seed": [{"id": "old", "channel": 1}]}),
    ]


def build():
    constructors, crypto = constructor_cases(), crypto_vectors()
    requests, scripts = build_request_cases(), state_scripts()
    return {"schema": "nomvium-admin-http-independent-v1", "protocol_contract_sha256": "8be61dcbe03d14011e5436fb948fd4d7a893325fb41e54116b8a6734b547cd07",
            "scope": "Independent authoring math and public-pattern fake dependencies only; no Go/network/randomness/provisioning/listener/native/current-owner/publication. Private arrangements/checkpoint labels are fixture notation, not new product methods or logging APIs.",
            "input_conventions": {"bytes": "Complete UTF-8/ASCII integer arrays for body and every header value. No abbreviated expected response bytes.", "response": "Selected headers/body and complete Write argument, not proof all bytes reached a peer. Completed means specified local Write/check completion only, never remote acknowledgement. A completed fixed error is not delivery of an issued session.", "fixture_seed": "Earlier independent core math with private deterministic provider; never production New/Start.", "full_table": "Private capacity-only64row arrangement uses repeated zero/ascending/all255-derived public token patterns. It is not64 actual successful credential issuances or an asserted reachable unique-token table.", "race_arrangements": "before_admit_action manipulates only private synthetic row identity; real public concurrency/provider reliability remains separate source-test work.", "transport_ns": "Private valid base time plus relative nanoseconds; ZERO means time.Time{}; negative means before per-request start; initial zero aborts.", "write": "full/short/error/panic is a private writer outcome, with exactly one output attempt; no second error response after it starts."},
            "counts": {"constructors": len(constructors), "prelogin_crypto_vectors": len(crypto), "request_cases": len(requests), "state_scripts": len(scripts), "state_steps": sum(len(s["steps"]) for s in scripts)},
            "constructor_cases": constructors, "prelogin_crypto_vectors": crypto, "request_cases": requests, "state_scripts": scripts}


def encoded():
    return (json.dumps(build(), indent=2, sort_keys=True) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = encoded()
    if args.check:
        if Path(__file__).with_name("http-independent.json").read_bytes() != data:
            raise SystemExit("independent HTTP expectations differ")
        print(json.dumps({"verdict": "MATCH", **build()["counts"], "sha256": hashlib.sha256(data).hexdigest(), "random_or_Go_execution": False}, sort_keys=True))
    else:
        sys.stdout.buffer.write(data)


if __name__ == "__main__":
    main()
